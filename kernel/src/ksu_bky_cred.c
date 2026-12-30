// SPDX-License-Identifier: GPL-2.0
/*
 * BKY-W20N credential & seccomp engine:
 * - Root profile elevation (uid/gid/groups/caps/SELinux domain/namespaces);
 * - Native seccomp_filter_release() for root tasks + allow_native[__NR_reboot]
 *   bitmap enablement for Manager and allowlisted app processes.
 */
#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/build_bug.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/seccomp.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/thread_info.h>
#include <linux/types.h>
#include <linux/uidgid.h>

#include "ksu_bky_internal.h"
#include "ksu_bky_dispatch.h"

static_assert(offsetof(struct cred, uid) == 0x04, "cred.uid");
static_assert(offsetof(struct cred, euid) == 0x14, "cred.euid");
static_assert(offsetof(struct cred, cap_permitted) == 0x30, "cred.cap_perm");
static_assert(offsetof(struct cred, security) == 0x78, "cred.security");
static_assert(TIF_SECCOMP == 11, "TIF_SECCOMP");

static void (*bky_seccomp_release_fn)(struct task_struct *task);
static long (*bky_sys_setns_fn)(const struct pt_regs *regs);
static long (*bky_ksys_unshare_fn)(unsigned long flags);
static struct pid *(*bky_find_ge_pid_fn)(int nr, struct pid_namespace *ns);

static noinline void __nocfi bky_call_seccomp_release(struct task_struct *t)
{
	if (bky_seccomp_release_fn)
		bky_seccomp_release_fn(t);
}

static noinline long __nocfi bky_call_sys_setns(const struct pt_regs *regs)
{
	return bky_sys_setns_fn ? bky_sys_setns_fn(regs) : -ENOSYS;
}

static noinline long __nocfi bky_call_ksys_unshare(unsigned long flags)
{
	return bky_ksys_unshare_fn ? bky_ksys_unshare_fn(flags) : -ENOSYS;
}

static noinline struct pid * __nocfi bky_call_find_ge_pid(int nr, struct pid_namespace *ns)
{
	return bky_find_ge_pid_fn ? bky_find_ge_pid_fn(nr, ns) : NULL;
}

int bky_cred_init_symbols(void)
{
	bky_seccomp_release_fn = (void *)kallsyms_lookup_name("seccomp_filter_release");
	bky_sys_setns_fn = (void *)kallsyms_lookup_name("__arm64_sys_setns");
	bky_ksys_unshare_fn = (void *)kallsyms_lookup_name("ksys_unshare");
	bky_find_ge_pid_fn = (void *)kallsyms_lookup_name("find_ge_pid");
	return 0;
}

bool ksu_task_is_ksu_root(const struct task_struct *t)
{
	unsigned long v = t ? BKY_TASK_UL(t, BKY_TASK_ATOMIC_FLAGS) : 0;

	return t && test_bit(BKY_TASK_FLAG_KSU_ROOT, &v);
}

bool ksu_current_is_ksu_root(void) { return ksu_task_is_ksu_root(current); }
void ksu_mark_current_ksu_root(void) { set_bit(BKY_TASK_FLAG_KSU_ROOT, BKY_CURRENT_ATOMIC_FLAGS()); }
bool ksu_escape_disabled_current(void) { return test_bit(BKY_TASK_FLAG_NO_ESCAPE, BKY_CURRENT_ATOMIC_FLAGS()); }
void ksu_disable_escape_current(void) { set_bit(BKY_TASK_FLAG_NO_ESCAPE, BKY_CURRENT_ATOMIC_FLAGS()); }

int ksu_get_task_marked(pid_t pid)
{
	struct pid *p;
	struct task_struct *t;
	unsigned long v;

	if (pid <= 0)
		return pid == 0 ? 0 : -ESRCH;
	p = find_get_pid(pid);
	if (!p)
		return -ESRCH;
	t = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	if (!t)
		return -ESRCH;
	v = BKY_TASK_UL(t, BKY_TASK_ATOMIC_FLAGS);
	put_task_struct(t);
	return test_bit(BKY_TASK_FLAG_MARKED, &v) ? 1 : 0;
}

int ksu_set_task_marked_pid(pid_t pid, bool mark)
{
	struct pid *p;
	struct task_struct *t;
	unsigned long *flags;

	if (pid <= 0)
		return pid == 0 ? 0 : -ESRCH;
	p = find_get_pid(pid);
	if (!p)
		return -ESRCH;
	t = get_pid_task(p, PIDTYPE_PID);
	put_pid(p);
	if (!t)
		return -ESRCH;
	flags = (unsigned long *)((char *)t + BKY_TASK_ATOMIC_FLAGS);
	if (mark)
		set_bit(BKY_TASK_FLAG_MARKED, flags);
	else
		clear_bit(BKY_TASK_FLAG_MARKED, flags);
	put_task_struct(t);
	return 0;
}

/* Enable __NR_reboot in the task's live seccomp action_cache without dropping seccomp */
void ksu_allow_reboot_seccomp_current(void)
{
	struct sighand_struct *sighand;
	unsigned long flags;
	void *filter;
	int depth = 0;

	sighand = (struct sighand_struct *)BKY_TASK_PTR(current, BKY_TASK_SIGHAND);
	if (sighand)
		spin_lock_irqsave(&sighand->siglock, flags);
	filter = BKY_TASK_PTR(current, BKY_TASK_SECCOMP_FILTER);
	while (filter && depth++ < 32) {
		set_bit(BKY_NR_REBOOT, (unsigned long *)((char *)filter + BKY_FILTER_ALLOW_NATIVE));
		filter = *(void **)((char *)filter + BKY_FILTER_PREV);
	}
	if (sighand)
		spin_unlock_irqrestore(&sighand->siglock, flags);
}

/* Complete seccomp teardown for elevated root children */
void ksu_disable_seccomp_current(void)
{
	test_and_clear_bit(TIF_SECCOMP, (volatile unsigned long *)current);
	test_and_clear_bit(PFA_NO_NEW_PRIVS,
			   (volatile unsigned long *)((char *)current + BKY_TASK_ATOMIC_FLAGS));
	WRITE_ONCE(*(volatile u32 *)((char *)current + BKY_TASK_SECCOMP_MODE), 0);
	WRITE_ONCE(*(volatile int *)((char *)current + BKY_TASK_SECCOMP_COUNT), 0);
	smp_mb();
	bky_call_seccomp_release(current);
}

static void bky_setup_groups(const struct ksu_root_profile *profile, struct cred *cred)
{
	struct group_info *gi;
	u32 n = profile->groups_count, i;

	if (!cred || n > KSU_MAX_GROUPS)
		return;
	gi = groups_alloc(n);
	if (!gi)
		return;
	for (i = 0; i < n; i++) {
		kgid_t kg = make_kgid(&init_user_ns, (gid_t)profile->groups[i]);
		if (!gid_valid(kg)) {
			put_group_info(gi);
			return;
		}
		gi->gid[i] = kg;
	}
	groups_sort(gi);
	set_groups(cred, gi);
	put_group_info(gi);
}

static void bky_setup_caps(const struct ksu_root_profile *profile, struct cred *cred)
{
	memcpy(&cred->cap_effective, &profile->capabilities.effective, sizeof(cred->cap_effective));
	memcpy(&cred->cap_permitted, &profile->capabilities.effective, sizeof(cred->cap_permitted));
	memcpy(&cred->cap_bset, &profile->capabilities.effective, sizeof(cred->cap_bset));
	if (cred->uid.val != 0) {
		memcpy(&cred->cap_inheritable, &profile->capabilities.effective, sizeof(cred->cap_inheritable));
		memcpy(&cred->cap_ambient, &profile->capabilities.effective, sizeof(cred->cap_ambient));
	} else {
		memcpy(&cred->cap_inheritable, &profile->capabilities.inheritable, sizeof(cred->cap_inheritable));
	}
}

static void bky_apply_mount_ns(s32 ns_mode)
{
	struct file *filp;
	int fd;

	if (ns_mode == 1 && bky_sys_setns_fn) {
		struct pt_regs regs;
		filp = filp_open("/proc/1/ns/mnt", O_RDONLY, 0);
		if (IS_ERR(filp))
			return;
		fd = get_unused_fd_flags(O_CLOEXEC);
		if (fd < 0) { fput(filp); return; }
		fd_install(fd, filp);
		memset(&regs, 0, sizeof(regs));
		regs.regs[0] = (u64)fd;
		regs.regs[1] = CLONE_NEWNS;
		(void)bky_call_sys_setns(&regs);
		__close_fd((struct files_struct *)BKY_TASK_PTR(current, BKY_TASK_FILES), (unsigned int)fd);
	} else if (ns_mode == 2 && bky_ksys_unshare_fn) {
		(void)bky_call_ksys_unshare(CLONE_NEWNS);
	}
}

int ksu_escape_with_root_ctx(const char *ctx_override)
{
	struct cred *cred;
	struct ksu_root_profile profile;
	u32 caller_uid, caller_euid;
	int ret = 0;

	if (ksu_escape_disabled_current())
		return -EPERM;
	cred = prepare_creds();
	if (!cred)
		return -ENOMEM;
	caller_uid = cred->uid.val;
	caller_euid = cred->euid.val;
	if (cred->euid.val == 0 && !ctx_override) {
		abort_creds(cred);
		ksu_disable_seccomp_current();
		return 0;
	}
	ksu_get_root_profile_into((uid_t)caller_uid, &profile);
	if (profile.groups_count > KSU_MAX_GROUPS)
		profile.groups_count = 0;
	if (!profile.capabilities.effective && !profile.capabilities.permitted)
		profile.capabilities.effective = ~0ULL;

	cred->uid = cred->suid = cred->euid = cred->fsuid = KUIDT_INIT(profile.uid);
	cred->gid = cred->sgid = cred->egid = cred->fsgid = KGIDT_INIT(profile.gid);
	cred->securebits = 0;
	bky_setup_caps(&profile, cred);
	bky_setup_groups(&profile, cred);

	if (ctx_override && ctx_override[0])
		ret = ksu_selinux_set_cred_ctx(cred, ctx_override);
	else if (profile.selinux_domain[0])
		ret = ksu_selinux_set_cred_ctx(cred, profile.selinux_domain);
	else
		ret = -ENOENT;
	if (ret)
		ret = ksu_selinux_set_cred_ctx(cred, BKY_DEFAULT_ROOT_DOMAIN);
	ret = commit_creds(cred);
	if (ret == 0) {
		ksu_disable_seccomp_current();
		ksu_mark_current_ksu_root();
		bky_apply_mount_ns(profile.namespaces);
		if (profile.flags & FLAG_KSU_NO_NEW_PRIVS)
			ksu_disable_escape_current();
	}
	ksu_sulog_emit_grant_root(ret, caller_uid, caller_euid, GFP_KERNEL);
	return ret;
}

int ksu_escape_with_root_profile(void) { return ksu_escape_with_root_ctx(NULL); }

int ksu_escape_to_adb_root_domain(void)
{
	struct cred *cred = prepare_creds();
	int ret;

	if (!cred)
		return -ENOMEM;
	ret = ksu_selinux_set_cred_ctx(cred, BKY_DEFAULT_ROOT_DOMAIN);
	if (ret) {
		abort_creds(cred);
		return ret;
	}
	ret = commit_creds(cred);
	if (ret == 0) {
		ksu_disable_seccomp_current();
		ksu_mark_current_ksu_root();
	}
	return ret;
}

struct bky_arm_work {
	struct callback_head cb;
	bool install_fd;
};

static void bky_arm_task_cb(struct callback_head *cb)
{
	struct bky_arm_work *w = container_of(cb, struct bky_arm_work, cb);

	if (BKY_TASK_PTR(current, BKY_TASK_FILES)) {
		ksu_allow_reboot_seccomp_current();
		if (w->install_fd)
			(void)ksu_install_driver_fd(1U, NULL);
	}
	kfree(w);
	module_put(THIS_MODULE);
}

static int bky_arm_task_ptr(struct task_struct *t, bool want_fd)
{
	struct bky_arm_work *w;

	if (!t || !try_module_get(THIS_MODULE))
		return -ENODEV;
	w = kzalloc(sizeof(*w), GFP_ATOMIC);
	if (!w) {
		module_put(THIS_MODULE);
		return -ENOMEM;
	}
	init_task_work(&w->cb, bky_arm_task_cb);
	w->install_fd = want_fd;
	if (ksu_queue_task_work(t, &w->cb) != 0) {
		kfree(w);
		module_put(THIS_MODULE);
		return -ESRCH;
	}
	return 0;
}

void ksu_arm_uid_tasks(uid_t target_uid, bool install_fd)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	int nr = 1, vnr;

	if (!ns || !bky_find_ge_pid_fn)
		return;
	rcu_read_lock();
	while (nr <= 32768) {
		struct pid *pid = bky_call_find_ge_pid(nr, ns);
		struct task_struct *t;
		const struct cred *c;
		u32 uid = 0;

		if (!pid) break;
		vnr = pid_vnr(pid);
		if (vnr < nr || vnr > 32768) break;
		nr = vnr + 1;
		t = pid_task(pid, PIDTYPE_PID);
		if (!t) continue;
		c = (const struct cred *)READ_ONCE(BKY_TASK_PTR(t, BKY_TASK_CRED));
		if (!c) continue;
		uid = from_kuid(&init_user_ns, c->uid);
		if (uid != target_uid) continue;
		(void)bky_arm_task_ptr(t, install_fd && (bky_task_pid_nr(t) == bky_task_tgid_nr(t)));
	}
	rcu_read_unlock();
}

int ksu_arm_existing_tasks(void)
{
	struct pid_namespace *ns = task_active_pid_ns(current);
	int nr = 1, vnr, armed = 0;
	u32 mgr_uid = 0;

	if (!ns || !bky_find_ge_pid_fn)
		return 0;
	rcu_read_lock();
	while (nr <= 32768) {
		struct pid *pid = bky_call_find_ge_pid(nr, ns);
		struct task_struct *t;
		const struct cred *c;

		if (!pid) break;
		vnr = pid_vnr(pid);
		if (vnr < nr || vnr > 32768) break;
		nr = vnr + 1;
		t = pid_task(pid, PIDTYPE_PID);
		if (!t) continue;
		if (strncmp(BKY_TASK_COMM_PTR(t), "weishu.kernelsu", TASK_COMM_LEN) == 0) {
			c = (const struct cred *)READ_ONCE(BKY_TASK_PTR(t, BKY_TASK_CRED));
			if (c) {
				mgr_uid = from_kuid(&init_user_ns, c->uid);
				(void)ksu_try_bind_manager_appid_atomic(mgr_uid);
				break;
			}
		}
	}
	nr = 1;
	while (nr <= 32768) {
		struct pid *pid = bky_call_find_ge_pid(nr, ns);
		struct task_struct *t;
		const struct cred *c;
		u32 uid;

		if (!pid) break;
		vnr = pid_vnr(pid);
		if (vnr < nr || vnr > 32768) break;
		nr = vnr + 1;
		t = pid_task(pid, PIDTYPE_PID);
		c = t ? (const struct cred *)READ_ONCE(BKY_TASK_PTR(t, BKY_TASK_CRED)) : NULL;
		if (!c) continue;
		uid = from_kuid(&init_user_ns, c->uid);
		if (uid >= 10000U && (ksu_uid_is_manager(uid) || ksu_is_allow_uid_atomic(uid))) {
			bool want_fd = ksu_uid_is_manager(uid) &&
				       (bky_task_pid_nr(t) == bky_task_tgid_nr(t));
			if (bky_arm_task_ptr(t, want_fd) == 0)
				armed++;
		}
	}
	rcu_read_unlock();
	pr_info("bkyksu: armed %d existing threads (mgr_uid=%u)\n", armed, mgr_uid);
	return armed;
}
