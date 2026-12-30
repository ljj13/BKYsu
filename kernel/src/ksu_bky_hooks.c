// SPDX-License-Identifier: GPL-2.0
/*
 * BKY-W20N sys_enter tracepoint + task_work hooks:
 * - reboot/prctl supercalls;
 * - sucompat: faccessat/newfstatat -> /system/bin/sh (14B), execve -> /data/adb/ksud;
 * - zygote setresuid: arm reboot seccomp cache, inject Manager FD, run kernel_umount.
 */
#include <asm/cmpxchg.h>
#include <asm/ptrace.h>
#include <linux/atomic.h>
#include <linux/bitops.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/thread_info.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "ksu_bky_internal.h"
#include "ksu_bky_dispatch.h"

#define BKY_ADB_ROOT_LIB   "/data/adb/ksu/lib/libadbroot.so"
#define BKY_ADB_LD_PRELOAD "LD_PRELOAD=" BKY_ADB_ROOT_LIB
#define BKY_ADB_LD_LIBPATH "LD_LIBRARY_PATH=/data/adb/ksu/lib"
#define BKY_MAX_ENV        128U

enum bky_tw_kind {
	BKY_TW_PRCTL = 0,
	BKY_TW_REBOOT = 1,
	BKY_TW_SUCOMPAT = 2,
	BKY_TW_ADB_ROOT = 3,
	BKY_TW_SETUID = 4,
};

char bky_ksud_path[64] = "/data/adb/ksud";
static struct tracepoint *bky_sys_enter_tp;
static struct callback_head *bky_work_exited;
static int (*bky_task_work_add_fn)(struct task_struct *, struct callback_head *, enum task_work_notify_mode);
static bool bky_tp_registered;

struct bky_tw_req {
	struct callback_head cb;
	u8 kind;
	u8 is_execveat;
	u32 target_uid;
	union {
		struct bky_syscall_args args;
		struct {
			u64 nr, filename, argv, envp, fd, flags, user_sp, regs_ptr;
		} sc;
	};
};

static noinline int __nocfi bky_call_task_work_add(
	struct task_struct *t, struct callback_head *cb, enum task_work_notify_mode m)
{
	return bky_task_work_add_fn ? bky_task_work_add_fn(t, cb, m) : -ENOSYS;
}

int ksu_queue_task_work(struct task_struct *t, struct callback_head *cb)
{
	if (!t || !cb)
		return -EINVAL;
	return bky_call_task_work_add(t, cb, TWA_SIGNAL);
}

/* Lockless current-task queue used inside sys_enter tracepoint */
static int bky_queue_current_tw(struct callback_head *cb)
{
	struct callback_head *head;
	struct callback_head **twp = (struct callback_head **)((char *)current + BKY_TASK_WORKS);

	do {
		head = READ_ONCE(*twp);
		if (unlikely(head == bky_work_exited))
			return -ESRCH;
		cb->next = head;
	} while (cmpxchg(twp, head, cb) != head);
	set_thread_flag(TIF_NOTIFY_RESUME);
	return 0;
}

static long bky_copy_from_user_atomic(void *dst, u64 src, size_t n)
{
	long ret;

	pagefault_disable();
	ret = __copy_from_user_inatomic(dst, (const void __user *)(uintptr_t)src, n);
	pagefault_enable();
	return ret;
}

static long bky_copy_to_user_atomic(u64 dst, const void *src, size_t n)
{
	long ret;

	pagefault_disable();
	ret = __copy_to_user_inatomic((void __user *)(uintptr_t)dst, src, n);
	pagefault_enable();
	return ret;
}

static long bky_read_user_gup(void *dst, u64 user_addr, size_t n)
{
	unsigned long ua = (unsigned long)untagged_addr((const void __user *)(uintptr_t)user_addr);
	size_t done = 0;

	while (done < n) {
		unsigned long va = ua + done;
		size_t off = va & ~PAGE_MASK, chunk = min_t(size_t, n - done, PAGE_SIZE - off);
		struct page *pg = NULL, *head;
		void *kaddr;

		if (get_user_pages_fast_only(va, 1, 0, &pg) != 1 || !pg)
			return (long)(n - done);
		head = compound_head(pg);
		kaddr = page_address(head);
		if (kaddr)
			memcpy((char *)dst + done, (char *)kaddr + off, chunk);
		if (put_page_testzero(head))
			__put_page(head);
		if (!kaddr)
			return (long)(n - done);
		done += chunk;
	}
	return 0;
}

bool ksu_read_user_path_nofault(u64 user_addr, char *buf, size_t buf_sz)
{
	size_t n1, n2;

	if (!user_addr || !buf || buf_sz < 4 || (user_addr & 0x0000ffffffffffffULL) < 0x10000ULL)
		return false;
	n1 = min_t(size_t, PAGE_SIZE - (user_addr & (PAGE_SIZE - 1U)), buf_sz - 1);
	if (bky_copy_from_user_atomic(buf, user_addr, n1) && bky_read_user_gup(buf, user_addr, n1))
		return false;
	if (!memchr(buf, '\0', n1) && (n2 = (buf_sz - 1) - n1) > 0) {
		if (bky_copy_from_user_atomic(buf + n1, user_addr + n1, n2) &&
		    bky_read_user_gup(buf + n1, user_addr + n1, n2))
			return false;
	}
	buf[buf_sz - 1] = '\0';
	return memchr(buf, '\0', buf_sz) != NULL;
}

static bool bky_write_user_stack_path(struct pt_regs *regs, int reg_idx,
				      const char *path, size_t len)
{
	u64 dst;

	if (!regs || reg_idx < 0 || reg_idx >= 6 || !path || !len || len > 64)
		return false;
	if (!bky_pick_stack_slot(regs->sp, len, &dst))
		return false;
	if (bky_copy_to_user_atomic(dst, path, len) != 0)
		return false;
	regs->regs[reg_idx] = dst;
	return true;
}

static bool bky_manager_cmdline_match(const char *buf)
{
	return !strcmp(buf, BKY_MANAGER_PACKAGE) ||
	       !strncmp(buf, BKY_MANAGER_PACKAGE ":", sizeof(BKY_MANAGER_PACKAGE));
}

static bool bky_is_manager_cmdline(bool atomic_ctx)
{
	struct mm_struct *mm = (struct mm_struct *)BKY_TASK_PTR(current, BKY_TASK_MM);
	unsigned long arg_start, arg_end, len, flags;
	spinlock_t *arg_lock;
	char buf[64];

	if (!mm)
		return false;
	arg_lock = (spinlock_t *)((char *)mm + BKY_MM_ARG_LOCK);
	spin_lock_irqsave(arg_lock, flags);
	arg_start = *(unsigned long *)((char *)mm + BKY_MM_ARG_START);
	arg_end = *(unsigned long *)((char *)mm + BKY_MM_ARG_END);
	spin_unlock_irqrestore(arg_lock, flags);
	if (!arg_start || arg_end <= arg_start)
		return false;
	len = min_t(unsigned long, arg_end - arg_start, sizeof(buf) - 1);
	memset(buf, 0, sizeof(buf));
	if (atomic_ctx)
		(void)ksu_read_user_path_nofault(arg_start, buf, len + 1);
	else if (copy_from_user(buf, (const void __user *)arg_start, len))
		return false;
	buf[sizeof(buf) - 1] = '\0';
	return bky_manager_cmdline_match(buf);
}

static bool bky_caller_authorized(u32 uid, u32 euid, bool atomic_ctx)
{
	if ((uid == BKY_SHELL_UID || euid == BKY_SHELL_UID) &&
	    !ksu_shell_su_allowed_for_current())
		return false;
	if (uid == 0 || euid == 0 || ksu_uid_is_manager(uid))
		return true;
	if (ksu_is_allow_uid_atomic(uid) || (euid != uid && ksu_is_allow_uid_atomic(euid)))
		return true;
	if (uid >= 10000U && bky_is_manager_cmdline(atomic_ctx))
		return ksu_try_bind_manager_appid_atomic(uid);
	return false;
}

static void bky_reply_magic(u64 arg4)
{
	u32 ok = BKY_PRCTL_OPTION;
	if (arg4)
		(void)copy_to_user((void __user *)(uintptr_t)arg4, &ok, sizeof(ok));
}

static void bky_handle_prctl_work(const struct bky_syscall_args *args, u32 uid)
{
	void __user *p2 = (void __user *)(uintptr_t)args->arg2;
	void __user *p3 = (void __user *)(uintptr_t)args->arg3;

	switch (args->cmd) {
	case BKY_PRCTL_GET_VERSION: {
		u32 ver = KERNEL_SU_VERSION, fl = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD;
		if (bky_is_manager_cmdline(false) || ksu_uid_is_manager(uid)) {
			(void)ksu_try_bind_manager_appid(uid);
			fl |= KSU_GET_INFO_FLAG_MANAGER;
			(void)ksu_install_driver_fd(1U, NULL);
		}
		if (p2) (void)copy_to_user(p2, &ver, 4);
		if (p3) (void)copy_to_user(p3, &fl, 4);
		bky_reply_magic(args->arg4);
		break;
	}
	case BKY_PRCTL_GET_FD: {
		s32 fd = (s32)ksu_install_driver_fd(1U, NULL);
		if (fd >= 0 && p2 && !copy_to_user(p2, &fd, 4))
			bky_reply_magic(args->arg4);
		break;
	}
	case BKY_PRCTL_GRANT_ROOT: {
		char ctx[64];
		int rc;
		if (args->arg2 && args->arg3 == BKY_GRANT_CTX_MAGIC && p2 &&
		    !copy_from_user(ctx, p2, sizeof(ctx))) {
			ctx[63] = '\0';
			rc = ksu_escape_with_root_ctx(ctx);
		} else {
			rc = ksu_escape_with_root_profile();
		}
		if (!rc) bky_reply_magic(args->arg4);
		break;
	}
	default:
		break;
	}
}

static void bky_restore_original_exec(struct bky_tw_req *tw)
{
	struct pt_regs *regs = (struct pt_regs *)(uintptr_t)tw->sc.regs_ptr;

	if (!regs) return;
	regs->regs[8] = tw->sc.nr;
	if (!tw->is_execveat) {
		regs->regs[0] = tw->sc.filename;
		regs->regs[1] = tw->sc.argv;
		regs->regs[2] = tw->sc.envp;
	} else {
		regs->regs[0] = tw->sc.fd;
		regs->regs[1] = tw->sc.filename;
		regs->regs[2] = tw->sc.argv;
		regs->regs[3] = tw->sc.envp;
		regs->regs[4] = tw->sc.flags;
	}
	regs->pc -= 4;
}

static void bky_sucompat_run(struct bky_tw_req *tw)
{
	struct pt_regs *regs = (struct pt_regs *)(uintptr_t)tw->sc.regs_ptr;
	u64 dst = 0;
	size_t len;

	if (!regs || !ksu_feature_su_compat())
		goto restore;
	ksu_bky_repair_ksud_labels();
	if (ksu_escape_with_root_profile() != 0)
		goto restore;
	(void)ksu_install_driver_fd(0U, NULL);
	len = strlen(bky_ksud_path) + 1;
	if (!bky_pick_stack_slot(regs->sp, len, &dst) ||
	    copy_to_user((void __user *)(uintptr_t)dst, bky_ksud_path, len) != 0) {
		if (len == sizeof("/system/bin/su") &&
		    bky_copy_to_user_atomic(tw->sc.filename, bky_ksud_path, len) == 0)
			dst = tw->sc.filename;
		else
			goto restore;
	}
	regs->regs[8] = BKY_NR_EXECVE;
	regs->regs[0] = dst;
	regs->regs[1] = tw->sc.argv;
	regs->regs[2] = tw->sc.envp;
	regs->pc -= 4;
	return;
restore:
	bky_restore_original_exec(tw);
}

static void bky_tw_handler(struct callback_head *cb)
{
	struct bky_tw_req *tw = container_of(cb, struct bky_tw_req, cb);
	u32 uid = from_kuid(&init_user_ns, current_uid());
	u32 euid = from_kuid(&init_user_ns, current_euid());

	switch (tw->kind) {
	case BKY_TW_PRCTL:
		if (bky_caller_authorized(uid, euid, false))
			bky_handle_prctl_work(&tw->args, uid);
		break;
	case BKY_TW_REBOOT:
		if (bky_caller_authorized(uid, euid, false)) {
			int fd = ksu_install_driver_fd(1U, &fd);
			ksu_bky_repair_ksud_labels();
			if (fd >= 0 && tw->args.arg3) {
				s32 fd32 = fd;
				(void)copy_to_user((void __user *)(uintptr_t)tw->args.arg3,
						   &fd32, sizeof(fd32));
			}
		}
		break;
	case BKY_TW_SUCOMPAT:
		bky_sucompat_run(tw);
		break;
	case BKY_TW_SETUID:
		if (uid >= 10000U) {
			if (ksu_uid_is_manager(uid)) {
				ksu_allow_reboot_seccomp_current();
				(void)ksu_install_driver_fd(1U, NULL);
			} else if (ksu_is_allow_uid_atomic(uid)) {
				ksu_allow_reboot_seccomp_current();
			} else {
				ksu_umount_handle_setuid((uid_t)uid);
			}
		} else if (uid != 0) {
			ksu_umount_handle_setuid((uid_t)uid);
		}
		break;
	default:
		break;
	}
	kfree(tw);
	module_put(THIS_MODULE);
}

static bool bky_is_su_path(const char *path)
{
	static const char *const paths[] = {
		"/system/bin/su", "/system/xbin/su", "/system/sbin/su",
		"/sbin/su", "/vendor/bin/su", "/product/bin/su",
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(paths); i++)
		if (!strcmp(path, paths[i]))
			return true;
	return false;
}

static void bky_handle_stat_sucompat(struct pt_regs *regs, int path_idx)
{
	/* /system/bin/sh is 14 bytes and accessible in every Android domain */
	static const char sh_path[] = "/system/bin/sh";

	if (!bky_write_user_stack_path(regs, path_idx, sh_path, sizeof(sh_path)))
		(void)bky_copy_to_user_atomic(regs->regs[path_idx], sh_path, sizeof(sh_path));
}

static bool bky_queue_exec_tw(struct pt_regs *regs, long nr, u8 kind)
{
	struct bky_tw_req *tw;
	bool is_at = (nr == BKY_NR_EXECVEAT);

	if (!try_module_get(THIS_MODULE))
		return false;
	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw) { module_put(THIS_MODULE); return false; }
	init_task_work(&tw->cb, bky_tw_handler);
	tw->kind = kind;
	tw->is_execveat = is_at;
	tw->sc.nr = (u64)nr;
	tw->sc.regs_ptr = (u64)(uintptr_t)regs;
	tw->sc.user_sp = regs->sp;
	tw->sc.filename = is_at ? regs->regs[1] : regs->regs[0];
	tw->sc.argv = is_at ? regs->regs[2] : regs->regs[1];
	tw->sc.envp = is_at ? regs->regs[3] : regs->regs[2];
	tw->sc.fd = is_at ? regs->regs[0] : 0;
	tw->sc.flags = is_at ? regs->regs[4] : 0;
	if (bky_queue_current_tw(&tw->cb) != 0) {
		kfree(tw);
		module_put(THIS_MODULE);
		return false;
	}
	regs->regs[is_at ? 1 : 0] = 0;
	return true;
}

void bky_sys_enter_probe(void *data, struct pt_regs *regs, long id)
{
	struct bky_syscall_args args;
	struct bky_tw_req *tw;
	int is_compat, path_idx, cand;

	(void)data;
	if (unlikely(!regs))
		return;
	is_compat = is_compat_task() ? 1 : 0;
	if (likely(bky_classify_sys_enter(is_compat, id, regs->regs, &args) == BKY_DISPATCH_PASS)) {
		if (unlikely(id == BKY_NR_EXECVE || id == BKY_NR_EXECVEAT)) {
			if (from_kuid(&init_user_ns, current_euid()) == 0 && ksu_sulog_enabled())
				ksu_sulog_emit_root_exec_atomic(
					id == BKY_NR_EXECVE ? regs->regs[0] : regs->regs[1],
					id == BKY_NR_EXECVE ? regs->regs[1] : regs->regs[2],
					0, GFP_ATOMIC);
		}
		if (likely(ksu_feature_su_compat_atomic())) {
			cand = bky_sucompat_candidate(id, regs->regs, &path_idx);
			if (cand) {
				char buf[64];
				if (ksu_read_user_path_nofault(regs->regs[path_idx], buf, sizeof(buf)) &&
				    bky_is_su_path(buf)) {
					u32 uid = from_kuid(&init_user_ns, current_uid());
					u32 euid = from_kuid(&init_user_ns, current_euid());
					if (bky_caller_authorized(uid, euid, true)) {
						if (cand == 2)
							bky_handle_stat_sucompat(regs, path_idx);
						else if (bky_queue_exec_tw(regs, id, BKY_TW_SUCOMPAT))
							ksu_sulog_emit_sucompat_atomic(
								regs->regs[path_idx],
								id == BKY_NR_EXECVE ? regs->regs[1] : regs->regs[2],
								0, GFP_ATOMIC);
						return;
					}
				}
			}
		}
		if (unlikely(!is_compat && (id == BKY_NR_SETREGID || id == BKY_NR_SETUID || id == BKY_NR_SETRESUID))) {
			if (from_kuid(&init_user_ns, current_uid()) == 0 && regs->regs[0] != 0) {
				if (try_module_get(THIS_MODULE)) {
					tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
					if (tw) {
						init_task_work(&tw->cb, bky_tw_handler);
						tw->kind = BKY_TW_SETUID;
						if (bky_queue_current_tw(&tw->cb) != 0) { kfree(tw); module_put(THIS_MODULE); }
					} else { module_put(THIS_MODULE); }
				}
			}
		}
		return;
	}
	if (unlikely(!try_module_get(THIS_MODULE))) return;
	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (unlikely(!tw)) { module_put(THIS_MODULE); return; }
	init_task_work(&tw->cb, bky_tw_handler);
	tw->kind = (args.kind == BKY_DISPATCH_PRCTL) ? BKY_TW_PRCTL : BKY_TW_REBOOT;
	tw->args = args;
	if (unlikely(bky_queue_current_tw(&tw->cb) != 0)) { kfree(tw); module_put(THIS_MODULE); }
}

int ksu_hooks_init(void)
{
	int ret;

	bky_work_exited = (struct callback_head *)kallsyms_lookup_name("work_exited");
	bky_task_work_add_fn = (void *)kallsyms_lookup_name("task_work_add");
	bky_sys_enter_tp = (struct tracepoint *)kallsyms_lookup_name("__tracepoint_sys_enter");
	if (!bky_work_exited || !bky_task_work_add_fn || !bky_sys_enter_tp) {
		pr_err("bkyksu: missing hook symbols exited=%px tw=%px tp=%px\n",
		       bky_work_exited, bky_task_work_add_fn, bky_sys_enter_tp);
		return -ENOENT;
	}
	ret = tracepoint_probe_register(bky_sys_enter_tp, (void *)bky_sys_enter_probe, NULL);
	if (ret) {
		pr_err("bkyksu: tracepoint_probe_register failed: %d\n", ret);
		bky_sys_enter_tp = NULL;
		return ret;
	}
	bky_tp_registered = true;
	pr_info("bkyksu: sys_enter tracepoint installed\n");
	return 0;
}

void ksu_hooks_exit(void)
{
	if (bky_tp_registered && bky_sys_enter_tp) {
		tracepoint_probe_unregister(bky_sys_enter_tp, (void *)bky_sys_enter_probe, NULL);
		synchronize_rcu();
		bky_tp_registered = false;
	}
	bky_sys_enter_tp = NULL;
	bky_work_exited = NULL;
}
