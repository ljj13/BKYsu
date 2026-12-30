// SPDX-License-Identifier: GPL-2.0
/* KernelSU v3.3.2 allowlist, app profiles, UID policy snapshots & .allowlist */
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/kernel.h>
#include <linux/kref.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/rcupdate.h>
#include <linux/rculist.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "ksu_bky_internal.h"

static_assert(sizeof(struct ksu_app_profile) == 0x310, "app_profile size");
static_assert(sizeof(struct ksu_root_profile) == 0xf8, "root_profile size");

struct bky_perm_data {
	struct hlist_node node;
	struct rcu_head rcu;
	struct kref ref;
	struct ksu_app_profile profile;
};

struct bky_uid_reader {
	struct mutex read_mutex;
	atomic64_t generation;
};

static DEFINE_HASHTABLE(bky_allow_table, 8);
static u32 bky_allow_count;
static struct ksu_root_profile bky_default_root;
static struct ksu_non_root_profile bky_default_nonroot = { .umount_modules = 1 };
static bool bky_allow_shell = true;
module_param_named(allow_shell, bky_allow_shell, bool, 0644);

DEFINE_MUTEX(ksu_uid_policy_mutex);
static DEFINE_MUTEX(bky_persist_lock);
static atomic64_t bky_policy_generation = ATOMIC64_INIT(1);
static DECLARE_WAIT_QUEUE_HEAD(bky_policy_wait);
static struct cred *bky_persist_cred;
static DEFINE_SPINLOCK(bky_manager_lock);
static u32 bky_manager_appid = BKY_INVALID_APPID;

void ksu_manager_init(void) { bky_manager_appid = BKY_INVALID_APPID; }

u32 ksu_get_manager_appid(void)
{
	unsigned long flags;
	u32 v;

	spin_lock_irqsave(&bky_manager_lock, flags);
	v = bky_manager_appid;
	spin_unlock_irqrestore(&bky_manager_lock, flags);
	return v;
}

bool ksu_uid_is_manager(uid_t uid)
{
	u32 appid = ksu_get_manager_appid();

	return appid != BKY_INVALID_APPID && appid == (u32)uid % BKY_PER_USER_RANGE;
}

bool ksu_is_manager_current(void)
{
	return ksu_uid_is_manager(from_kuid(&init_user_ns, current_uid()));
}

static bool bky_bind_manager_uid(u32 uid)
{
	unsigned long flags;
	u32 appid = uid % BKY_PER_USER_RANGE;
	bool changed = false, ok = false;

	if (uid < 10000U || appid < 10000U)
		return false;
	spin_lock_irqsave(&bky_manager_lock, flags);
	if (bky_manager_appid == BKY_INVALID_APPID) {
		bky_manager_appid = appid;
		changed = ok = true;
	} else if (bky_manager_appid == appid) {
		ok = true;
	}
	spin_unlock_irqrestore(&bky_manager_lock, flags);
	if (changed) {
		ksu_uid_policy_mark_changed();
		ksu_uid_policy_wake();
	}
	return ok;
}

bool ksu_try_bind_manager_appid(u32 uid) { return bky_bind_manager_uid(uid); }
bool ksu_try_bind_manager_appid_atomic(u32 uid) { return bky_bind_manager_uid(uid); }

static void bky_init_default_root(void)
{
	memset(&bky_default_root, 0, sizeof(bky_default_root));
	bky_default_root.uid = 0;
	bky_default_root.gid = 0;
	bky_default_root.groups_count = 1;
	bky_default_root.groups[0] = 0;
	bky_default_root.capabilities.effective = ~0ULL;
	bky_default_root.capabilities.permitted = ~0ULL;
	bky_default_root.capabilities.inheritable = ~0ULL;
	strscpy(bky_default_root.selinux_domain, BKY_DEFAULT_ROOT_DOMAIN,
		sizeof(bky_default_root.selinux_domain));
}

static bool bky_forbid_system_uid(uid_t uid)
{
	return uid < BKY_SHELL_UID && uid != BKY_SYSTEM_UID;
}

static bool bky_uid_policy_allow_su(uid_t uid, const struct ksu_app_profile *profile)
{
	if (bky_forbid_system_uid(uid))
		return false;
	if (ksu_uid_is_manager(uid) || (bky_allow_shell && uid == BKY_SHELL_UID))
		return true;
	return profile && profile->allow_su;
}

static bool bky_uid_policy_umount(uid_t uid, const struct ksu_app_profile *profile)
{
	if (ksu_uid_is_manager(uid))
		return false;
	if (!profile)
		return READ_ONCE(bky_default_nonroot.umount_modules) != 0;
	if (profile->allow_su)
		return false;
	if (profile->nrp_config.use_default)
		return READ_ONCE(bky_default_nonroot.umount_modules) != 0;
	return profile->nrp_config.profile.umount_modules != 0;
}

static void bky_release_perm(struct kref *ref)
{
	kfree_rcu(container_of(ref, struct bky_perm_data, ref), rcu);
}

void ksu_put_app_profile(struct ksu_app_profile *profile)
{
	if (profile)
		kref_put(&container_of(profile, struct bky_perm_data, profile)->ref, bky_release_perm);
}

struct ksu_app_profile *ksu_get_app_profile(uid_t uid)
{
	struct bky_perm_data *p = NULL;
	bool found, dead;

	do {
		found = dead = false;
		rcu_read_lock();
		hash_for_each_possible_rcu(bky_allow_table, p, node, uid) {
			if ((uid_t)p->profile.curr_uid == uid) {
				if (kref_get_unless_zero(&p->ref))
					found = true;
				else
					dead = true;
				break;
			}
		}
		rcu_read_unlock();
	} while (dead);
	return found ? &p->profile : NULL;
}

static bool bky_profile_valid(const struct ksu_app_profile *p)
{
	if (!p || p->version != KSU_APP_PROFILE_VER || p->allow_su > 1U)
		return false;
	if (strnlen(p->key, sizeof(p->key)) >= sizeof(p->key))
		return false;
	if (p->allow_su) {
		if (p->rp_config.profile.groups_count > KSU_MAX_GROUPS)
			return false;
		if (!p->rp_config.use_default &&
		    (strnlen(p->rp_config.profile.selinux_domain, KSU_SELINUX_DOMAIN) == 0 ||
		     strnlen(p->rp_config.profile.selinux_domain, KSU_SELINUX_DOMAIN) >= KSU_SELINUX_DOMAIN))
			return false;
	}
	return true;
}

void ksu_uid_policy_mark_changed(void) { atomic64_inc(&bky_policy_generation); }
void ksu_uid_policy_wake(void) { wake_up_interruptible_poll(&bky_policy_wait, EPOLLIN | EPOLLRDNORM); }
u64 ksu_uid_policy_generation_get(void) { return (u64)atomic64_read(&bky_policy_generation); }

int ksu_set_app_profile(struct ksu_app_profile *profile)
{
	struct bky_perm_data *p = NULL, *np;
	int ret = 0;
	bool changed = false;

	if (!bky_profile_valid(profile) || profile->curr_uid < 0)
		return -EINVAL;
	if ((uid_t)profile->curr_uid == BKY_UID_PRESERVE && strcmp(profile->key, "$") != 0)
		return -EINVAL;
	np = kzalloc(sizeof(*np), GFP_KERNEL);
	if (!np)
		return -ENOMEM;
	kref_init(&np->ref);
	memcpy(&np->profile, profile, sizeof(np->profile));

	mutex_lock(&ksu_uid_policy_mutex);
	hash_for_each_possible(bky_allow_table, p, node, (u32)profile->curr_uid) {
		if ((uid_t)p->profile.curr_uid == (uid_t)profile->curr_uid)
			break;
	}
	if (p) {
		changed = true;
		hlist_replace_rcu(&p->node, &np->node);
		kref_put(&p->ref, bky_release_perm);
	} else {
		if (bky_allow_count >= 0xFFFFU) {
			ret = -E2BIG;
			goto out;
		}
		hash_add_rcu(bky_allow_table, &np->node, (u32)profile->curr_uid);
		++bky_allow_count;
		changed = true;
	}
	if ((uid_t)profile->curr_uid == BKY_UID_PRESERVE)
		WRITE_ONCE(bky_default_nonroot.umount_modules,
			   profile->nrp_config.profile.umount_modules != 0);
	if (changed)
		ksu_uid_policy_mark_changed();
	np = NULL;
out:
	mutex_unlock(&ksu_uid_policy_mutex);
	kfree(np);
	if (changed) {
		ksu_uid_policy_wake();
		if (profile->allow_su && profile->curr_uid >= 10000)
			ksu_arm_uid_tasks((uid_t)profile->curr_uid, false);
	}
	return ret;
}

bool ksu_is_uid_granted_root(uid_t uid)
{
	struct bky_perm_data *p;
	bool ok = false;

	if (uid == 0)
		return ksu_current_is_ksu_root();
	if (bky_forbid_system_uid(uid))
		return false;
	if (bky_uid_policy_allow_su(uid, NULL))
		return true;
	rcu_read_lock();
	hash_for_each_possible_rcu(bky_allow_table, p, node, uid) {
		if ((uid_t)p->profile.curr_uid == uid && p->profile.allow_su) {
			ok = true;
			break;
		}
	}
	rcu_read_unlock();
	return ok;
}

bool ksu_is_allow_uid_for_current(uid_t uid)
{
	if (uid == BKY_SHELL_UID && !ksu_shell_su_allowed_for_current())
		return false;
	return ksu_is_uid_granted_root(uid);
}

bool ksu_is_allow_uid_atomic(uid_t uid) { return ksu_is_allow_uid_for_current(uid); }

bool ksu_uid_should_umount(uid_t uid)
{
	struct ksu_app_profile *profile = ksu_get_app_profile(uid);
	bool res = bky_uid_policy_umount(uid, profile);

	if (profile)
		ksu_put_app_profile(profile);
	return res;
}

void ksu_get_root_profile_into(uid_t uid, struct ksu_root_profile *out)
{
	struct bky_perm_data *p;
	bool found = false;

	if (!out)
		return;
	rcu_read_lock();
	hash_for_each_possible_rcu(bky_allow_table, p, node, uid) {
		if ((uid_t)p->profile.curr_uid == uid && p->profile.allow_su &&
		    !p->profile.rp_config.use_default) {
			memcpy(out, &p->profile.rp_config.profile, sizeof(*out));
			found = true;
			break;
		}
	}
	rcu_read_unlock();
	if (!found)
		memcpy(out, &bky_default_root, sizeof(*out));
}

u32 ksu_uid_policy_count(void)
{
	u32 n;

	mutex_lock(&ksu_uid_policy_mutex);
	n = bky_allow_count;
	mutex_unlock(&ksu_uid_policy_mutex);
	return n;
}

int ksu_get_allow_list(int *array, u16 length, u16 *out_length, u16 *out_total, bool allow)
{
	struct bky_perm_data *p;
	u16 i = 0, total = 0;
	int b;

	rcu_read_lock();
	hash_for_each_rcu(bky_allow_table, b, p, node) {
		if ((bool)p->profile.allow_su == allow) {
			uid_t uid = (uid_t)p->profile.curr_uid;
			if (uid == BKY_UID_PRESERVE)
				continue;
			if (length && i < length)
				array[i++] = (int)uid;
			total++;
		}
	}
	rcu_read_unlock();
	if (out_length)
		*out_length = i;
	if (out_total)
		*out_total = total;
	return 0;
}

int ksu_uid_policy_snapshot(struct ksu_get_uid_policy_snapshot_cmd *cmd,
			    struct ksu_uid_policy *entries)
{
	struct bky_perm_data *p;
	u32 count = 0;
	int b;

	mutex_lock(&ksu_uid_policy_mutex);
	hash_for_each(bky_allow_table, b, p, node) {
		uid_t uid = (uid_t)p->profile.curr_uid;
		if (uid == BKY_UID_PRESERVE)
			continue;
		if (count < cmd->capacity && entries) {
			entries[count].uid = uid;
			entries[count].allow_su = bky_uid_policy_allow_su(uid, &p->profile) ? 1 : 0;
			entries[count].umount_modules = bky_uid_policy_umount(uid, &p->profile) ? 1 : 0;
			entries[count].reserved = 0;
		}
		count++;
	}
	cmd->generation = ksu_uid_policy_generation_get();
	cmd->count = count;
	cmd->manager_appid = ksu_get_manager_appid();
	cmd->default_umount_modules = READ_ONCE(bky_default_nonroot.umount_modules) ? 1 : 0;
	mutex_unlock(&ksu_uid_policy_mutex);
	return count > cmd->capacity ? -ENOSPC : 0;
}

static ssize_t bky_uid_event_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	struct bky_uid_reader *reader = file->private_data;
	struct ksu_uid_policy_event ev;
	int ret;

	if (!count)
		return 0;
	if (count < sizeof(ev))
		return -EINVAL;
	if (file->f_flags & O_NONBLOCK) {
		if (!mutex_trylock(&reader->read_mutex))
			return -EAGAIN;
	} else {
		ret = mutex_lock_interruptible(&reader->read_mutex);
		if (ret)
			return ret;
	}
	while (ksu_uid_policy_generation_get() == (u64)atomic64_read(&reader->generation)) {
		if (file->f_flags & O_NONBLOCK) {
			ret = -EAGAIN;
			goto out;
		}
		ret = wait_event_interruptible(bky_policy_wait,
					       ksu_uid_policy_generation_get() !=
					       (u64)atomic64_read(&reader->generation));
		if (ret)
			goto out;
	}
	ev.generation = ksu_uid_policy_generation_get();
	if (copy_to_user(buf, &ev, sizeof(ev))) {
		ret = -EFAULT;
		goto out;
	}
	atomic64_set(&reader->generation, (s64)ev.generation);
	ret = sizeof(ev);
out:
	mutex_unlock(&reader->read_mutex);
	return ret;
}

static __poll_t bky_uid_event_poll(struct file *file, poll_table *wait)
{
	struct bky_uid_reader *r = file->private_data;

	poll_wait(file, &bky_policy_wait, wait);
	return ksu_uid_policy_generation_get() != (u64)atomic64_read(&r->generation) ?
	       (EPOLLIN | EPOLLRDNORM) : 0;
}

static int bky_uid_event_release(struct inode *inode, struct file *file)
{
	kfree(file->private_data);
	return 0;
}

static const struct file_operations bky_uid_event_fops = {
	.owner = THIS_MODULE,
	.read = bky_uid_event_read,
	.poll = bky_uid_event_poll,
	.release = bky_uid_event_release,
};

int ksu_uid_policy_event_fd(void __user *uarg)
{
	struct ksu_get_uid_policy_event_fd_cmd cmd;
	struct bky_uid_reader *reader;
	int fd;

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;
	if (cmd.flags || cmd.reserved || cmd.generation > ksu_uid_policy_generation_get())
		return -EINVAL;
	reader = kzalloc(sizeof(*reader), GFP_KERNEL);
	if (!reader)
		return -ENOMEM;
	mutex_init(&reader->read_mutex);
	atomic64_set(&reader->generation, (s64)cmd.generation);
	fd = anon_inode_getfd("[ksu_uid_policy]", &bky_uid_event_fops, reader,
			      O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		kfree(reader);
	return fd;
}

static int bky_persist_read(const char *path, u8 *buf, size_t cap, size_t *out_len)
{
	const struct cred *old;
	struct file *fp;
	loff_t off = 0;
	size_t total = 0;
	int rc = 0;

	if (!bky_persist_cred)
		return -ENODEV;
	old = override_creds(bky_persist_cred);
	hkip_update_xid_root(bky_persist_cred);
	fp = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(fp)) { rc = (int)PTR_ERR(fp); goto out_cred; }
	while (total < cap) {
		ssize_t n = kernel_read(fp, buf + total, cap - total, &off);
		if (n < 0) { rc = (int)n; break; }
		if (!n) break;
		total += (size_t)n;
	}
	filp_close(fp, NULL);
out_cred:
	revert_creds(old);
	hkip_update_xid_root(old);
	if (!rc) *out_len = total;
	return rc;
}

int ksu_read_internal_file(const char *path, u8 *buf, size_t cap, size_t *out_len)
{
	return bky_persist_read(path, buf, cap, out_len);
}

static int bky_persist_write(const u8 *buf, size_t len)
{
	const struct cred *old;
	struct file *fp;
	loff_t off = 0;
	size_t done = 0;
	int rc = 0;

	if (!bky_persist_cred)
		return -ENODEV;
	old = override_creds(bky_persist_cred);
	hkip_update_xid_root(bky_persist_cred);
	fp = filp_open(BKY_ALLOWLIST_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (IS_ERR(fp)) { rc = (int)PTR_ERR(fp); goto out_cred; }
	while (done < len) {
		ssize_t n = kernel_write(fp, buf + done, len - done, &off);
		if (n <= 0) { rc = n < 0 ? (int)n : -EIO; break; }
		done += (size_t)n;
	}
	filp_close(fp, NULL);
out_cred:
	revert_creds(old);
	hkip_update_xid_root(old);
	return rc;
}

int ksu_policy_save(void)
{
	u32 magic = BKY_ALLOWLIST_MAGIC, version = BKY_ALLOWLIST_VERSION;
	struct bky_perm_data *p;
	u8 *buf;
	size_t cap, off = 8;
	int b, rc;

	mutex_lock(&bky_persist_lock);
	mutex_lock(&ksu_uid_policy_mutex);
	cap = 8 + (size_t)bky_allow_count * sizeof(struct ksu_app_profile);
	buf = kvzalloc(cap, GFP_KERNEL);
	if (!buf) { mutex_unlock(&ksu_uid_policy_mutex); mutex_unlock(&bky_persist_lock); return -ENOMEM; }
	memcpy(buf, &magic, 4);
	memcpy(buf + 4, &version, 4);
	hash_for_each(bky_allow_table, b, p, node) {
		if (off + sizeof(p->profile) > cap) break;
		memcpy(buf + off, &p->profile, sizeof(p->profile));
		off += sizeof(p->profile);
	}
	mutex_unlock(&ksu_uid_policy_mutex);
	rc = bky_persist_write(buf, off);
	kvfree(buf);
	mutex_unlock(&bky_persist_lock);
	return rc;
}

int ksu_policy_load(void)
{
	u8 *buf;
	size_t len = 0, n, i;
	u32 magic;

	if (!bky_persist_cred)
		return -ENODEV;
	buf = vmalloc(BKY_PERSIST_MAX_SIZE);
	if (!buf)
		return -ENOMEM;
	if (bky_persist_read(BKY_ALLOWLIST_PATH, buf, BKY_PERSIST_MAX_SIZE, &len) == 0 && len >= 8) {
		memcpy(&magic, buf, 4);
		if (magic == BKY_ALLOWLIST_MAGIC) {
			const struct ksu_app_profile *ps = (const struct ksu_app_profile *)(buf + 8);
			n = (len - 8) / sizeof(struct ksu_app_profile);
			for (i = 0; i < n; i++) {
				struct ksu_app_profile tmp;
				memcpy(&tmp, &ps[i], sizeof(tmp));
				if (bky_profile_valid(&tmp))
					(void)ksu_set_app_profile(&tmp);
			}
		}
	}
	vfree(buf);
	return 0;
}

const struct cred *ksu_persist_cred_get(void) { return bky_persist_cred; }

int ksu_policy_init(void)
{
	bky_init_default_root();
	ksu_manager_init();
	mutex_lock(&ksu_uid_policy_mutex);
	bky_allow_count = 0;
	hash_init(bky_allow_table);
	mutex_unlock(&ksu_uid_policy_mutex);

	bky_persist_cred = prepare_creds();
	if (!bky_persist_cred)
		return -ENOMEM;
	bky_persist_cred->uid = bky_persist_cred->suid = bky_persist_cred->euid = bky_persist_cred->fsuid = GLOBAL_ROOT_UID;
	bky_persist_cred->gid = bky_persist_cred->sgid = bky_persist_cred->egid = bky_persist_cred->fsgid = GLOBAL_ROOT_GID;
	bky_persist_cred->securebits = 0;
	bky_persist_cred->cap_inheritable = bky_persist_cred->cap_permitted = CAP_FULL_SET;
	bky_persist_cred->cap_effective = bky_persist_cred->cap_bset = bky_persist_cred->cap_ambient = CAP_FULL_SET;
	if (ksu_selinux_set_cred_ctx(bky_persist_cred, BKY_DEFAULT_ROOT_DOMAIN))
		(void)ksu_selinux_set_cred_ctx(bky_persist_cred, "u:r:init:s0");
	(void)ksu_policy_load();
	return 0;
}

void ksu_policy_exit(void)
{
	struct bky_perm_data *p;
	struct hlist_node *tmp;
	int b;

	mutex_lock(&ksu_uid_policy_mutex);
	hash_for_each_safe(bky_allow_table, b, tmp, p, node) { hlist_del_rcu(&p->node); kref_put(&p->ref, bky_release_perm); }
	bky_allow_count = 0;
	mutex_unlock(&ksu_uid_policy_mutex);
	synchronize_rcu();
	if (bky_persist_cred) { put_cred(bky_persist_cred); bky_persist_cred = NULL; }
}
