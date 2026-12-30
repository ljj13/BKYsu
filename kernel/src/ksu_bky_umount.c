// SPDX-License-Identifier: GPL-2.0
/* kernel_umount: try_umount list & zygote-child setuid unmount for BKY-W20N. */
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "ksu_bky_internal.h"

struct bky_mount_entry {
	struct list_head list;
	char *umountable;
	u32 flags;
};

static LIST_HEAD(bky_mount_list);
static DECLARE_RWSEM(bky_mount_lock);
static int (*bky_path_umount_fn)(struct path *path, int flags);

static noinline int __nocfi bky_call_path_umount(struct path *path, int flags)
{
	return bky_path_umount_fn(path, flags);
}

int ksu_umount_init(void)
{
	unsigned long a = kallsyms_lookup_name("path_umount");

	bky_path_umount_fn = a ? (void *)a : NULL;
	return 0;
}

void ksu_umount_exit(void)
{
	struct bky_mount_entry *e, *tmp;

	down_write(&bky_mount_lock);
	list_for_each_entry_safe(e, tmp, &bky_mount_list, list) {
		list_del(&e->list);
		kfree(e->umountable);
		kfree(e);
	}
	up_write(&bky_mount_lock);
}

int ksu_umount_ctl(void __user *arg)
{
	struct ksu_add_try_umount_cmd cmd;
	struct bky_mount_entry *e, *tmp, *ne;
	char buf[256];
	long len;

	if (copy_from_user(&cmd, arg, sizeof(cmd)))
		return -EFAULT;
	if (cmd.mode == KSU_UMOUNT_WIPE) {
		ksu_umount_exit();
		return 0;
	}
	if (!cmd.arg)
		return -EINVAL;
	len = strncpy_from_user(buf, (const char __user *)(uintptr_t)cmd.arg, sizeof(buf));
	if (len <= 0)
		return len ? (int)len : -EFAULT;
	buf[sizeof(buf) - 1] = '\0';
	if (cmd.mode == KSU_UMOUNT_ADD) {
		ne = kzalloc(sizeof(*ne), GFP_KERNEL);
		if (!ne)
			return -ENOMEM;
		ne->umountable = kstrdup(buf, GFP_KERNEL);
		if (!ne->umountable) {
			kfree(ne);
			return -ENOMEM;
		}
		ne->flags = cmd.flags;
		down_write(&bky_mount_lock);
		list_for_each_entry(e, &bky_mount_list, list) {
			if (!strcmp(e->umountable, buf)) {
				up_write(&bky_mount_lock);
				kfree(ne->umountable);
				kfree(ne);
				return -EEXIST;
			}
		}
		list_add(&ne->list, &bky_mount_list);
		up_write(&bky_mount_lock);
		return 0;
	}
	if (cmd.mode == KSU_UMOUNT_DEL) {
		down_write(&bky_mount_lock);
		list_for_each_entry_safe(e, tmp, &bky_mount_list, list) {
			if (!strcmp(e->umountable, buf)) {
				list_del(&e->list);
				kfree(e->umountable);
				kfree(e);
			}
		}
		up_write(&bky_mount_lock);
		return 0;
	}
	return -EINVAL;
}

extern const struct cred *ksu_persist_cred_get(void);

static bool bky_is_app_uid(uid_t uid)
{
	uid_t appid = uid % 100000U;

	return (appid >= 10000U && appid <= 29999U) ||
	       (appid >= 99000U && appid <= 99999U);
}

void ksu_umount_handle_setuid(uid_t new_uid)
{
	struct bky_mount_entry *e;
	const struct cred *old, *root;
	u32 sid = 0;

	if (!ksu_feature_kernel_umount() || !bky_path_umount_fn)
		return;
	if (!bky_is_app_uid(new_uid) && new_uid != 1053U)
		return;
	if (!ksu_uid_should_umount(new_uid))
		return;
	if (!ksu_selinux_cred_sid(current_cred(), &sid) || !sid ||
	    sid != ksu_selinux_zygote_sid())
		return;
	root = ksu_persist_cred_get();
	if (!root)
		return;
	old = override_creds(root);
	hkip_update_xid_root(root);
	down_read(&bky_mount_lock);
	list_for_each_entry(e, &bky_mount_list, list) {
		struct path path;

		if (kern_path(e->umountable, 0, &path))
			continue;
		(void)bky_call_path_umount(&path, (int)e->flags);
	}
	up_read(&bky_mount_lock);
	revert_creds(old);
	hkip_update_xid_root(old);
}

int ksu_nuke_ext4_sysfs(const char *mnt)
{
	(void)mnt;
	return -EOPNOTSUPP;
}
