// SPDX-License-Identifier: GPL-2.0
/* KernelSU feature registry and .feature_config loader for BKY-W20N. */
#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ksu_bky_internal.h"

#define BKY_FEATURE_CONFIG_MAGIC   0x7f4b5355U
#define BKY_FEATURE_CONFIG_VERSION 1U
#define BKY_FEATURE_CONFIG_MAX_LEN 4096U
#define BKY_ADB_ROOT_LIB_PATH      "/data/adb/ksu/lib/libadbroot.so"
#define BKY_MAX_ANCESTOR_DEPTH     128

static atomic_t bky_feat_su_compat      = ATOMIC_INIT(1);
static atomic_t bky_feat_kernel_umount  = ATOMIC_INIT(1);
static atomic_t bky_feat_adb_root       = ATOMIC_INIT(0);
static atomic_t bky_feat_adb_root_lib   = ATOMIC_INIT(0);
static atomic_t bky_feat_shell_adb_only = ATOMIC_INIT(0);

static u32 bky_rd32(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 bky_rd64(const u8 *p)
{
	return (u64)bky_rd32(p) | ((u64)bky_rd32(p + 4) << 32);
}

static int bky_adb_root_probe_lib(void)
{
	struct path path;

	if (kern_path(BKY_ADB_ROOT_LIB_PATH, 0, &path))
		return 0;
	path_put(&path);
	return 1;
}

void ksu_feature_adb_root_refresh(void)
{
	int ok = atomic_read(&bky_feat_adb_root) ? bky_adb_root_probe_lib() : 0;

	atomic_set(&bky_feat_adb_root_lib, ok);
}

int ksu_feature_adb_root_set(u64 value)
{
	bool en = value != 0;

	atomic_set(&bky_feat_adb_root, en ? 1 : 0);
	atomic_set(&bky_feat_adb_root_lib, en ? bky_adb_root_probe_lib() : 0);
	return 0;
}

bool ksu_feature_su_compat(void) { return atomic_read(&bky_feat_su_compat) != 0; }
bool ksu_feature_su_compat_atomic(void) { return atomic_read(&bky_feat_su_compat) != 0; }
void ksu_feature_su_compat_set(bool en) { atomic_set(&bky_feat_su_compat, en ? 1 : 0); }

bool ksu_feature_kernel_umount(void) { return atomic_read(&bky_feat_kernel_umount) != 0; }
void ksu_feature_kernel_umount_set(bool en) { atomic_set(&bky_feat_kernel_umount, en ? 1 : 0); }

bool ksu_feature_adb_root(void) { return atomic_read(&bky_feat_adb_root) != 0; }
bool ksu_feature_adb_root_active_atomic(void)
{
	return atomic_read(&bky_feat_adb_root) != 0 &&
	       atomic_read(&bky_feat_adb_root_lib) != 0;
}

bool ksu_feature_shell_adb_only(void) { return atomic_read(&bky_feat_shell_adb_only) != 0; }
void ksu_feature_shell_adb_only_set(bool en) { atomic_set(&bky_feat_shell_adb_only, en ? 1 : 0); }

static bool bky_has_trusted_ancestor(void)
{
	struct task_struct *t = current;
	u32 adbd_sid = ksu_selinux_adbd_sid();
	bool found = false;
	int depth = 0;

	rcu_read_lock();
	while (t && depth < BKY_MAX_ANCESTOR_DEPTH) {
		const struct cred *cred;
		u32 sid = 0;

		if (ksu_task_is_ksu_root(t)) {
			found = true;
			break;
		}
		cred = (const struct cred *)READ_ONCE(BKY_TASK_PTR(t, BKY_TASK_REAL_CRED));
		if (adbd_sid && cred && ksu_selinux_cred_sid(cred, &sid) && sid == adbd_sid) {
			found = true;
			break;
		}
		if (t == &init_task || bky_task_pid_nr(t) == 1U)
			break;
		{
			struct task_struct *parent =
				(struct task_struct *)READ_ONCE(BKY_TASK_PTR(t, BKY_TASK_REAL_PARENT));
			if (!parent || parent == t)
				break;
			t = parent;
		}
		depth++;
	}
	rcu_read_unlock();
	return found;
}

bool ksu_shell_su_allowed_for_current(void)
{
	if (!atomic_read(&bky_feat_shell_adb_only))
		return true;
	return bky_has_trusted_ancestor();
}

u64 ksu_feature_get(u32 id, u8 *supported)
{
	u8 sup = 1;
	u64 value = 0;

	switch (id) {
	case KSU_FEATURE_SU_COMPAT: value = ksu_feature_su_compat() ? 1 : 0; break;
	case KSU_FEATURE_KERNEL_UMOUNT: value = ksu_feature_kernel_umount() ? 1 : 0; break;
	case KSU_FEATURE_SULOG: value = ksu_sulog_enabled() ? 1 : 0; break;
	case KSU_FEATURE_ADB_ROOT: ksu_feature_adb_root_refresh(); value = ksu_feature_adb_root() ? 1 : 0; break;
	case KSU_FEATURE_SELINUX_HIDE: value = ksu_selinux_hide_enabled() ? 1 : 0; break;
	case KSU_FEATURE_SHELL_SU_ADB_ONLY: value = ksu_feature_shell_adb_only() ? 1 : 0; break;
	default: sup = 0; break;
	}
	if (supported)
		*supported = sup ? KSU_FEATURE_FLAG_SUPPORTED : 0;
	return value;
}

int ksu_feature_set(u32 id, u64 value)
{
	switch (id) {
	case KSU_FEATURE_SU_COMPAT: ksu_feature_su_compat_set(value != 0); return 0;
	case KSU_FEATURE_KERNEL_UMOUNT: ksu_feature_kernel_umount_set(value != 0); return 0;
	case KSU_FEATURE_SULOG: ksu_sulog_set_enabled(value != 0); return 0;
	case KSU_FEATURE_ADB_ROOT: return ksu_feature_adb_root_set(value);
	case KSU_FEATURE_SELINUX_HIDE: return ksu_selinux_hide_set(value != 0);
	case KSU_FEATURE_SHELL_SU_ADB_ONLY: ksu_feature_shell_adb_only_set(value != 0); return 0;
	default: return -EOPNOTSUPP;
	}
}

void ksu_features_load_config(void)
{
	u8 *buf;
	size_t len = 0;
	u32 magic, version, count, i;

	buf = kmalloc(BKY_FEATURE_CONFIG_MAX_LEN, GFP_KERNEL);
	if (!buf)
		return;
	if (ksu_read_internal_file(BKY_FEATURE_CONFIG_PATH, buf,
				   BKY_FEATURE_CONFIG_MAX_LEN, &len) == 0 &&
	    len >= 12) {
		magic = bky_rd32(buf);
		version = bky_rd32(buf + 4);
		count = bky_rd32(buf + 8);
		if (magic == BKY_FEATURE_CONFIG_MAGIC &&
		    version == BKY_FEATURE_CONFIG_VERSION &&
		    count <= 32 && len == 12U + (size_t)count * 12U) {
			for (i = 0; i < count; i++) {
				u32 id = bky_rd32(buf + 12 + (size_t)i * 12);
				u64 val = bky_rd64(buf + 16 + (size_t)i * 12);
				(void)ksu_feature_set(id, val);
			}
		}
	}
	kfree(buf);
}

int ksu_features_init(void)
{
	atomic_set(&bky_feat_su_compat, 1);
	atomic_set(&bky_feat_kernel_umount, 1);
	atomic_set(&bky_feat_adb_root, 0);
	atomic_set(&bky_feat_adb_root_lib, 0);
	atomic_set(&bky_feat_shell_adb_only, 0);
	ksu_sulog_init();
	return 0;
}

void ksu_features_exit(void)
{
	ksu_selinux_hide_exit();
	ksu_sulog_exit();
}
