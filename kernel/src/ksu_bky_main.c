// SPDX-License-Identifier: GPL-2.0
/*
 * BKYsu v1.0.0 kernel module for BKY-W20N (Linux 5.10.43, KernelSU UAPI 7):
 * module entry point and supercall dispatcher. It is built out-of-tree and
 * loaded late as bkyksu_remote.ko.
 */
#include <linux/anon_inodes.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include "ksu_bky_internal.h"

static long (*bky_sys_setpgid_fn)(const struct pt_regs *regs);
static const struct file_operations bky_driver_fops;

static noinline long __nocfi bky_call_sys_setpgid(const struct pt_regs *regs)
{
	return bky_sys_setpgid_fn ? bky_sys_setpgid_fn(regs) : -ENOSYS;
}

static inline u32 bky_cur_uid(void) { return from_kuid(&init_user_ns, current_uid()); }
static inline bool bky_is_root(void) { return bky_cur_uid() == 0; }
static inline bool bky_is_manager(void) { return ksu_is_manager_current(); }
static inline bool bky_manager_or_root(void) { return bky_is_root() || bky_is_manager(); }
static inline bool bky_allowed_for_su(void)
{
	uid_t uid = (uid_t)bky_cur_uid();
	return bky_is_manager() || bky_is_root() || ksu_is_allow_uid_for_current(uid);
}

int ksu_install_driver_fd(u32 flags, int *out_fd)
{
	const char *name = (flags & 2U) ? KSU_BKY_SU_DRIVER_ANON : KSU_BKY_DRIVER_ANON_NAME;
	int fd = anon_inode_getfd(name, &bky_driver_fops, NULL,
				  O_RDWR | ((flags & 1U) ? O_CLOEXEC : 0));

	if (out_fd)
		*out_fd = fd;
	return fd;
}

static int bky_get_info(void __user *uarg, bool legacy)
{
	struct ksu_get_info_cmd info;
	struct ksu_get_info_legacy_cmd old;
	u32 flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD;

	if (bky_is_manager())
		flags |= KSU_GET_INFO_FLAG_MANAGER;
	memset(&info, 0, sizeof(info));
	info.version = KERNEL_SU_VERSION;
	info.flags = flags;
	info.features = KSU_FEATURE_MAX;
	info.uapi_version = KERNEL_SU_UAPI_VERSION;
	pr_info("bkyksu: QUERY %s pid=%d uid=%u flags=0x%x version=%u uapi=%u\n",
		legacy ? "GET_INFO_LEGACY" : "GET_INFO", current->pid,
		from_kuid(&init_user_ns, current_euid()), flags,
		info.version, info.uapi_version);
	if (legacy) {
		old.version = info.version;
		old.flags = info.flags;
		old.features = info.features;
		return copy_to_user(uarg, &old, sizeof(old)) ? -EFAULT : 0;
	}
	return copy_to_user(uarg, &info, sizeof(info)) ? -EFAULT : 0;
}

static int bky_report_event(void __user *uarg)
{
	static DEFINE_MUTEX(lock);
	static bool services_started;
	struct ksu_report_event_cmd cmd;
	int ret = 0;

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;
	mutex_lock(&lock);
	if (cmd.event == KSU_EVENT_POST_FS_DATA)
		services_started = false;
	else if (cmd.event == KSU_EVENT_SERVICES && !services_started) {
		services_started = true;
		ret = 1;
	}
	mutex_unlock(&lock);
	return ret;
}

static int bky_set_sepolicy(void __user *uarg)
{
	struct ksu_set_sepolicy_cmd cmd;
	long ret;

	if (copy_from_user(&cmd, uarg, sizeof(cmd)))
		return -EFAULT;
	ret = ksu_bky_sepolicy_apply((void __user *)(unsigned long)cmd.data,
				     cmd.data_len);
	pr_info("bkyksu: SET_SEPOLICY len=%llu data=%px -> %ld\n",
		(unsigned long long)cmd.data_len,
		(void *)(unsigned long)cmd.data, ret);
	return (int)ret;
}

static int bky_check_safemode(void __user *uarg)
{
	struct ksu_check_safemode_cmd cmd = { .in_safe_mode = 0 };
	return copy_to_user(uarg, &cmd, sizeof(cmd)) ? -EFAULT : 0;
}

static int bky_check_fastbootd(void __user *uarg)
{
	struct ksu_check_fastbootd_cmd cmd = { .requested = 0 };
	return copy_to_user(uarg, &cmd, sizeof(cmd)) ? -EFAULT : 0;
}

static int bky_get_allow_list_new(void __user *uarg, bool allow)
{
	struct ksu_new_get_allow_list_cmd hdr;
	u32 *arr = NULL;
	u16 out = 0, total = 0;
	int rc = 0;

	if (copy_from_user(&hdr, uarg, sizeof(hdr)))
		return -EFAULT;
	if (hdr.count) {
		arr = kmalloc_array(hdr.count, sizeof(u32), GFP_KERNEL);
		if (!arr) return -ENOMEM;
	}
	ksu_get_allow_list((int *)arr, hdr.count, &out, &total, allow);
	hdr.count = out;
	hdr.total_count = total;
	if (copy_to_user(uarg, &hdr, sizeof(hdr)) ||
	    (out && arr && copy_to_user((u8 __user *)uarg + sizeof(hdr), arr, (size_t)out * sizeof(u32))))
		rc = -EFAULT;
	kfree(arr);
	return rc;
}

static int bky_get_allow_list_legacy(void __user *uarg, bool allow)
{
	struct ksu_get_allow_list_cmd *cmd = kzalloc(sizeof(*cmd), GFP_KERNEL);
	int *arr = kmalloc_array(128, sizeof(int), GFP_KERNEL);
	u16 out = 0;
	int rc = 0;

	if (!cmd || !arr) { kfree(cmd); kfree(arr); return -ENOMEM; }
	ksu_get_allow_list(arr, 128, &out, NULL, allow);
	cmd->count = out;
	cmd->allow = allow ? 1 : 0;
	if ((out && copy_to_user(cmd->uids, arr, (size_t)out * sizeof(u32))) ||
	    copy_to_user(uarg, cmd, sizeof(*cmd)))
		rc = -EFAULT;
	kfree(arr);
	kfree(cmd);
	return rc;
}

static int bky_uid_granted_root(void __user *uarg)
{
	struct ksu_uid_granted_root_cmd cmd;

	if (copy_from_user(&cmd, uarg, sizeof(cmd))) return -EFAULT;
	cmd.granted = ksu_is_uid_granted_root((uid_t)cmd.uid) ? 1 : 0;
	return copy_to_user(uarg, &cmd, sizeof(cmd)) ? -EFAULT : 0;
}

static int bky_uid_should_umount(void __user *uarg)
{
	struct ksu_uid_should_umount_cmd cmd;

	if (copy_from_user(&cmd, uarg, sizeof(cmd))) return -EFAULT;
	cmd.should_umount = ksu_uid_should_umount((uid_t)cmd.uid) ? 1 : 0;
	return copy_to_user(uarg, &cmd, sizeof(cmd)) ? -EFAULT : 0;
}

static int bky_get_manager_appid(void __user *uarg)
{
	struct ksu_get_manager_appid_cmd cmd = { .appid = ksu_get_manager_appid() };
	return copy_to_user(uarg, &cmd, sizeof(cmd)) ? -EFAULT : 0;
}

static int bky_get_app_profile(void __user *uarg)
{
	struct ksu_app_profile *req = kmalloc(sizeof(*req), GFP_KERNEL), *found;
	int rc = 0;

	if (!req) return -ENOMEM;
	if (copy_from_user(req, uarg, sizeof(*req))) { kfree(req); return -EFAULT; }
	found = ksu_get_app_profile((uid_t)req->curr_uid);
	if (!found) rc = -ENOENT;
	else {
		memcpy(req, found, sizeof(*req));
		ksu_put_app_profile(found);
		if (copy_to_user(uarg, req, sizeof(*req))) rc = -EFAULT;
	}
	kfree(req);
	return rc;
}

static int bky_set_app_profile(void __user *uarg)
{
	struct ksu_app_profile *req = kmalloc(sizeof(*req), GFP_KERNEL);
	int rc;

	if (!req) return -ENOMEM;
	if (copy_from_user(req, uarg, sizeof(*req))) { kfree(req); return -EFAULT; }
	rc = ksu_set_app_profile(req);
	kfree(req);
	if (!rc) (void)ksu_policy_save();
	return rc;
}

static int bky_get_feature(void __user *uarg)
{
	struct ksu_get_feature_cmd cmd;
	u8 sup = 0;

	if (copy_from_user(&cmd, uarg, sizeof(cmd))) return -EFAULT;
	cmd.value = ksu_feature_get(cmd.feature_id, &sup);
	cmd.supported = sup;
	return copy_to_user(uarg, &cmd, sizeof(cmd)) ? -EFAULT : 0;
}

static int bky_set_feature(void __user *uarg)
{
	struct ksu_set_feature_cmd cmd;
	if (copy_from_user(&cmd, uarg, sizeof(cmd))) return -EFAULT;
	return ksu_feature_set(cmd.feature_id, cmd.value);
}

static int bky_get_wrapper_fd(void __user *uarg)
{
	struct ksu_get_wrapper_fd_cmd cmd;
	if (copy_from_user(&cmd, uarg, sizeof(cmd))) return -EFAULT;
	return ksu_install_file_wrapper((int)cmd.fd);
}

static int bky_manage_mark(void __user *uarg)
{
	struct ksu_manage_mark_cmd cmd;
	int ret = 0;

	if (copy_from_user(&cmd, uarg, sizeof(cmd))) return -EFAULT;
	if (cmd.operation == KSU_MARK_GET) {
		ret = ksu_get_task_marked(cmd.pid);
		if (ret < 0) return ret;
		cmd.result = (u32)ret;
	} else if (cmd.operation == KSU_MARK_MARK || cmd.operation == KSU_MARK_UNMARK) {
		if (cmd.pid != 0) {
			ret = ksu_set_task_marked_pid(cmd.pid, cmd.operation == KSU_MARK_MARK);
			if (ret < 0) return ret;
		}
		cmd.result = 0;
	} else if (cmd.operation == KSU_MARK_REFRESH) {
		cmd.result = 0;
	} else {
		return -EINVAL;
	}
	return copy_to_user(uarg, &cmd, sizeof(cmd)) ? -EFAULT : 0;
}

static long bky_lookup_symbols(void __user *uarg)
{
	struct ksu_lookup_symbols_cmd cmd;
	u64 __user *unames, *uaddrs;
	u64 i;
	int found = 0;
	char namebuf[256];

	if (copy_from_user(&cmd, uarg, sizeof(cmd))) return -EFAULT;
	if (cmd.flags || !cmd.count || cmd.count > KSU_LOOKUP_SYMBOLS_MAX) return -EINVAL;
	unames = (u64 __user *)(uintptr_t)cmd.names;
	uaddrs = (u64 __user *)(uintptr_t)cmd.addrs;
	for (i = 0; i < cmd.count; i++) {
		u64 nptr = 0;
		unsigned long addr = 0;
		long n;
		if (get_user(nptr, unames + i)) return -EFAULT;
		if (nptr) {
			n = strncpy_from_user(namebuf, (const char __user *)(uintptr_t)nptr, sizeof(namebuf));
			if (n < 0) return n;
			namebuf[sizeof(namebuf) - 1] = '\0';
			if (n > 0) addr = kallsyms_lookup_name(namebuf);
			if (addr) found++;
		}
		if (put_user((u64)addr, uaddrs + i)) return -EFAULT;
	}
	return found;
}

static int bky_get_uid_policy_snapshot(void __user *uarg)
{
	struct ksu_get_uid_policy_snapshot_cmd cmd;
	struct ksu_uid_policy *entries = NULL;
	u32 cap;
	int ret;

	if (copy_from_user(&cmd, uarg, sizeof(cmd))) return -EFAULT;
	if (cmd.reserved[0] || cmd.reserved[1] || cmd.reserved[2]) return -EINVAL;
	cap = min_t(u32, cmd.capacity, 0xFFFFU);
	if (cap) {
		entries = kvmalloc_array(cap, sizeof(*entries), GFP_KERNEL);
		if (!entries) return -ENOMEM;
	}
	ret = ksu_uid_policy_snapshot(&cmd, entries);
	if (!ret && cmd.count && entries &&
	    copy_to_user((void __user *)(uintptr_t)cmd.entries, entries, (size_t)cmd.count * sizeof(*entries)))
		ret = -EFAULT;
	if (!ret && copy_to_user(uarg, &cmd, sizeof(cmd)))
		ret = -EFAULT;
	kvfree(entries);
	return ret;
}

static int bky_set_init_pgrp(void)
{
	struct pt_regs regs;

	if (!bky_sys_setpgid_fn)
		return -ENOSYS;
	memset(&regs, 0, sizeof(regs));
	regs.regs[0] = 0;
	regs.regs[1] = 1;
	return (int)bky_call_sys_setpgid(&regs);
}

static long bky_core_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case KSU_IOCTL_GRANT_ROOT: {
		int grc;

		if (!bky_allowed_for_su()) {
			pr_info("bkyksu: GRANT_ROOT denied pid=%d comm=%s\n", current->pid, current->comm);
			return -EPERM;
		}
		ksu_bky_repair_ksud_labels();
		grc = ksu_escape_with_root_profile();
		pr_info("bkyksu: GRANT_ROOT pid=%d rc=%d uid=%u\n", current->pid, grc,
			from_kuid(&init_user_ns, current_euid()));
		return grc;
	}
	case KSU_IOCTL_GET_INFO: return bky_get_info(uarg, false);
	case KSU_IOCTL_GET_INFO_LEGACY: return bky_get_info(uarg, true);
	case KSU_IOCTL_REPORT_EVENT: return bky_manager_or_root() ? bky_report_event(uarg) : -EPERM;
	case KSU_IOCTL_SET_SEPOLICY: return bky_manager_or_root() ? bky_set_sepolicy(uarg) : -EPERM;
	case KSU_IOCTL_CHECK_SAFEMODE: return bky_check_safemode(uarg);
	case KSU_IOCTL_CHECK_FASTBOOTD: return bky_manager_or_root() ? bky_check_fastbootd(uarg) : -EPERM;
	case KSU_IOCTL_NEW_GET_ALLOW_LIST: return bky_manager_or_root() ? bky_get_allow_list_new(uarg, true) : -EPERM;
	case KSU_IOCTL_NEW_GET_DENY_LIST: return bky_manager_or_root() ? bky_get_allow_list_new(uarg, false) : -EPERM;
	case KSU_IOCTL_GET_ALLOW_LIST: return bky_manager_or_root() ? bky_get_allow_list_legacy(uarg, true) : -EPERM;
	case KSU_IOCTL_GET_DENY_LIST: return bky_manager_or_root() ? bky_get_allow_list_legacy(uarg, false) : -EPERM;
	case KSU_IOCTL_UID_GRANTED_ROOT: return bky_manager_or_root() ? bky_uid_granted_root(uarg) : -EPERM;
	case KSU_IOCTL_UID_SHOULD_UMOUNT: return bky_manager_or_root() ? bky_uid_should_umount(uarg) : -EPERM;
	case KSU_IOCTL_GET_MANAGER_APPID: return bky_manager_or_root() ? bky_get_manager_appid(uarg) : -EPERM;
	case KSU_IOCTL_GET_APP_PROFILE: return bky_manager_or_root() ? bky_get_app_profile(uarg) : -EPERM;
	case KSU_IOCTL_SET_APP_PROFILE: return bky_manager_or_root() ? bky_set_app_profile(uarg) : -EPERM;
	case KSU_IOCTL_GET_FEATURE: return bky_manager_or_root() ? bky_get_feature(uarg) : -EPERM;
	case KSU_IOCTL_SET_FEATURE: return bky_manager_or_root() ? bky_set_feature(uarg) : -EPERM;
	case KSU_IOCTL_GET_WRAPPER_FD: return bky_manager_or_root() ? bky_get_wrapper_fd(uarg) : -EPERM;
	case KSU_IOCTL_MANAGE_MARK: return bky_manager_or_root() ? bky_manage_mark(uarg) : -EPERM;
	case KSU_IOCTL_NUKE_EXT4_SYSFS: return -EOPNOTSUPP;
	case KSU_IOCTL_ADD_TRY_UMOUNT: return bky_manager_or_root() ? ksu_umount_ctl(uarg) : -EPERM;
	case KSU_IOCTL_SET_INIT_PGRP: return bky_is_root() ? bky_set_init_pgrp() : -EPERM;
	case KSU_IOCTL_GET_SULOG_FD: return bky_is_root() ? ksu_sulog_install_fd() : -EPERM;
	case KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT: if (!bky_is_root()) return -EPERM; ksu_disable_escape_current(); return 0;
	case KSU_IOCTL_LOOKUP_SYMBOLS: return bky_is_root() ? bky_lookup_symbols(uarg) : -EPERM;
	case KSU_IOCTL_GET_UID_POLICY_SNAPSHOT: return bky_manager_or_root() ? bky_get_uid_policy_snapshot(uarg) : -EPERM;
	case KSU_IOCTL_GET_UID_POLICY_EVENT_FD: return bky_manager_or_root() ? ksu_uid_policy_event_fd(uarg) : -EPERM;
	case BKY_IOCTL_REDELIVER: ksu_bky_repair_ksud_labels(); return ksu_arm_existing_tasks();
	case BKY_IOCTL_DAEMON_TO_SYSTEM: return bky_allowed_for_su() ? ksu_escape_with_root_ctx(BKY_DEFAULT_ROOT_DOMAIN) : -EPERM;
	case BKY_IOCTL_WORKER_INSTALLD: return bky_allowed_for_su() ? ksu_escape_with_root_ctx(BKY_WORKER_ROOT_DOMAIN) : -EPERM;
	default: return -ENOTTY;
	}
}

static const struct file_operations bky_driver_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = bky_core_ioctl,
	.compat_ioctl = bky_core_ioctl,
};

static int bky_dev_open(struct inode *inode, struct file *file)
{
	return from_kuid(&init_user_ns, current_euid()) == 0 ? 0 : -EPERM;
}

static long bky_dev_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case KSU_BKY_IOC_GET_INFO: {
		struct ksu_bky_dev_info info = {
			.version = KERNEL_SU_VERSION,
			.uapi_version = KERNEL_SU_UAPI_VERSION,
			.flags = KSU_GET_INFO_FLAG_LKM | KSU_GET_INFO_FLAG_LATE_LOAD,
			.feature_max = KSU_FEATURE_MAX,
			.allow_count = ksu_uid_policy_count(),
			.profile_count = ksu_uid_policy_count(),
			.manager_appid = ksu_get_manager_appid(),
			.policy_active = ksu_selinux_policy_active() ? 1 : 0,
		};
		return copy_to_user(uarg, &info, sizeof(info)) ? -EFAULT : 0;
	}
	case KSU_BKY_IOC_GET_DRIVER_FD: {
		struct ksu_bky_fd_req req;
		int fd;
		if (copy_from_user(&req, uarg, sizeof(req))) return -EFAULT;
		fd = ksu_install_driver_fd(req.flags, &fd);
		if (fd < 0) return fd;
		req.fd = fd;
		return copy_to_user(uarg, &req, sizeof(req)) ? -EFAULT : 0;
	}
	case KSU_BKY_IOC_GRANT_ROOT:
		return ksu_escape_with_root_profile();
	case KSU_BKY_IOC_SYNC_POLICY:
		ksu_selinux_policy_refresh();
		ksu_bky_repair_ksud_labels();
		return 0;
	default:
		return -ENOTTY;
	}
}

static const struct file_operations bky_dev_fops = {
	.owner = THIS_MODULE,
	.open = bky_dev_open,
	.unlocked_ioctl = bky_dev_ioctl,
	.compat_ioctl = bky_dev_ioctl,
};

static struct miscdevice bky_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = KSU_BKY_DEV_NAME,
	.fops = &bky_dev_fops,
	.mode = 0600,
};

static int __init bkyksu_init(void)
{
	int ret, fd = -1;

	bky_sys_setpgid_fn = (void *)kallsyms_lookup_name("__arm64_sys_setpgid");
	bky_cred_init_symbols();
	ksu_selinux_init();
	ret = ksu_selinux_policy_init();
	if (ret)
		pr_warn("bkyksu: policy clone init returned %d\n", ret);
	ksu_bky_sepolicy_init();
	ksu_selinux_hide_init();
	ksu_features_init();
	ret = ksu_policy_init();
	if (ret)
		pr_err("bkyksu: policy store init failed: %d\n", ret);
	ksu_bky_repair_ksud_labels();
	ksu_umount_init();

	ret = misc_register(&bky_miscdev);
	if (ret) {
		pr_err("bkyksu: misc_register failed: %d\n", ret);
		return ret;
	}
	ret = ksu_hooks_init();
	if (ret) {
		misc_deregister(&bky_miscdev);
		pr_err("bkyksu: hooks init failed: %d\n", ret);
		return ret;
	}
	ksu_features_load_config();
	(void)ksu_install_driver_fd(1U, &fd);
	(void)ksu_arm_existing_tasks();
	pr_info("bkyksu: loaded, installed [ksu_driver] fd=%d version=%u uapi=%u\n",
		fd, KERNEL_SU_VERSION, KERNEL_SU_UAPI_VERSION);
	return 0;
}

static void __exit bkyksu_exit(void)
{
	ksu_hooks_exit();
	ksu_umount_exit();
	misc_deregister(&bky_miscdev);
	ksu_features_exit();
	ksu_policy_exit();
	ksu_bky_sepolicy_exit();
	ksu_selinux_exit();
	pr_info("bkyksu: unloaded\n");
}

module_init(bkyksu_init);
module_exit(bkyksu_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("BKYsu v1.0.0");
MODULE_DESCRIPTION("BKYsu v1.0.0 kernel module for BKY-W20N (Linux 5.10.43, UAPI 7)");
MODULE_VERSION("1.0.0");
