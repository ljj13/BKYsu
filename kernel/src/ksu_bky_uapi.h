/* SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note */
/* KernelSU v3.3.2 UAPI (uapi 7) + BKY-W20N control & compat definitions. */
#ifndef _KSU_BKY_UAPI_H
#define _KSU_BKY_UAPI_H

#ifdef __KERNEL__
#include <linux/ioctl.h>
#include <linux/types.h>
typedef __u8  ksu_u8_t;
typedef __u16 ksu_u16_t;
typedef __u32 ksu_u32_t;
typedef __s32 ksu_s32_t;
typedef __u64 ksu_u64_t;
typedef __s64 ksu_s64_t;
#else
#include <stdint.h>
#include <sys/ioctl.h>
#include <stdbool.h>
typedef uint8_t  ksu_u8_t;
typedef uint16_t ksu_u16_t;
typedef uint32_t ksu_u32_t;
typedef int32_t  ksu_s32_t;
typedef uint64_t ksu_u64_t;
typedef int64_t  ksu_s64_t;
#endif

#define KERNEL_SU_UAPI_VERSION 7U
#define KERNEL_SU_VERSION      32767U
#define KSU_FEATURE_MAX        7U

#define KSU_GET_INFO_FLAG_LKM       (1U << 0)
#define KSU_GET_INFO_FLAG_MANAGER   (1U << 1)
#define KSU_GET_INFO_FLAG_LATE_LOAD (1U << 2)

enum ksu_feature_id {
	KSU_FEATURE_SU_COMPAT = 0,
	KSU_FEATURE_KERNEL_UMOUNT = 1,
	KSU_FEATURE_SULOG = 2,
	KSU_FEATURE_ADB_ROOT = 3,
	KSU_FEATURE_SELINUX_HIDE = 4,
	KSU_FEATURE_SHELL_SU_ADB_ONLY = 6,
};
#define KSU_FEATURE_FLAG_SUPPORTED (1U << 0)

#define KSU_EVENT_POST_FS_DATA   1U
#define KSU_EVENT_BOOT_COMPLETED 2U
#define KSU_EVENT_MODULE_MOUNTED 3U
#define KSU_EVENT_SERVICES       4U

#define KSU_APP_PROFILE_VER  4U
#define KSU_MAX_PACKAGE_NAME 256U
#define KSU_MAX_GROUPS       32U
#define KSU_SELINUX_DOMAIN   64U
#define FLAG_KSU_NO_NEW_PRIVS (1ULL << 0)

struct ksu_root_profile {
	ksu_s32_t uid;
	ksu_s32_t gid;
	ksu_u32_t groups_count;
	ksu_s32_t groups[KSU_MAX_GROUPS];
	struct {
		ksu_u64_t effective;
		ksu_u64_t permitted;
		ksu_u64_t inheritable;
	} capabilities;
	char selinux_domain[KSU_SELINUX_DOMAIN];
	ksu_s32_t namespaces;
	ksu_u32_t _pad_ns;
	ksu_u64_t flags;
};

struct ksu_non_root_profile {
	ksu_u8_t umount_modules;
};

struct ksu_app_profile {
	ksu_u32_t version;
	char key[KSU_MAX_PACKAGE_NAME];
	ksu_s32_t curr_uid;
	ksu_u8_t allow_su;
	ksu_u8_t _pad0[7];
	union {
		struct {
			ksu_u8_t use_default;
			char template_name[KSU_MAX_PACKAGE_NAME];
			ksu_u8_t _pad1[7];
			struct ksu_root_profile profile;
		} rp_config;
		struct {
			ksu_u8_t use_default;
			struct ksu_non_root_profile profile;
		} nrp_config;
	};
};

struct ksu_get_info_cmd {
	ksu_u32_t version;
	ksu_u32_t flags;
	ksu_u32_t features;
	ksu_u32_t uapi_version;
};

struct ksu_get_info_legacy_cmd {
	ksu_u32_t version;
	ksu_u32_t flags;
	ksu_u32_t features;
};

struct ksu_report_event_cmd { ksu_u32_t event; };
struct ksu_set_sepolicy_cmd { ksu_u64_t data_len; ksu_u64_t data; };
struct ksu_check_safemode_cmd { ksu_u8_t in_safe_mode; };
struct ksu_check_fastbootd_cmd { ksu_u8_t requested; };

struct ksu_get_allow_list_cmd {
	ksu_u32_t uids[128];
	ksu_u32_t count;
	ksu_u8_t allow;
};

struct ksu_new_get_allow_list_cmd {
	ksu_u16_t count;
	ksu_u16_t total_count;
	ksu_u32_t uids[];
};

struct ksu_uid_granted_root_cmd { ksu_u32_t uid; ksu_u8_t granted; };
struct ksu_uid_should_umount_cmd { ksu_u32_t uid; ksu_u8_t should_umount; };
struct ksu_get_manager_appid_cmd { ksu_u32_t appid; };
struct ksu_get_feature_cmd { ksu_u32_t feature_id; ksu_u64_t value; ksu_u8_t supported; };
struct ksu_set_feature_cmd { ksu_u32_t feature_id; ksu_u64_t value; };
struct ksu_get_wrapper_fd_cmd { ksu_u32_t fd; ksu_u32_t flags; };

struct ksu_manage_mark_cmd {
	ksu_u32_t operation;
	ksu_s32_t pid;
	ksu_u32_t result;
};
#define KSU_MARK_GET     1U
#define KSU_MARK_MARK    2U
#define KSU_MARK_UNMARK  3U
#define KSU_MARK_REFRESH 4U

struct ksu_nuke_ext4_sysfs_cmd { ksu_u64_t arg; };

struct ksu_add_try_umount_cmd {
	ksu_u64_t arg;
	ksu_u32_t flags;
	ksu_u8_t mode;
	ksu_u8_t _pad[3];
};
#define KSU_UMOUNT_WIPE 0U
#define KSU_UMOUNT_ADD  1U
#define KSU_UMOUNT_DEL  2U

struct ksu_get_sulog_fd_cmd { ksu_u32_t flags; };

struct ksu_uid_policy {
	ksu_u32_t uid;
	ksu_u8_t allow_su;
	ksu_u8_t umount_modules;
	ksu_u16_t reserved;
};

struct ksu_get_uid_policy_snapshot_cmd {
	ksu_u64_t entries;
	ksu_u64_t generation;
	ksu_u32_t capacity;
	ksu_u32_t count;
	ksu_u32_t manager_appid;
	ksu_u8_t default_umount_modules;
	ksu_u8_t reserved[3];
};

struct ksu_get_uid_policy_event_fd_cmd {
	ksu_u64_t generation;
	ksu_u32_t flags;
	ksu_u32_t reserved;
};

struct ksu_uid_policy_event { ksu_u64_t generation; };

struct ksu_lookup_symbols_cmd {
	ksu_u64_t names;
	ksu_u64_t addrs;
	ksu_u32_t count;
	ksu_u32_t flags;
};
#define KSU_LOOKUP_SYMBOLS_MAX 1024U

#define KSU_IOCTL_GRANT_ROOT              _IOC(_IOC_NONE, 'K', 1, 0)
#define KSU_IOCTL_GET_INFO                _IOR('K', 2, struct ksu_get_info_cmd)
#define KSU_IOCTL_GET_INFO_LEGACY         _IOC(_IOC_READ, 'K', 2, 0)
#define KSU_IOCTL_REPORT_EVENT            _IOC(_IOC_WRITE, 'K', 3, 0)
#define KSU_IOCTL_SET_SEPOLICY            _IOC(_IOC_READ | _IOC_WRITE, 'K', 4, 0)
#define KSU_IOCTL_CHECK_SAFEMODE          _IOC(_IOC_READ, 'K', 5, 0)
#define KSU_IOCTL_GET_ALLOW_LIST          _IOC(_IOC_READ | _IOC_WRITE, 'K', 6, 0)
#define KSU_IOCTL_GET_DENY_LIST           _IOC(_IOC_READ | _IOC_WRITE, 'K', 7, 0)
#define KSU_IOCTL_NEW_GET_ALLOW_LIST      _IOWR('K', 6, struct ksu_new_get_allow_list_cmd)
#define KSU_IOCTL_NEW_GET_DENY_LIST       _IOWR('K', 7, struct ksu_new_get_allow_list_cmd)
#define KSU_IOCTL_UID_GRANTED_ROOT        _IOC(_IOC_READ | _IOC_WRITE, 'K', 8, 0)
#define KSU_IOCTL_UID_SHOULD_UMOUNT       _IOC(_IOC_READ | _IOC_WRITE, 'K', 9, 0)
#define KSU_IOCTL_GET_MANAGER_APPID       _IOC(_IOC_READ, 'K', 10, 0)
#define KSU_IOCTL_GET_APP_PROFILE         _IOC(_IOC_READ | _IOC_WRITE, 'K', 11, 0)
#define KSU_IOCTL_SET_APP_PROFILE         _IOC(_IOC_WRITE, 'K', 12, 0)
#define KSU_IOCTL_GET_FEATURE             _IOC(_IOC_READ | _IOC_WRITE, 'K', 13, 0)
#define KSU_IOCTL_SET_FEATURE             _IOC(_IOC_WRITE, 'K', 14, 0)
#define KSU_IOCTL_GET_WRAPPER_FD          _IOC(_IOC_WRITE, 'K', 15, 0)
#define KSU_IOCTL_MANAGE_MARK             _IOC(_IOC_READ | _IOC_WRITE, 'K', 16, 0)
#define KSU_IOCTL_NUKE_EXT4_SYSFS         _IOC(_IOC_WRITE, 'K', 17, 0)
#define KSU_IOCTL_ADD_TRY_UMOUNT          _IOC(_IOC_WRITE, 'K', 18, 0)
#define KSU_IOCTL_SET_INIT_PGRP           _IO('K', 19)
#define KSU_IOCTL_GET_SULOG_FD            _IOW('K', 20, struct ksu_get_sulog_fd_cmd)
#define KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT  _IO('K', 21)
#define KSU_IOCTL_LOOKUP_SYMBOLS          _IOW('K', 22, struct ksu_lookup_symbols_cmd)
#define KSU_IOCTL_CHECK_FASTBOOTD         _IOC(_IOC_READ, 'K', 23, 0)
#define KSU_IOCTL_GET_UID_POLICY_SNAPSHOT _IOWR('K', 24, struct ksu_get_uid_policy_snapshot_cmd)
#define KSU_IOCTL_GET_UID_POLICY_EVENT_FD _IOW('K', 25, struct ksu_get_uid_policy_event_fd_cmd)

/* BKYsu carrier compatibility ioctls (fixed ioctl numbers) */
#define BKY_IOCTL_REDELIVER        _IOC(_IOC_NONE, 'K', 0x77, 0)
#define BKY_IOCTL_DAEMON_TO_SYSTEM _IO('K', 0x7a)
#define BKY_IOCTL_WORKER_INSTALLD  _IO('K', 0x7b)

#define KSU_SULOG_EVENT_VERSION 1U
#ifndef KSU_TASK_COMM_LEN
#define KSU_TASK_COMM_LEN 16U
#endif

enum ksu_sulog_event_type {
	KSU_SULOG_EVENT_ROOT_EXECVE = 1,
	KSU_SULOG_EVENT_SUCOMPAT = 2,
	KSU_SULOG_EVENT_IOCTL_GRANT_ROOT = 3,
};

struct ksu_sulog_event {
	ksu_u16_t version;
	ksu_u16_t event_type;
	ksu_s32_t retval;
	ksu_u32_t pid;
	ksu_u32_t tgid;
	ksu_u32_t ppid;
	ksu_u32_t uid;
	ksu_u32_t euid;
	char comm[KSU_TASK_COMM_LEN];
	ksu_u32_t filename_len;
	ksu_u32_t argv_len;
} __attribute__((packed));

struct ksu_sulog_record_hdr {
	ksu_u16_t type;
	ksu_u16_t flags;
	ksu_u32_t len;
	ksu_u64_t seq;
	ksu_u64_t ts_ns;
};

#define KSU_SULOG_TYPE_DROPPED         0xFFFFU
#define KSU_SULOG_RECORD_FLAG_INTERNAL (1U << 0)

#define KSU_BKY_DEV_NAME           "ksu_bky"
#define KSU_BKY_IOCTL_MAGIC        'N'
#define KSU_BKY_DRIVER_ANON_NAME   "[ksu_driver]"
#define KSU_BKY_SU_DRIVER_ANON     "[ksu_driver_su]"

struct ksu_bky_fd_req { ksu_u32_t flags; ksu_s32_t fd; ksu_u32_t reserved; };
struct ksu_bky_dev_info {
	ksu_u32_t version, uapi_version, flags, feature_max;
	ksu_u32_t allow_count, profile_count, manager_appid, policy_active;
};

#define KSU_BKY_IOC_GET_INFO      _IOR(KSU_BKY_IOCTL_MAGIC, 0x01, struct ksu_bky_dev_info)
#define KSU_BKY_IOC_GET_DRIVER_FD _IOWR(KSU_BKY_IOCTL_MAGIC, 0x02, struct ksu_bky_fd_req)
#define KSU_BKY_IOC_GRANT_ROOT    _IO(KSU_BKY_IOCTL_MAGIC, 0x03)
#define KSU_BKY_IOC_SYNC_POLICY   _IO(KSU_BKY_IOCTL_MAGIC, 0x04)

#endif /* _KSU_BKY_UAPI_H */
