/* SPDX-License-Identifier: GPL-2.0 */
/* BKY-W20N (HarmonyOS 4.2.0.198, Linux 5.10.43) verified ABI & declarations. */
#ifndef _KSU_BKY_INTERNAL_H
#define _KSU_BKY_INTERNAL_H

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/mutex.h>
#include <linux/types.h>
#include <linux/sched.h>

#include "ksu_bky_uapi.h"

/* Disassembly-verified task_struct offsets on BKY-W20N vmlinux.recovered */
#define BKY_TASK_MM              0x798UL
#define BKY_TASK_ATOMIC_FLAGS    0x818UL
#define BKY_TASK_REAL_PARENT     0x860UL
#define BKY_TASK_REAL_CRED       0xa28UL
#define BKY_TASK_CRED            0xa30UL
#define BKY_TASK_COMM            0xa40UL
#define BKY_TASK_FILES           0xa60UL
#define BKY_TASK_SIGNAL          0xa78UL
#define BKY_TASK_SIGHAND         0xa80UL
#define BKY_TASK_WORKS           0xad0UL
#define BKY_TASK_SECCOMP_MODE    0xae8UL
#define BKY_TASK_SECCOMP_COUNT   0xaecUL
#define BKY_TASK_SECCOMP_FILTER  0xaf0UL
#define BKY_TASK_ALLOC_LOCK      0xb08UL

/* Disassembly-verified mm_struct offsets (CONFIG_DEBUG_SPINLOCK=y) */
#define BKY_MM_ARG_LOCK          0x140UL
#define BKY_MM_ARG_START         0x190UL
#define BKY_MM_ARG_END           0x198UL

/* Disassembly-verified seccomp_filter offsets */
#define BKY_FILTER_ALLOW_NATIVE  0x10UL
#define BKY_FILTER_PREV          0x80UL

/* Reserved high bits in task_struct.atomic_flags */
#define BKY_TASK_FLAG_KSU_ROOT       60U
#define BKY_TASK_FLAG_ADB_ROOT_TRIED 61U
#define BKY_TASK_FLAG_NO_ESCAPE      62U
#define BKY_TASK_FLAG_MARKED         63U

#define BKY_TASK_PTR(t, off) (*(void *const *)((const char *)(t) + (off)))
#define BKY_TASK_UL(t, off)  (*(const unsigned long *)((const char *)(t) + (off)))
#define BKY_TASK_U32(t, off) (*(const u32 *)((const char *)(t) + (off)))
#define BKY_TASK_COMM_PTR(t) ((const char *)(t) + BKY_TASK_COMM)
#define BKY_CURRENT_ATOMIC_FLAGS() \
	((unsigned long *)((char *)current + BKY_TASK_ATOMIC_FLAGS))

static inline const struct cred *bky_current_cred(void)
{
	return (const struct cred *)BKY_TASK_PTR(current, BKY_TASK_CRED);
}
#ifdef current_cred
#undef current_cred
#endif
#define current_cred() bky_current_cred()

static inline u32 bky_task_pid_nr(const struct task_struct *t)
{
	return t ? (u32)__task_pid_nr_ns((struct task_struct *)t, PIDTYPE_PID, NULL) : 0U;
}

static inline u32 bky_task_tgid_nr(const struct task_struct *t)
{
	return t ? (u32)__task_pid_nr_ns((struct task_struct *)t, PIDTYPE_TGID, NULL) : 0U;
}

#define BKY_DEFAULT_ROOT_DOMAIN "u:r:system_server:s0"
#define BKY_WORKER_ROOT_DOMAIN  "u:r:installd:s0"
#define BKY_MANAGER_PACKAGE     "me.weishu.kernelsu"
#define BKY_UID_PRESERVE        ((uid_t)9999)
#define BKY_PER_USER_RANGE      100000U
#define BKY_SHELL_UID           2000U
#define BKY_SYSTEM_UID          1000U
#define BKY_INVALID_APPID       0xFFFFFFFFU

#define BKY_FEATURE_CONFIG_PATH "/data/adb/ksu/.feature_config"
#define BKY_ALLOWLIST_PATH      "/data/adb/ksu/.allowlist"
#define BKY_ALLOWLIST_MAGIC     0x7f4b5355U
#define BKY_ALLOWLIST_VERSION   4U
#define BKY_PERSIST_MAX_SIZE    (1024U * 1024U)

/* Direct bindings to target-exported LSM & HKIP symbols (bypass !CONFIG_SECURITY stubs) */
extern void bky_export_security_cred_getsecid(const struct cred *cred, u32 *secid)
	__asm__("security_cred_getsecid");
extern int bky_export_security_secctx_to_secid(const char *secdata, u32 seclen, u32 *secid)
	__asm__("security_secctx_to_secid");
extern int bky_export_security_inode_notifysecctx(struct inode *inode, const void *ctx, u32 ctxlen)
	__asm__("security_inode_notifysecctx");
extern void hkip_update_xid_root(const struct cred *cred);

extern struct mutex ksu_uid_policy_mutex;

/* policy.c */
int ksu_policy_init(void);
void ksu_policy_exit(void);
int ksu_policy_save(void);
int ksu_policy_load(void);
int ksu_read_internal_file(const char *path, u8 *buf, size_t cap, size_t *out_len);
struct ksu_app_profile *ksu_get_app_profile(uid_t uid);
void ksu_put_app_profile(struct ksu_app_profile *profile);
int ksu_set_app_profile(struct ksu_app_profile *profile);
bool ksu_is_uid_granted_root(uid_t uid);
bool ksu_is_allow_uid_for_current(uid_t uid);
bool ksu_is_allow_uid_atomic(uid_t uid);
bool ksu_uid_should_umount(uid_t uid);
void ksu_get_root_profile_into(uid_t uid, struct ksu_root_profile *out);
int ksu_get_allow_list(int *array, u16 length, u16 *out_length, u16 *out_total, bool allow);
u32 ksu_uid_policy_count(void);
u64 ksu_uid_policy_generation_get(void);
void ksu_uid_policy_mark_changed(void);
void ksu_uid_policy_wake(void);
int ksu_uid_policy_snapshot(struct ksu_get_uid_policy_snapshot_cmd *cmd,
			    struct ksu_uid_policy *entries);
int ksu_uid_policy_event_fd(void __user *uarg);
bool ksu_uid_is_manager(uid_t uid);

void ksu_manager_init(void);
u32 ksu_get_manager_appid(void);
bool ksu_is_manager_current(void);
bool ksu_try_bind_manager_appid(u32 uid);
bool ksu_try_bind_manager_appid_atomic(u32 uid);

/* features.c */
int ksu_features_init(void);
void ksu_features_exit(void);
void ksu_features_load_config(void);
u64 ksu_feature_get(u32 id, u8 *supported);
int ksu_feature_set(u32 id, u64 value);
bool ksu_feature_su_compat(void);
bool ksu_feature_su_compat_atomic(void);
void ksu_feature_su_compat_set(bool en);
bool ksu_feature_kernel_umount(void);
void ksu_feature_kernel_umount_set(bool en);
bool ksu_feature_adb_root(void);
bool ksu_feature_adb_root_active_atomic(void);
int ksu_feature_adb_root_set(u64 value);
void ksu_feature_adb_root_refresh(void);
bool ksu_feature_shell_adb_only(void);
void ksu_feature_shell_adb_only_set(bool en);
bool ksu_shell_su_allowed_for_current(void);

/* cred.c */
int bky_cred_init_symbols(void);
bool ksu_task_is_ksu_root(const struct task_struct *t);
bool ksu_current_is_ksu_root(void);
void ksu_mark_current_ksu_root(void);
bool ksu_escape_disabled_current(void);
void ksu_disable_escape_current(void);
void ksu_disable_seccomp_current(void);
void ksu_allow_reboot_seccomp_current(void);
int ksu_arm_existing_tasks(void);
void ksu_arm_uid_tasks(uid_t target_uid, bool install_fd);
int ksu_escape_with_root_profile(void);
int ksu_escape_with_root_ctx(const char *ctx_override);
int ksu_escape_to_adb_root_domain(void);
int ksu_get_task_marked(pid_t pid);
int ksu_set_task_marked_pid(pid_t pid, bool mark);

/* selinux.c & selinux_hide.c */
int ksu_selinux_init(void);
void ksu_selinux_exit(void);
int ksu_selinux_policy_init(void);
void ksu_selinux_policy_exit(void);
void ksu_selinux_policy_refresh(void);
bool ksu_selinux_policy_active(void);
unsigned long ksu_bky_clone_policy_addr(void);
unsigned long ksu_bky_real_policy_addr(void);
long ksu_bky_sepolicy_apply(void __user *payload, u64 data_len);
int ksu_bky_sepolicy_init(void);
void ksu_bky_sepolicy_exit(void);
bool ksu_bky_sepolicy_generated(void);
int ksu_selinux_set_cred_sid(struct cred *cred, u32 target_sid);
int ksu_selinux_set_cred_ctx(struct cred *cred, const char *ctx);
bool ksu_selinux_cred_sid(const struct cred *cred, u32 *sid);
u32 ksu_selinux_adbd_sid(void);
u32 ksu_selinux_init_sid(void);
u32 ksu_selinux_zygote_sid(void);
u32 ksu_selinux_system_server_sid(void);
void ksu_bky_repair_ksud_labels(void);
int ksu_selinux_hide_init(void);
void ksu_selinux_hide_exit(void);
bool ksu_selinux_hide_enabled(void);
int ksu_selinux_hide_set(bool en);

/* sulog.c, hooks.c, umount.c, filewrap.c, main.c */
int ksu_sulog_init(void);
void ksu_sulog_exit(void);
bool ksu_sulog_enabled(void);
void ksu_sulog_set_enabled(bool en);
int ksu_sulog_install_fd(void);
void ksu_sulog_emit_grant_root(int retval, u32 uid, u32 euid, gfp_t gfp);
void ksu_sulog_emit_sucompat_atomic(u64 filename_user, u64 argv_user, int retval, gfp_t gfp);
void ksu_sulog_emit_root_exec_atomic(u64 filename_user, u64 argv_user, int retval, gfp_t gfp);

int ksu_hooks_init(void);
void ksu_hooks_exit(void);
int ksu_queue_task_work(struct task_struct *t, struct callback_head *cb);
bool ksu_read_user_path_nofault(u64 user_addr, char *buf, size_t buf_sz);

int ksu_umount_init(void);
void ksu_umount_exit(void);
int ksu_umount_ctl(void __user *arg);
void ksu_umount_handle_setuid(uid_t new_uid);
int ksu_nuke_ext4_sysfs(const char *mnt);

int ksu_install_file_wrapper(int fd);
int ksu_install_driver_fd(u32 flags, int *out_fd);
extern char bky_ksud_path[64];

#endif /* _KSU_BKY_INTERNAL_H */
