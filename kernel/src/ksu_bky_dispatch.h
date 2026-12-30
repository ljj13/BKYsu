/* SPDX-License-Identifier: GPL-2.0 */
/* ARM64 syscall dispatch helpers for prctl/reboot supercalls and sucompat. */
#ifndef _KSU_BKY_DISPATCH_H
#define _KSU_BKY_DISPATCH_H

#include <linux/types.h>

#define BKY_NR_FACCESSAT   48L
#define BKY_NR_NEWFSTATAT  79L
#define BKY_NR_REBOOT      142L
#define BKY_NR_SETREGID    143L
#define BKY_NR_SETUID      146L
#define BKY_NR_SETRESUID   147L
#define BKY_NR_PRCTL       167L
#define BKY_NR_EXECVE      221L
#define BKY_NR_EXECVEAT    281L
#define BKY_NR_FACCESSAT2  439L
#define BKY_AT_EMPTY_PATH  0x1000U

#define BKY_PRCTL_OPTION   0xDEADBEEFU
#define BKY_INSTALL_MAGIC1 0xDEADBEEFU
#define BKY_INSTALL_MAGIC2 0xCAFEBABEU
#define BKY_GRANT_CTX_MAGIC 0x43545831ULL

#define BKY_PRCTL_GRANT_ROOT        0U
#define BKY_PRCTL_BECOME_MANAGER    1U
#define BKY_PRCTL_GET_VERSION       2U
#define BKY_PRCTL_ALLOW_SU          3U
#define BKY_PRCTL_DENY_SU           4U
#define BKY_PRCTL_GET_ALLOW_LIST    5U
#define BKY_PRCTL_GET_DENY_LIST     6U
#define BKY_PRCTL_REPORT_EVENT      7U
#define BKY_PRCTL_SET_SEPOLICY      8U
#define BKY_PRCTL_CHECK_SAFEMODE    9U
#define BKY_PRCTL_GET_APP_PROFILE   10U
#define BKY_PRCTL_SET_APP_PROFILE   11U
#define BKY_PRCTL_UID_GRANTED_ROOT  12U
#define BKY_PRCTL_UID_SHOULD_UMOUNT 13U
#define BKY_PRCTL_IS_SU_ENABLED     14U
#define BKY_PRCTL_ENABLE_SU         15U
#define BKY_PRCTL_GET_MANAGER_UID   16U
#define BKY_PRCTL_GET_FD            100U

enum bky_dispatch_kind {
	BKY_DISPATCH_PASS = 0,
	BKY_DISPATCH_PRCTL = 1,
	BKY_DISPATCH_REBOOT_FD = 2,
};

struct bky_syscall_args {
	enum bky_dispatch_kind kind;
	u32 cmd;
	u64 arg2, arg3, arg4;
};

static inline enum bky_dispatch_kind
bky_classify_sys_enter(int is_compat, long nr, const u64 regs[6],
		       struct bky_syscall_args *out)
{
	if (out) {
		out->kind = BKY_DISPATCH_PASS;
		out->cmd = 0;
		out->arg2 = out->arg3 = out->arg4 = 0;
	}
	if (is_compat || !regs)
		return BKY_DISPATCH_PASS;
	if (nr == BKY_NR_PRCTL && (u32)regs[0] == BKY_PRCTL_OPTION) {
		if (out) {
			out->kind = BKY_DISPATCH_PRCTL;
			out->cmd = (u32)regs[1];
			out->arg2 = regs[2];
			out->arg3 = regs[3];
			out->arg4 = regs[4];
		}
		return BKY_DISPATCH_PRCTL;
	}
	if (nr == BKY_NR_REBOOT && (u32)regs[0] == BKY_INSTALL_MAGIC1 &&
	    (u32)regs[1] == BKY_INSTALL_MAGIC2) {
		if (out) {
			out->kind = BKY_DISPATCH_REBOOT_FD;
			out->arg3 = regs[3];
		}
		return BKY_DISPATCH_REBOOT_FD;
	}
	return BKY_DISPATCH_PASS;
}

/* returns 1 for exec, 2 for stat/access, 0 otherwise; sets path register */
static inline int bky_sucompat_candidate(long nr, const u64 regs[6], int *path_reg)
{
	if (!regs)
		return 0;
	if (nr == BKY_NR_EXECVE) {
		*path_reg = 0;
		return 1;
	}
	if (nr == BKY_NR_EXECVEAT) {
		if ((s32)(u32)regs[0] != -100 /* AT_FDCWD */ || regs[4] != 0)
			return 0;
		*path_reg = 1;
		return 1;
	}
	if (nr == BKY_NR_FACCESSAT || nr == BKY_NR_FACCESSAT2) {
		*path_reg = 1;
		return 2;
	}
	if (nr == BKY_NR_NEWFSTATAT) {
		if ((u32)regs[3] & BKY_AT_EMPTY_PATH)
			return 0;
		*path_reg = 1;
		return 2;
	}
	return 0;
}

static inline bool bky_pick_stack_slot(u64 user_sp, size_t need, u64 *dst_out)
{
	u64 page_off, aligned_need, dst;

	if (!dst_out || user_sp <= 0x10000ULL || need == 0 || need > 128)
		return false;
	page_off = user_sp & 0xFFFULL;
	aligned_need = (need + 15ULL) & ~15ULL;
	if (page_off >= 256ULL)
		dst = (user_sp - 256ULL) & ~15ULL;
	else if (page_off >= 64ULL && aligned_need <= 64ULL)
		dst = (user_sp - 64ULL) & ~15ULL;
	else if (page_off >= aligned_need)
		dst = (user_sp - aligned_need) & ~15ULL;
	else
		dst = (user_sp - 256ULL) & ~15ULL;
	if (dst >= user_sp || user_sp - dst < need || (user_sp >> 12) != (dst >> 12))
		return false;
	*dst_out = dst;
	return true;
}

#endif /* _KSU_BKY_DISPATCH_H */
