// SPDX-License-Identifier: GPL-2.0
/*
 * BKYsu v1.0.0 SELinux support for BKY-W20N:
 * - Dynamic lbs_cred verification via selinux_blob_sizes (lbs_cred=24 on BKY);
 * - Private 8192-byte selinux_policy clone at selinux_state+0x68 with stock
 *   avc_ss_reset(avc, 0) and sidtab_search_entry() type resolution.  BKY's
 *   permissive_map lives at selinux_policy+0x238 (node), +0x240 (highbit),
 *   +0x244 (protectable); verified against security_compute_av disassembly
 *   (ldr w10,[x21,#0x240]; ldr x10,[x21,#0x238]).
 * - Automatic system_file label & mode repair for /data/adb/ksud & busybox.
 */
#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

#include "ksu_bky_internal.h"

/* Disassembly-verified BKY-W20N selinux_state & selinux_policy offsets */
#define BKY_STATE_AVC_OFF      0x60UL
#define BKY_STATE_POLICY_OFF   0x68UL
#define BKY_STATE_MUTEX_OFF    0x70UL
#define BKY_POLICY_COPY_SIZE   8192UL
#define BKY_POLICY_SIDTAB_OFF  0x00UL
#define BKY_POLICY_PERMMAP_OFF 0x238UL
#define BKY_SIDTAB_TYPE_OFF    0x10UL
#define BKY_SIDTAB_LEN_OFF     0x14UL

/* 11 nodes * 384 bits = 4224 bits: the permissive-map coverage required by
 * this firmware ABI. */
#define BKY_EB_NODES     11U
#define BKY_EB_UNITS     6U
#define BKY_EB_NODE_BITS (BKY_EB_UNITS * 64U)
#define BKY_EB_BITS      (BKY_EB_NODES * BKY_EB_NODE_BITS)

struct bky_ebitmap_node {
	struct bky_ebitmap_node *next;
	u64 maps[BKY_EB_UNITS];
	u32 startbit;
} __aligned(8);

struct bky_ebitmap {
	struct bky_ebitmap_node *node;
	u32 highbit;
	u8 protectable;
};

struct bky_tsec {
	u32 osid, sid, exec_sid, create_sid, keycreate_sid, sockcreate_sid;
};

static DEFINE_MUTEX(bky_store_lock);
static DEFINE_MUTEX(bky_tsec_lock);

static void **bky_policy_slot;
static void *bky_real_avc;
static void *bky_real_policy;
static void *bky_clone_policy;
static struct bky_ebitmap_node *bky_perm_nodes;
static int (*bky_avc_reset_fn)(void *avc, u32 seqno);
static const void *(*bky_sidtab_search_fn)(const void *sidtab, u32 sid);
static int (*bky_vfs_fchmod_fn)(struct file *file, umode_t mode);

static int bky_lbs_cred = -1;
static bool bky_tsec_verified;
static u32 bky_cached_adbd, bky_cached_init, bky_cached_zygote, bky_cached_sys_server;

/* 0 = selective privileged domains, 1 = all regular types */
static unsigned int bky_perm_mode;
module_param_named(permissive_mode, bky_perm_mode, uint, 0600);

static noinline int __nocfi bky_call_avc_reset(void *avc, u32 seqno)
{
	return bky_avc_reset_fn ? bky_avc_reset_fn(avc, seqno) : -ENOSYS;
}

static noinline const void * __nocfi bky_call_sidtab_search(const void *st, u32 sid)
{
	return bky_sidtab_search_fn ? bky_sidtab_search_fn(st, sid) : NULL;
}

static noinline int __nocfi bky_call_vfs_fchmod(struct file *f, umode_t mode)
{
	return bky_vfs_fchmod_fn ? bky_vfs_fchmod_fn(f, mode) : -ENOSYS;
}

static u32 bky_resolve_ctx(const char *ctx)
{
	u32 sid = 0;

	if (!ctx || !ctx[0])
		return 0;
	if (bky_export_security_secctx_to_secid(ctx, strlen(ctx), &sid) != 0)
		return 0;
	return sid;
}

u32 ksu_selinux_adbd_sid(void) { return READ_ONCE(bky_cached_adbd); }
u32 ksu_selinux_init_sid(void) { return READ_ONCE(bky_cached_init); }
u32 ksu_selinux_zygote_sid(void) { return READ_ONCE(bky_cached_zygote); }
u32 ksu_selinux_system_server_sid(void) { return READ_ONCE(bky_cached_sys_server); }

static void bky_probe_tsec_locked(void)
{
	unsigned long addr;
	int lbs;
	u32 sid = 0;
	const struct cred *cred = current_cred();
	const struct bky_tsec *tsec;

	if (bky_tsec_verified)
		return;
	addr = kallsyms_lookup_name("selinux_blob_sizes");
	if (!addr)
		return;
	lbs = *(const int *)addr;
	if (lbs < 0 || lbs > 256 || (lbs & 3) != 0 || !cred || !cred->security)
		return;
	bky_export_security_cred_getsecid(cred, &sid);
	if (!sid)
		return;
	tsec = (const struct bky_tsec *)((const u8 *)cred->security + lbs);
	if (tsec->sid != sid)
		return;
	bky_lbs_cred = lbs;
	bky_tsec_verified = true;
	pr_info("bkyksu: tsec verified at lbs_cred=%d\n", lbs);
}

bool ksu_selinux_cred_sid(const struct cred *cred, u32 *sid)
{
	const struct bky_tsec *tsec;

	if (!cred || !sid || !bky_tsec_verified || bky_lbs_cred < 0 || !cred->security)
		return false;
	tsec = (const struct bky_tsec *)((const u8 *)cred->security + bky_lbs_cred);
	*sid = READ_ONCE(tsec->sid);
	return true;
}

int ksu_selinux_set_cred_sid(struct cred *cred, u32 target_sid)
{
	struct bky_tsec *tsec;
	u32 cur_sid = 0;
	int ret = 0;

	if (!cred || !target_sid)
		return -EINVAL;
	mutex_lock(&bky_tsec_lock);
	bky_probe_tsec_locked();
	if (!bky_tsec_verified || !cred->security) {
		ret = -ENODEV;
		goto out;
	}
	bky_export_security_cred_getsecid(cred, &cur_sid);
	tsec = (struct bky_tsec *)((u8 *)cred->security + bky_lbs_cred);
	if (!cur_sid || tsec->sid != cur_sid) {
		ret = -EINVAL;
		goto out;
	}
	tsec->osid = target_sid;
	tsec->sid = target_sid;
	tsec->exec_sid = 0;
	tsec->create_sid = 0;
	tsec->keycreate_sid = 0;
	tsec->sockcreate_sid = 0;
	bky_export_security_cred_getsecid(cred, &cur_sid);
	if (cur_sid != target_sid)
		ret = -EINVAL;
out:
	mutex_unlock(&bky_tsec_lock);
	return ret;
}

int ksu_selinux_set_cred_ctx(struct cred *cred, const char *ctx)
{
	u32 sid = bky_resolve_ctx(ctx);

	return sid ? ksu_selinux_set_cred_sid(cred, sid) : -ENOENT;
}

static bool bky_lookup_sid_type(const void *sidtab, u32 sid, u32 *out_type)
{
	const u8 *entry;
	u32 len_field, type_val;

	if (!sidtab || !sid || !out_type)
		return false;
	entry = (const u8 *)bky_call_sidtab_search(sidtab, sid);
	if (!entry)
		return false;
	len_field = *(const u32 *)(entry + BKY_SIDTAB_LEN_OFF);
	if (len_field != 0)
		return false;
	type_val = *(const u32 *)(entry + BKY_SIDTAB_TYPE_OFF);
	if (!type_val || type_val >= BKY_EB_BITS)
		return false;
	*out_type = type_val;
	return true;
}

static void bky_fill_perm_nodes(struct bky_ebitmap_node *nodes, const u32 *types, u32 cnt)
{
	u32 i, j;

	memset(nodes, 0, sizeof(*nodes) * BKY_EB_NODES);
	for (i = 0; i < BKY_EB_NODES; i++) {
		nodes[i].startbit = i * BKY_EB_NODE_BITS;
		nodes[i].next = (i + 1 < BKY_EB_NODES) ? &nodes[i + 1] : NULL;
	}
	if (!types || !cnt) {
		for (i = 0; i < BKY_EB_NODES; i++)
			for (j = 0; j < BKY_EB_UNITS; j++)
				nodes[i].maps[j] = ~0ULL;
		return;
	}
	for (i = 0; i < cnt; i++) {
		u32 t = types[i];

		if (t && t < BKY_EB_BITS)
			nodes[t / BKY_EB_NODE_BITS].maps[(t % BKY_EB_NODE_BITS) / 64] |=
				1ULL << (t % 64);
	}
}

extern const struct cred *ksu_persist_cred_get(void);

void ksu_bky_repair_ksud_labels(void)
{
	static const char sys_ctx[] = "u:object_r:system_file:s0";
	static const struct { const char *path; int flags; } items[] = {
		{ "/data/adb", O_RDONLY | O_DIRECTORY },
		{ "/data/adb/ksu", O_RDONLY | O_DIRECTORY },
		{ "/data/adb/ksu/bin", O_RDONLY | O_DIRECTORY },
		{ "/data/adb/ksud", O_RDONLY },
		{ "/data/adb/ksu/bin/busybox", O_RDONLY },
	};
	const struct cred *pcred = ksu_persist_cred_get(), *old = NULL;
	size_t i;

	if (pcred) {
		old = override_creds(pcred);
		hkip_update_xid_root(pcred);
	}
	for (i = 0; i < ARRAY_SIZE(items); i++) {
		struct file *f = filp_open(items[i].path, items[i].flags, 0);

		if (IS_ERR(f))
			continue;
		(void)bky_call_vfs_fchmod(f, 0755);
		(void)bky_export_security_inode_notifysecctx(file_inode(f),
							     sys_ctx, sizeof(sys_ctx));
		filp_close(f, NULL);
	}
	if (pcred) {
		revert_creds(old);
		hkip_update_xid_root(old);
	}
}

static int bky_publish_policy_locked(void)
{
	static const char * const priv_doms[] = {
		"u:r:init:s0", "u:r:su:s0", "u:r:shell:s0", "u:r:toolbox:s0",
		"u:r:zygote:s0", "u:r:system_server:s0", "u:r:installd:s0",
		"u:r:adbd:s0", "u:r:vold:s0", "u:r:magisk:s0",
	};
	void *src, *clone;
	struct bky_ebitmap_node *nodes;
	struct bky_ebitmap *map;
	const void *sidtab;
	u32 types[16], ntypes = 0;
	size_t i, j;

	if (!bky_policy_slot)
		return -ENODEV;
	src = bky_real_policy ? bky_real_policy : smp_load_acquire(bky_policy_slot);
	if (!src || ((unsigned long)src & 0xffff000000000000UL) != 0xffff000000000000UL)
		return -EINVAL;
	if (!bky_real_policy)
		bky_real_policy = src;
	clone = kmalloc(BKY_POLICY_COPY_SIZE, GFP_KERNEL);
	nodes = kzalloc(sizeof(*nodes) * BKY_EB_NODES, GFP_KERNEL);
	if (!clone || !nodes) {
		kfree(clone);
		kfree(nodes);
		return -ENOMEM;
	}
	memcpy(clone, src, BKY_POLICY_COPY_SIZE);
	sidtab = *(const void *const *)((const u8 *)clone + BKY_POLICY_SIDTAB_OFF);
	map = (struct bky_ebitmap *)((u8 *)clone + BKY_POLICY_PERMMAP_OFF);
	/* Refuse to touch an unexpected header: the original must be the empty,
	 * protectable permissive_map of this firmware ABI. */
	if (map->node || READ_ONCE(map->highbit) || READ_ONCE(map->protectable) != 1) {
		pr_err("bkyksu: policy clone header reject node=%px high=%u prot=%u\n",
		       (void *)READ_ONCE(map->node), READ_ONCE(map->highbit),
		       READ_ONCE(map->protectable));
		kfree(clone);
		kfree(nodes);
		return -EINVAL;
	}
	if (READ_ONCE(bky_perm_mode) == 0) {
		for (i = 0; i < ARRAY_SIZE(priv_doms); i++) {
			u32 sid = bky_resolve_ctx(priv_doms[i]), t = 0;

			if (!sid || !bky_lookup_sid_type(sidtab, sid, &t))
				continue;
			for (j = 0; j < ntypes && types[j] != t; j++)
				;
			if (j == ntypes && ntypes < ARRAY_SIZE(types))
				types[ntypes++] = t;
		}
	}
	bky_fill_perm_nodes(nodes, (READ_ONCE(bky_perm_mode) == 0 && ntypes >= 4) ? types : NULL, ntypes);
	WRITE_ONCE(map->node, nodes);
	WRITE_ONCE(map->highbit, BKY_EB_BITS);
	WRITE_ONCE(map->protectable, 1);
	smp_store_release(bky_policy_slot, clone);
	synchronize_rcu();
	if (bky_real_avc)
		(void)bky_call_avc_reset(bky_real_avc, 0);
	kfree(bky_clone_policy);
	kfree(bky_perm_nodes);
	bky_clone_policy = clone;
	bky_perm_nodes = nodes;
	pr_info("bkyksu: policy clone active mode=%u types=%u highbit=%u\n",
		READ_ONCE(bky_perm_mode), ntypes, READ_ONCE(map->highbit));
	return 0;
}

int ksu_selinux_policy_init(void)
{
	unsigned long state;
	int rc;

	mutex_lock(&bky_store_lock);
	state = kallsyms_lookup_name("selinux_state");
	if (!state) {
		mutex_unlock(&bky_store_lock);
		return -ENODEV;
	}
	bky_avc_reset_fn = (void *)kallsyms_lookup_name("avc_ss_reset");
	bky_sidtab_search_fn = (void *)kallsyms_lookup_name("sidtab_search_entry");
	bky_vfs_fchmod_fn = (void *)kallsyms_lookup_name("vfs_fchmod");
	bky_real_avc = *(void **)(state + BKY_STATE_AVC_OFF);
	bky_policy_slot = (void **)(state + BKY_STATE_POLICY_OFF);
	rc = bky_publish_policy_locked();
	mutex_unlock(&bky_store_lock);
	return rc;
}

void ksu_selinux_policy_refresh(void)
{
	mutex_lock(&bky_store_lock);
	/* Once generated types/attributes exist, policydb points at our COW
	 * arrays.  Replacing/freeing the clone underneath them would leave
	 * dangling pointers; a refresh is only legal on an unmodified clone. */
	if (ksu_bky_sepolicy_generated()) {
		pr_warn("bkyksu: policy refresh refused: dynamic types are active\n");
		mutex_unlock(&bky_store_lock);
		return;
	}
	if (bky_policy_slot)
		(void)bky_publish_policy_locked();
	mutex_unlock(&bky_store_lock);
}

bool ksu_selinux_policy_active(void)
{
	bool act;

	mutex_lock(&bky_store_lock);
	act = bky_policy_slot && bky_clone_policy &&
	      smp_load_acquire(bky_policy_slot) == bky_clone_policy;
	mutex_unlock(&bky_store_lock);
	return act;
}

/*
 * Runtime AVTAB engine support.  The live selinux_policy is our private
 * kmalloc clone; its embedded te_avtab points at the vendor's protected hash
 * table.  The original object is kept so the engine can mirror te_avtab.nel
 * into it and leave the firmware policy self-consistent on exit.
 */
unsigned long ksu_bky_clone_policy_addr(void)
{
	return (unsigned long)bky_clone_policy;
}

unsigned long ksu_bky_real_policy_addr(void)
{
	return (unsigned long)bky_real_policy;
}

void ksu_selinux_policy_exit(void)
{
	mutex_lock(&bky_store_lock);
	if (bky_policy_slot && bky_real_policy &&
	    smp_load_acquire(bky_policy_slot) == bky_clone_policy) {
		smp_store_release(bky_policy_slot, bky_real_policy);
		synchronize_rcu();
		if (bky_real_avc)
			(void)bky_call_avc_reset(bky_real_avc, 0);
	}
	kfree(bky_clone_policy);
	kfree(bky_perm_nodes);
	bky_clone_policy = NULL;
	bky_perm_nodes = NULL;
	mutex_unlock(&bky_store_lock);
}

int ksu_selinux_init(void)
{
	bky_cached_adbd = bky_resolve_ctx("u:r:adbd:s0");
	bky_cached_init = bky_resolve_ctx("u:r:init:s0");
	bky_cached_zygote = bky_resolve_ctx("u:r:zygote:s0");
	bky_cached_sys_server = bky_resolve_ctx(BKY_DEFAULT_ROOT_DOMAIN);
	mutex_lock(&bky_tsec_lock);
	bky_probe_tsec_locked();
	mutex_unlock(&bky_tsec_lock);
	return 0;
}

void ksu_selinux_exit(void) { ksu_selinux_policy_exit(); }
