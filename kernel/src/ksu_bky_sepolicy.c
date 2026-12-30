// SPDX-License-Identifier: GPL-2.0
/*
 * BKYsu v1.0.0 policy engine: KernelSU SET_SEPOLICY backend for BKY-W20N.
 *
 * The wire format and command numbers are the stock KernelSU v3.3.2 UAPI.
 * The write engine uses the vendor kernel's HHEE protected-store interface:
 *   RO_MOD_UNREGISTER -> EL1 PTE writable -> store -> RO_MOD_REGISTER ->
 *   EL1 PTE read-only -> read-back verification
 * on the vendor selinux_pool.  A disassembly-verified ordinary-memory
 * copy-on-write layer grows the real p_types symbol table, names/type-value
 * arrays, per-type attribute bitmaps and role type bitmaps, so a SET_SEPOLICY
 * batch can declare genuine primary types and attributes without borrowing
 * an existing type.
 *
 * Existing AVTAB_ALLOWED nodes are widened in
 * place; missing nodes are allocated from the vendor pool and linked into
 * the target's sorted hash chains.
 *
 * The live policydb is the kmalloc selinux_policy clone.  Its embedded
 * avtab.htable still points at the firmware's protected table, so all bucket
 * head updates and existing-node datum edits go through the two-half HHEE
 * transaction.  te_avtab.nel is written in both the clone (plain store) and
 * the original policy object (protected store) to keep fallback consistent.
 */
#include <linux/anon_inodes.h>
#include <linux/bitops.h>
#include <linux/cred.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <asm/pgtable.h>
#include <platform_include/see/prmem.h>

#include "ksu_bky_internal.h"

#define BKY_SP_POLICYDB_OFF	0x08UL	/* selinux_policy.policydb */
#define BKY_SP_PCLASSES_OFF	0x30UL	/* &policydb.symtab[SYM_CLASSES] */
#define BKY_SP_PTYPES_OFF	0x60UL	/* &policydb.symtab[SYM_TYPES]   */
#define BKY_SP_AV_OFF		0x138UL	/* policydb.te_avtab             */
#define BKY_SP_STATE_AVC_OFF	0x60UL
#define BKY_SP_STATE_POLICY_OFF	0x68UL

/* Disassembly-verified (vmlinux.recovered) selinux_policy/policydb layout. */
#define BKY_SP_PT_TABLE_OFF	0x60UL	/* struct hashtab.htable        */
#define BKY_SP_PT_SIZE_OFF	0x68UL	/* u32 bucket count             */
#define BKY_SP_PT_NEL_OFF	0x6cUL	/* u32 named entries            */
#define BKY_SP_PT_NPRIM_OFF	0x70UL	/* u32 value high-water         */
#define BKY_SP_PT_NAMES_OFF	0xf0UL	/* char **sym_val_to_name[TYPE] */
#define BKY_SP_ROLE_VAL_OFF	0x120UL	/* struct role_datum **         */
#define BKY_SP_TYPE_VAL_OFF	0x130UL	/* struct type_datum **         */
#define BKY_SP_PT_MAP_OFF	0x220UL	/* struct ebitmap *type_attr_map_array */
#define BKY_SP_ROLE_TYPES_OFF	0x18UL	/* role_datum.types ebitmap     */

/* Disassembly-verified (constraint_expr_eval) constraint layout. */
#define BKY_SP_CLASS_CONSTRAINTS_OFF	0x30UL	/* class_datum.constraints */
#define BKY_SP_CNODE_EXPR_OFF		0x08UL	/* constraint_node.expr */
#define BKY_SP_CNODE_NEXT_OFF		0x10UL	/* constraint_node.next */
#define BKY_SP_CEXPR_TYPE_OFF		0x00UL	/* u32 expr_type */
#define BKY_SP_CEXPR_NAMES_OFF		0x10UL	/* ebitmap names */
#define BKY_SP_CEXPR_TSET_OFF		0x20UL	/* struct type_set *type_names */
#define BKY_SP_CEXPR_NEXT_OFF		0x28UL	/* constraint_expr.next */
#define BKY_SP_CEXPR_NAMES_TYPE		5U	/* CEXPR_NAMES */

#define BKY_SP_ALLOWED		0x0001U
#define BKY_SP_NODE_SIZE	24U
#define BKY_SP_MAX_RULES	65536U
#define BKY_SP_MAX_INSERTS	65536U
#define BKY_SP_SCAN_LIMIT	512U
#define BKY_SP_MAX_ARGS		5U
#define BKY_SP_MAX_BATCH	(8U * 1024U * 1024U)
#define BKY_SP_TYPE_GROW	64U
#define BKY_SP_TRACK_MAX	8192U

/* Stock KernelSU v3.3.2 atomic-rule opcodes (uapi/selinux.h). */
#define BKY_SP_CMD_NORMAL_PERM		1U
#define BKY_SP_CMD_XPERM		2U
#define BKY_SP_CMD_TYPE_STATE		3U
#define BKY_SP_CMD_TYPE			4U
#define BKY_SP_CMD_TYPE_ATTR		5U
#define BKY_SP_CMD_ATTR			6U
#define BKY_SP_CMD_TYPE_TRANSITION	7U
#define BKY_SP_CMD_TYPE_CHANGE		8U
#define BKY_SP_CMD_GENFSCON		9U

#define BKY_SP_SUB_PERM_ALLOW		1U
#define BKY_SP_SUB_XPERM_ALLOW		1U
#define BKY_SP_SUB_TYPE_STATE_PERMISSIVE	1U

struct bky_sp_hdr {
	u32 cmd;
	u32 subcmd;
};

struct bky_sp_rule {
	u16 source;
	u16 target;
	u16 class;
	u32 perms;
};

struct bky_sp_mod {
	u64 node;
	u32 before;
	u32 want;
	u8 edited;
	u16 source;
	u16 target;
	u16 class;
};

struct bky_sp_insert {
	u16 source;
	u16 target;
	u16 class;
	u32 perms;
	u32 bucket;
	u64 anchor;
	u64 baseline_next;
	u64 node;
	u8 scheduled;
};

struct bky_sp_group {
	u64 anchor;
	u64 old_head;
	u64 new_head;
	u8 published;
};

/* BKY-specific layouts, verified against the target kernel image. */
struct bky_sp_type_datum {
	u32 value;
	u32 bounds;
	u8 primary;
	u8 attribute;
	u16 pad;
};

struct bky_sp_hash_node {
	char *key;
	void *datum;
	struct bky_sp_hash_node *next;
};

struct bky_sp_ebitmap_node {
	struct bky_sp_ebitmap_node *next;
	u64 maps[6];
	u32 startbit;
	u32 pad;
};

struct bky_sp_ebitmap {
	struct bky_sp_ebitmap_node *node;
	u32 highbit;
	u8 protectable;
	u8 pad[3];
};

/*
 * Copy-on-write state for the type symbol table.  Every pointer published
 * into clone_policy below is ordinary kmalloc/kvmalloc memory; the original
 * read-only selinux_pool objects are only read, never modified or freed.
 */
struct bky_sp_type_state {
	u64 policy;
	u32 cap;
	u32 bucket_count;
	struct bky_sp_hash_node **table;
	char **names;
	struct bky_sp_type_datum **vals;
	struct bky_sp_ebitmap *maps;
	u8 *map_owned;
	u32 role_count;
	void **roles;
};

static struct bky_sp_type_state bky_types;
static void *bky_tracked[BKY_SP_TRACK_MAX];
static u32 bky_tracked_count;

/* Constraint expression name bitmaps are static snapshots at policy build
 * time.  Each one we touch is copied to ordinary memory and republished. */
struct bky_sp_expr_map {
	u64 expr;
	struct bky_sp_ebitmap bm;
	struct bky_sp_expr_map *next;
};
static struct bky_sp_expr_map *bky_expr_maps;

struct bky_sp_engine {
	u64 policy;
	u64 real_policy;
	u64 htable;
	u64 pool;
	u32 mask;
	u32 nslot;
	u32 nel_before;
	u32 nel_after;
	u32 mod_count;
	u32 mod_edited;
	u32 insert_count;
	u32 group_count;
	u32 nel_mirrored;
	u32 rule_count;
	int last_rc;
	bool vector_compat;
	struct bky_sp_mod *mods;
	struct bky_sp_insert *inserts;
	struct bky_sp_group *groups;
};

static DEFINE_MUTEX(bky_sp_mutex);

typedef void *(*bky_sp_symtab_search_t)(void *sym, const char *name);
typedef int (*bky_sp_avc_reset_t)(void *avc, u32 seqno);

static noinline void * __nocfi bky_sp_symsearch(u64 symtab, const char *name)
{
	bky_sp_symtab_search_t fn =
		(bky_sp_symtab_search_t)(unsigned long)kallsyms_lookup_name("symtab_search");

	if (!fn || !symtab || !name)
		return NULL;
	return fn((void *)(uintptr_t)symtab, name);
}

static noinline int __nocfi bky_sp_reset_avc(void)
{
	bky_sp_avc_reset_t fn =
		(bky_sp_avc_reset_t)(unsigned long)kallsyms_lookup_name("avc_ss_reset");
	u64 state = (u64)(unsigned long)kallsyms_lookup_name("selinux_state");
	u64 avc;

	if (!fn || !state)
		return -ENOSYS;
	avc = READ_ONCE(*(u64 *)(uintptr_t)(state + BKY_SP_STATE_AVC_OFF));
	if ((avc >> 48) != 0xffffUL)
		return -EINVAL;
	return fn((void *)(uintptr_t)avc, 0);
}

#define BKY_HHEE_RO_MOD_REGISTER	0xC6001032UL
#define BKY_HHEE_RO_MOD_UNREGISTER	0xC6001033UL
#define BKY_SP_CHANGE_PRMEM_DELTA	(-0x33a32b0L)
#define BKY_SP_SELINUX_POOL_DELTA	(-0x5a61a0L)

__attribute__((no_sanitize("cfi")))
static noinline unsigned long bky_sp_hhee(u32 fid, unsigned long a1,
					  unsigned long a2, unsigned long a3)
{
	register unsigned long r0 asm("x0") = fid;
	register unsigned long r1 asm("x1") = a1;
	register unsigned long r2 asm("x2") = a2;
	register unsigned long r3 asm("x3") = a3;

	asm volatile("hvc #0" : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3)
		     : : "memory");
	return r0;
}

typedef int (*bky_sp_change_prmem_t)(unsigned long start, unsigned long size,
				     pgprot_t set_mask, pgprot_t clear_mask);

__attribute__((no_sanitize("cfi"), __noinline__))
static int bky_sp_change_prmem(unsigned long start, unsigned long size,
			       pgprot_t set_mask, pgprot_t clear_mask)
{
	bky_sp_change_prmem_t fn =
		(bky_sp_change_prmem_t)((char *)&init_task + BKY_SP_CHANGE_PRMEM_DELTA);

	return fn(start, size, set_mask, clear_mask);
}

/*
 * Protected-store transaction.  Returns 0 only after the store
 * was read back correctly with the page re-registered and read-only.
 */
__attribute__((no_sanitize("cfi")))
static noinline int bky_sp_pwrite(u64 addr, u32 width, u64 want, u32 *observed)
{
	u64 page = addr & PAGE_MASK;
	volatile u32 *p32 = (volatile u32 *)(uintptr_t)addr;
	volatile u64 *p64 = (volatile u64 *)(uintptr_t)addr;
	u64 before, after;
	u32 unreg, reg;
	int rw, ro, retry, result;
	bool ok = false;

	if (observed)
		*observed = 0;
	if (width != 4U && width != 8U)
		return -EINVAL;
	if ((page >> 48) != 0xffffUL || (addr & (width - 1U)) ||
	    addr < page || addr > page + PAGE_SIZE - width)
		return -EINVAL;
	before = width == 4U ? READ_ONCE(*p32) : READ_ONCE(*p64);
	if (before == want) {
		if (observed)
			*observed = (u32)before;
		return 0;
	}
	unreg = (u32)bky_sp_hhee(BKY_HHEE_RO_MOD_UNREGISTER, page, PAGE_SIZE, 0);
	/*
	 * The vendor pool grows on demand.  Pages allocated after the initial
	 * lockdown are not registered with the RO range, and UNREGISTER reports
	 * -ENOEXEC for them.  They are still ordinary writable kernel memory.
	 * This is also how late-created policydb nodes end up as chain anchors.
	 */
	if (unreg == (u32)-ENOEXEC) {
		if (width == 4U)
			WRITE_ONCE(*p32, (u32)want);
		else
			WRITE_ONCE(*p64, want);
		smp_wmb();
		after = width == 4U ? READ_ONCE(*p32) : READ_ONCE(*p64);
		if (after == want) {
			if (observed)
				*observed = (u32)after;
			return 0;
		}
		pr_emerg("bkyksu: SEPOL_DIRECT_FAIL addr=%px w=%u before=%llx want=%llx after=%llx\n",
			 (void *)(uintptr_t)addr, width,
			 (unsigned long long)before, (unsigned long long)want,
			 (unsigned long long)after);
		return -EIO;
	}
	if (unreg) {
		pr_emerg("bkyksu: SEPOL_UNREG_FAIL addr=%px page=%px unreg=%u\n",
			 (void *)(uintptr_t)addr, (void *)(uintptr_t)page, unreg);
		return (int)(s32)unreg;
	}
	rw = bky_sp_change_prmem(page, PAGE_SIZE, __pgprot(PTE_WRITE),
				 __pgprot(PTE_RDONLY));
	if (rw == 0) {
		if (width == 4U)
			WRITE_ONCE(*p32, (u32)want);
		else
			WRITE_ONCE(*p64, want);
		smp_wmb();
		after = width == 4U ? READ_ONCE(*p32) : READ_ONCE(*p64);
		ok = after == want;
		if (!ok) {
			if (width == 4U)
				WRITE_ONCE(*p32, (u32)before);
			else
				WRITE_ONCE(*p64, before);
			smp_wmb();
		}
	}
	reg = (u32)bky_sp_hhee(BKY_HHEE_RO_MOD_REGISTER, page, PAGE_SIZE, 0);
	ro = bky_sp_change_prmem(page, PAGE_SIZE, __pgprot(PTE_RDONLY),
				 __pgprot(PTE_WRITE));
	retry = ro ? bky_sp_change_prmem(page, PAGE_SIZE, __pgprot(PTE_RDONLY),
					 __pgprot(PTE_WRITE)) : 0;
	after = width == 4U ? READ_ONCE(*p32) : READ_ONCE(*p64);
	if (ok && reg == 0 && (ro == 0 || retry == 0) && after == want) {
		if (observed)
			*observed = (u32)after;
		return 0;
	}
	if (!ok)
		result = rw ? rw : -EIO;
	else if (after != want)
		result = -EIO;
	else if (reg)
		result = (int)(s32)reg;
	else
		result = retry ? retry : (ro ? ro : -EIO);
	pr_emerg("bkyksu: SEPOL_PWRITE_FAIL addr=%px w=%u before=%llx want=%llx after=%llx unreg=%u rw=%d reg=%u ro=%d retry=%d rc=%d\n",
		 (void *)(uintptr_t)addr, width, (unsigned long long)before,
		 (unsigned long long)want, (unsigned long long)after,
		 unreg, rw, reg, ro, retry, result);
	return result;
}

static int bky_sp_cmp_tuple(u16 s, u16 t, u16 c, const struct bky_sp_insert *in)
{
	if (s != in->source)
		return s < in->source ? -1 : 1;
	if (t != in->target)
		return t < in->target ? -1 : 1;
	if (c != in->class)
		return c < in->class ? -1 : 1;
	return 0;
}

/* Mirrors avtab_hash(): Murmur3-style mix of the 48-bit tuple. */
static u32 bky_sp_hash(u32 source, u32 target, u32 clazz, u32 mask)
{
	static const u32 c1 = 0xcc9e2d51U, c2 = 0x1b873593U;
	u32 hash = 0, input, v;
	u32 vals[3];
	int idx;

	vals[0] = clazz;
	vals[1] = target;
	vals[2] = source;
	for (idx = 0; idx < 3; idx++) {
		input = vals[idx];
		v = input * c1;
		v = (v << 15) | (v >> 17);
		v *= c2;
		hash ^= v;
		hash = (hash << 13) | (hash >> 19);
		hash = hash * 5U + 0xe6546b64U;
	}
	hash ^= hash >> 16;
	hash *= 0x85ebca6bU;
	hash ^= hash >> 13;
	hash *= 0xc2b2ae35U;
	hash ^= hash >> 16;
	return hash & mask;
}

static int bky_sp_scan(const struct bky_sp_engine *e, u32 bucket, u16 s, u16 t,
		       u16 c, u64 *allowed_node, u64 *anchor, u64 *tail)
{
	u64 cur = READ_ONCE(*(u64 *)(uintptr_t)
			    (e->htable + (u64)bucket * sizeof(u64)));
	u64 prev = 0;
	u32 seen;

	*allowed_node = 0;
	*anchor = 0;
	*tail = 0;
	for (seen = 0; cur; seen++) {
		u64 raw, next;
		u16 es, et, ec, spec;
		int cmp;

		if (seen >= BKY_SP_SCAN_LIMIT)
			return -ELOOP;
		if ((cur >> 48) != 0xffffUL || (cur & 7ULL))
			return -EFAULT;
		raw = READ_ONCE(*(u64 *)(uintptr_t)cur);
		next = READ_ONCE(*(u64 *)(uintptr_t)(cur + 16));
		if (next && ((next >> 48) != 0xffffUL || (next & 7ULL)))
			return -EFAULT;
		es = (u16)raw;
		et = (u16)(raw >> 16);
		ec = (u16)(raw >> 32);
		spec = (u16)(raw >> 48);
		if (!*allowed_node && es == s && et == t && ec == c &&
		    spec == BKY_SP_ALLOWED)
			*allowed_node = cur;
		/*
		 * Ascending chain: insert the new rule before the first
		 * existing node whose tuple is strictly greater.
		 */
		if (s != es)
			cmp = s < es ? -1 : 1;
		else if (t != et)
			cmp = t < et ? -1 : 1;
		else if (c != ec)
			cmp = c < ec ? -1 : 1;
		else
			cmp = 0;
		if (cmp < 0)
			break;
		prev = cur;
		cur = next;
	}
	*anchor = prev ? prev + 16 : e->htable + (u64)bucket * sizeof(u64);
	*tail = cur;
	return 0;
}

_Static_assert(sizeof(struct bky_sp_type_datum) == 12, "type_datum");
_Static_assert(sizeof(struct bky_sp_hash_node) == 24, "hashtab_node");
_Static_assert(sizeof(struct bky_sp_ebitmap) == 16, "ebitmap header");
_Static_assert(sizeof(struct bky_sp_ebitmap_node) == 64, "ebitmap node");

typedef int (*bky_sp_ebset_t)(struct bky_sp_ebitmap *e, u32 bit, u32 value);
static bky_sp_ebset_t bky_sp_ebset_fn;
typedef int (*bky_sp_ebget_t)(const struct bky_sp_ebitmap *e, u32 bit);
static bky_sp_ebget_t bky_sp_ebget_fn;

static noinline int __nocfi bky_sp_ebset(struct bky_sp_ebitmap *e, u32 bit, u32 value)
{
	if (!bky_sp_ebset_fn)
		bky_sp_ebset_fn = (bky_sp_ebset_t)(unsigned long)
			kallsyms_lookup_name("ebitmap_set_bit");
	if (!bky_sp_ebset_fn)
		return -ENOSYS;
	return bky_sp_ebset_fn(e, bit, value);
}

static noinline int __nocfi bky_sp_ebget(const struct bky_sp_ebitmap *e, u32 bit)
{
	if (!bky_sp_ebget_fn)
		bky_sp_ebget_fn = (bky_sp_ebget_t)(unsigned long)
			kallsyms_lookup_name("ebitmap_get_bit");
	if (!bky_sp_ebget_fn)
		return -ENOSYS;
	return bky_sp_ebget_fn(e, bit);
}

static int bky_sp_track(void *p)
{
	if (!p)
		return -ENOMEM;
	if (bky_tracked_count >= BKY_SP_TRACK_MAX) {
		kvfree(p);
		return -ENOSPC;
	}
	bky_tracked[bky_tracked_count++] = p;
	return 0;
}

static struct bky_sp_ebitmap_node *bky_sp_copy_nodes(
	const struct bky_sp_ebitmap_node *src)
{
	struct bky_sp_ebitmap_node *head = NULL, **tail = &head;
	u32 guard = 0;

	while (src && guard++ < 4096U) {
		struct bky_sp_ebitmap_node *n;
		u32 i;

		if (((u64)(unsigned long)src >> 48) != 0xffffUL) {
			head = ERR_PTR(-EFAULT);
			break;
		}
		n = kzalloc(sizeof(*n), GFP_KERNEL);
		if (!n) {
			head = ERR_PTR(-ENOMEM);
			break;
		}
		for (i = 0; i < 6U; i++)
			n->maps[i] = READ_ONCE(src->maps[i]);
		n->startbit = READ_ONCE(src->startbit);
		n->next = NULL;
		*tail = n;
		tail = &n->next;
		src = READ_ONCE(src->next);
	}
	if (IS_ERR(head)) {
		struct bky_sp_ebitmap_node *p = NULL, *next;

		if (head != ERR_PTR(-EFAULT))
			p = ERR_CAST(head);
		/*
		 * On allocation failure head is the error pointer and the real
		 * chain is lost, so callers treat ENOMEM as fatal for this batch.
		 */
		(void)p;
		(void)next;
	}
	return head;
}

static void bky_sp_free_chain(struct bky_sp_ebitmap_node *n)
{
	u32 guard = 0;

	while (n && guard++ < 8192U &&
	       ((u64)(unsigned long)n >> 48) == 0xffffUL) {
		struct bky_sp_ebitmap_node *next = READ_ONCE(n->next);

		kfree(n);
		n = next;
	}
}

static u32 bky_sp_symhash(const char *name)
{
	u32 val = 0;

	while (*name) {
		val = ((val << 4) | (val >> 28)) ^ (u32)(u8)*name;
		name++;
	}
	return val;
}

static void bky_sp_type_state_reset(void)
{
	u32 i;

	while (bky_expr_maps) {
		struct bky_sp_expr_map *m = bky_expr_maps;

		bky_expr_maps = m->next;
		bky_sp_free_chain(m->bm.node);
		kfree(m);
	}

	if (bky_types.maps && bky_types.map_owned) {
		for (i = 0; i < bky_types.cap; i++)
			if (bky_types.map_owned[i])
				bky_sp_free_chain(READ_ONCE(bky_types.maps[i].node));
	}
	if (bky_types.roles) {
		for (i = 0; i < bky_types.role_count; i++) {
			void *role = READ_ONCE(bky_types.roles[i]);

			if (role)
				bky_sp_free_chain(READ_ONCE(
					((struct bky_sp_ebitmap *)((u8 *)role +
					 BKY_SP_ROLE_TYPES_OFF))->node));
		}
	}
	while (bky_tracked_count)
		kvfree(bky_tracked[--bky_tracked_count]);
	kvfree(bky_types.table);
	kvfree(bky_types.names);
	kvfree(bky_types.vals);
	kvfree(bky_types.maps);
	kvfree(bky_types.map_owned);
	kvfree(bky_types.roles);
	memset(&bky_types, 0, sizeof(bky_types));
}

/*
 * First use: copy the type hash chains, name/value tables, attribute map
 * headers, and every role datum/type bitmap into ordinary memory.  Later
 * calls only grow the three value-indexed arrays in +64-slot chunks.
 */
static int bky_sp_types_cow(u64 policy, u32 need)
{
	struct bky_sp_type_state *st = &bky_types;
	u32 oldn, oldcap, newcap, size, nel, rn, i;

	if (st->policy && st->policy != policy)
		return -EBUSY;
	if (st->policy && need <= st->cap)
		return 0;
	if (need > 0xfff0U)
		return -E2BIG;
	if (st->policy)
		oldn = READ_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PT_NPRIM_OFF));
	else
		oldn = 0;
	newcap = max(need, oldn + BKY_SP_TYPE_GROW);
	newcap = roundup(newcap, BKY_SP_TYPE_GROW);

	if (!st->policy) {
		struct bky_sp_hash_node **table, **oldtable;
		struct bky_sp_hash_node *pool, *src;
		char **names;
		struct bky_sp_type_datum **vals;
		struct bky_sp_ebitmap *maps;
		u8 *owned;
		void **roles;
		u32 pool_cap, used = 0, ridx;

		oldn = READ_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PT_NPRIM_OFF));
		size = READ_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PT_SIZE_OFF));
		nel = READ_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PT_NEL_OFF));
		rn = READ_ONCE(*(u32 *)(uintptr_t)(policy + 0x58U));
		newcap = roundup(max(newcap, oldn + BKY_SP_TYPE_GROW),
				 BKY_SP_TYPE_GROW);
		if (!size || size > 0x10000U || !nel || nel > 0x100000U ||
		    !rn || rn > 32U ||
		    bky_tracked_count + rn + 2U > BKY_SP_TRACK_MAX)
			return -EINVAL;
		oldtable = (struct bky_sp_hash_node **)(unsigned long)
			READ_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_PT_TABLE_OFF));
		if (!oldtable)
			return -EINVAL;
		table = kvzalloc(array_size(size, sizeof(void *)), GFP_KERNEL);
		names = kvmalloc_array(newcap, sizeof(char *), GFP_KERNEL);
		vals = kvmalloc_array(newcap, sizeof(void *), GFP_KERNEL);
		maps = kvmalloc_array(newcap, sizeof(*maps), GFP_KERNEL);
		owned = kvzalloc(newcap, GFP_KERNEL);
		roles = kvmalloc_array(rn, sizeof(void *), GFP_KERNEL);
		pool_cap = nel + 16U;
		pool = kvmalloc_array(pool_cap, sizeof(*pool), GFP_KERNEL);
		if (!table || !names || !vals || !maps || !owned || !roles || !pool) {
			kvfree(table); kvfree(names); kvfree(vals); kvfree(maps);
			kvfree(owned); kvfree(roles); kvfree(pool);
			return -ENOMEM;
		}
		memset(names, 0, newcap * sizeof(char *));
		memset(vals, 0, newcap * sizeof(void *));
		memset(maps, 0, newcap * sizeof(*maps));
		memset(pool, 0, pool_cap * sizeof(*pool));
		for (i = 0; i < size; i++) {
			struct bky_sp_hash_node **tail = &table[i];

			src = READ_ONCE(oldtable[i]);
			while (src) {
				struct bky_sp_hash_node *n;

				if (used >= pool_cap ||
				    ((u64)(unsigned long)src >> 48) != 0xffffUL) {
					kvfree(table); kvfree(names); kvfree(vals);
					kvfree(maps); kvfree(owned); kvfree(roles);
					kvfree(pool);
					return -EINVAL;
				}
				n = &pool[used++];
				n->key = READ_ONCE(src->key);
				n->datum = READ_ONCE(src->datum);
				n->next = NULL;
				*tail = n;
				tail = &n->next;
				src = READ_ONCE(src->next);
			}
		}
		/* Existing value-indexed arrays: copy only the live nprim prefix. */
		if (oldn && oldn < newcap) {
			memcpy(names, (const void *)(unsigned long)READ_ONCE(
				*(u64 *)(uintptr_t)(policy + BKY_SP_PT_NAMES_OFF)),
				oldn * sizeof(char *));
			memcpy(vals, (const void *)(unsigned long)READ_ONCE(
				*(u64 *)(uintptr_t)(policy + BKY_SP_TYPE_VAL_OFF)),
				oldn * sizeof(void *));
			memcpy(maps, (const void *)(unsigned long)READ_ONCE(
				*(u64 *)(uintptr_t)(policy + BKY_SP_PT_MAP_OFF)),
				oldn * sizeof(*maps));
		}
		for (ridx = 0; ridx < rn; ridx++) {
			struct bky_sp_ebitmap *rt;
			struct bky_sp_ebitmap_node *chain;
			void *oc, *nr = kzalloc(0x28U, GFP_KERNEL);

			if (!nr) {
				roles[ridx] = NULL;
				goto fail_first;
			}
			roles[ridx] = nr;
			/* Temporarily store copies in tracked[] only after success. */
			oc = (void *)(unsigned long)READ_ONCE(
				((void **)(unsigned long)READ_ONCE(
				*(u64 *)(uintptr_t)(policy + BKY_SP_ROLE_VAL_OFF)))[ridx]);
			if (!oc || ((u64)(unsigned long)oc >> 48) != 0xffffUL) {
				kfree(nr);
				roles[ridx] = NULL;
				goto fail_first;
			}
			memcpy(nr, oc, 0x28U);
			rt = (struct bky_sp_ebitmap *)((u8 *)nr + BKY_SP_ROLE_TYPES_OFF);
			chain = bky_sp_copy_nodes(READ_ONCE(rt->node));
			if (IS_ERR(chain)) {
				kfree(nr);
				roles[ridx] = NULL;
				goto fail_first;
			}
			rt->node = chain;
			rt->protectable = 0;
		}
		/* Record ownership before making any new pointer visible.  Space
		 * was reserved above, so these appends cannot fail. */
		bky_tracked[bky_tracked_count++] = pool;
		for (i = 0; i < rn; i++)
			bky_tracked[bky_tracked_count++] = roles[i];
		bky_tracked[bky_tracked_count++] = roles;
		smp_wmb();
		WRITE_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_PT_TABLE_OFF),
			   (u64)(unsigned long)table);
		WRITE_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_PT_NAMES_OFF),
			   (u64)(unsigned long)names);
		WRITE_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_TYPE_VAL_OFF),
			   (u64)(unsigned long)vals);
		WRITE_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_PT_MAP_OFF),
			   (u64)(unsigned long)maps);
		WRITE_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_ROLE_VAL_OFF),
			   (u64)(unsigned long)roles);
		smp_wmb();
		st->policy = policy;
		st->cap = newcap;
		st->bucket_count = size;
		st->table = table;
		st->names = names;
		st->vals = vals;
		st->maps = maps;
		st->map_owned = owned;
		st->role_count = rn;
		st->roles = roles;
		pr_info("bkyksu: TYPECOW active buckets=%u copied_nodes=%u nprim=%u cap=%u roles=%u\n",
			size, used, oldn, newcap, rn);
		return 0;

fail_first:
		while (ridx--)
			if (roles[ridx]) {
				struct bky_sp_ebitmap *rt =
					(struct bky_sp_ebitmap *)((u8 *)roles[ridx] +
							       BKY_SP_ROLE_TYPES_OFF);
				bky_sp_free_chain(READ_ONCE(rt->node));
				kfree(roles[ridx]);
			}
		kvfree(table); kvfree(names); kvfree(vals); kvfree(maps);
		kvfree(owned); kvfree(roles); kvfree(pool);
		return -ENOMEM;
	}

	/* Growth after the first COW: table and role copies stay in place. */
	oldcap = st->cap;
	{
		char **names = kvmalloc_array(newcap, sizeof(char *), GFP_KERNEL);
		struct bky_sp_type_datum **vals =
			kvmalloc_array(newcap, sizeof(void *), GFP_KERNEL);
		struct bky_sp_ebitmap *maps =
			kvmalloc_array(newcap, sizeof(*maps), GFP_KERNEL);
		u8 *owned = kvzalloc(newcap, GFP_KERNEL);

		if (!names || !vals || !maps || !owned) {
			kvfree(names); kvfree(vals); kvfree(maps); kvfree(owned);
			return -ENOMEM;
		}
		memset(names, 0, newcap * sizeof(char *));
		memset(vals, 0, newcap * sizeof(void *));
		memset(maps, 0, newcap * sizeof(*maps));
		memcpy(names, st->names, oldcap * sizeof(char *));
		memcpy(vals, st->vals, oldcap * sizeof(void *));
		memcpy(maps, st->maps, oldcap * sizeof(*maps));
		memcpy(owned, st->map_owned, oldcap);
		smp_wmb();
		WRITE_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_PT_NAMES_OFF),
			   (u64)(unsigned long)names);
		WRITE_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_TYPE_VAL_OFF),
			   (u64)(unsigned long)vals);
		WRITE_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_PT_MAP_OFF),
			   (u64)(unsigned long)maps);
		smp_wmb();
		synchronize_rcu();
		kvfree(st->names);
		kvfree(st->vals);
		kvfree(st->maps);
		kvfree(st->map_owned);
		st->names = names;
		st->vals = vals;
		st->maps = maps;
		st->map_owned = owned;
		st->cap = newcap;
		pr_info("bkyksu: TYPECOW grow cap=%u nprim=%u\n", newcap, oldn);
	}
	return 0;
}

static bool bky_sp_type_datum(u64 policy, const char *name, u16 *out, bool *is_attr)
{
	u64 td;
	u32 val;

	td = (u64)(unsigned long)bky_sp_symsearch(policy + BKY_SP_PTYPES_OFF, name);
	if (!td || (td >> 48) != 0xffffUL)
		return false;
	val = READ_ONCE(*(u32 *)(uintptr_t)td);
	if (!val || val >= 0xffffU)
		return false;
	if (out)
		*out = (u16)val;
	if (is_attr)
		*is_attr = READ_ONCE(*(u8 *)(uintptr_t)(td + 9)) != 0;
	return true;
}

static bool bky_sp_resolve_type(struct bky_sp_engine *e, const char *name, u16 *out)
{
	bool attr = false;

	if (!name || !strcmp(name, "*"))
		return false;
	if (!bky_sp_type_datum(e->policy, name, out, &attr))
		return false;
	/* Attributes are first-class AVTAB operands; membership comes from the
	 * real type_attr_map_array bitmaps (existing and newly generated). */
	return true;
}

static struct bky_sp_type_datum *bky_sp_datum(u64 policy, const char *name)
{
	struct bky_sp_type_datum *d;

	d = (struct bky_sp_type_datum *)bky_sp_symsearch(
		policy + BKY_SP_PTYPES_OFF, name);
	if (!d || ((u64)(unsigned long)d >> 48) != 0xffffUL || !d->value ||
	    d->value > 0xffffU)
		return NULL;
	return d;
}

/*
 * Really allocate one new ID from p_types.nprim and publish it into the
 * ordinary-memory COW arrays.  Attributes and primary types share the same
 * value space (as in libsepol and the stock KernelSU backend).
 */
static struct bky_sp_type_datum *bky_sp_type_add(u64 policy, const char *name,
						 bool is_attr)
{
	struct bky_sp_type_state *st = &bky_types;
	struct bky_sp_type_datum *d, *old;
	struct bky_sp_hash_node *hn;
	struct bky_sp_ebitmap *bm;
	char *key;
	u32 oldn, new, idx, nel, b, i, oldnel;
	int rc;

	old = bky_sp_datum(policy, name);
	if (old)
		return old;
	oldn = READ_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PT_NPRIM_OFF));
	rc = bky_sp_types_cow(policy, oldn + 1U);
	if (rc)
		return ERR_PTR(rc);
	new = oldn + 1U;
	idx = new - 1U;
	d = kzalloc(sizeof(*d), GFP_KERNEL);
	key = kstrdup(name, GFP_KERNEL);
	hn = kzalloc(sizeof(*hn), GFP_KERNEL);
	if (!d || !key || !hn) {
		kfree(d); kfree(key); kfree(hn);
		return ERR_PTR(-ENOMEM);
	}
	d->value = new;
	d->bounds = 0;
	d->primary = 1;
	d->attribute = is_attr ? 1 : 0;
	bm = &st->maps[idx];
	memset(bm, 0, sizeof(*bm));
	rc = bky_sp_ebset(bm, idx, 1);
	if (rc) {
		bky_sp_free_chain(bm->node);
		kfree(d); kfree(key); kfree(hn);
		return ERR_PTR(rc);
	}
	st->map_owned[idx] = 1;
	/* Every role, including object_r, is a member of the new ID's type
	 * set.  object_r has a validity fast-path, but mirror stock behaviour. */
	for (i = 0; i < st->role_count; i++) {
		struct bky_sp_ebitmap *rt =
			(struct bky_sp_ebitmap *)((u8 *)st->roles[i] +
						 BKY_SP_ROLE_TYPES_OFF);

		rc = bky_sp_ebset(rt, idx, 1);
		if (rc) {
			bky_sp_free_chain(bm->node);
			memset(bm, 0, sizeof(*bm));
			st->map_owned[idx] = 0;
			kfree(d); kfree(key); kfree(hn);
			return ERR_PTR(rc);
		}
	}
	st->names[idx] = key;
	st->vals[idx] = d;
	hn->key = key;
	hn->datum = d;
	b = bky_sp_symhash(name) & (st->bucket_count - 1U);
	nel = READ_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PT_NEL_OFF));
	oldnel = nel;
	/*
	 * hashtab_search stops when strcmp(search, cur->key) <= 0, so every
	 * chain must stay sorted even after growth.  All nodes reachable from
	 * our cloned table are ordinary kmalloc copies and are writable.
	 */
	{
		struct bky_sp_hash_node *cur = st->table[b], *prev = NULL;

		while (cur && strcmp(name, cur->key) > 0) {
			prev = cur;
			cur = cur->next;
		}
		if (cur && !strcmp(name, cur->key)) {
			/* Cannot happen under bky_sp_mutex; be defensive. */
			kfree(d); kfree(key); kfree(hn);
			return ERR_PTR(-EEXIST);
		}
		hn->next = cur;
		if (prev)
			WRITE_ONCE(prev->next, hn);
		else
			WRITE_ONCE(st->table[b], hn);
	}
	smp_wmb();
	/* Publish order: arrays/slots already populated above; nprim follows,
	 * then the hash bucket head and finally nel. */
	WRITE_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PT_NPRIM_OFF), new);
	smp_wmb();
	WRITE_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PT_NEL_OFF), oldnel + 1U);
	smp_wmb();
	if (bky_sp_track(d) || bky_sp_track(key) || bky_sp_track(hn)) {
		/* Published objects must stay alive for readers; capacity pressure
		 * is surfaced to the caller without unpublishing. */
		pr_err("bkyksu: TYPECOW tracking full after publishing %s id=%u\n",
		       name, new);
	}
	pr_info("bkyksu: TYPECOW add %s %s id=%u bucket=%u nel=%u->%u\n",
		is_attr ? "attr" : "type", name, new, b, oldnel, oldnel + 1U);
	return d;
}

static struct bky_sp_expr_map *bky_sp_expr_find(u64 expr)
{
	struct bky_sp_expr_map *m;

	for (m = bky_expr_maps; m; m = m->next)
		if (m->expr == expr)
			return m;
	return NULL;
}

/*
 * The CEXPR_NAMES evaluator (target 0xffffffc010b42ce8) tests the bitset at
 * constraint_expr+0x10 directly; the type_set at +0x20 is only used when the
 * policy is expanded.  A newly added typeattribute must therefore also grow
 * the expression's cached names bitset.  The expression lives in protected
 * policy storage, so copy its bitmap into ordinary memory once and publish
 * the new node pointer, then the larger highbit, through HHEE pwrite.
 */
static int bky_sp_expr_names_set(u64 expr, u32 bit)
{
	struct bky_sp_expr_map *m;
	u64 oldnode, newnode;
	u32 oldhigh, oldflags, newhigh;
	int rc;

	m = bky_sp_expr_find(expr);
	if (!m) {
		m = kzalloc(sizeof(*m), GFP_KERNEL);
		if (!m)
			return -ENOMEM;
		m->expr = expr;
		m->bm.node = bky_sp_copy_nodes((struct bky_sp_ebitmap_node *)
			(uintptr_t)READ_ONCE(*(u64 *)(uintptr_t)
				(expr + BKY_SP_CEXPR_NAMES_OFF)));
		if (IS_ERR(m->bm.node)) {
			rc = PTR_ERR(m->bm.node);
			kfree(m);
			return rc;
		}
		m->bm.highbit = READ_ONCE(*(u32 *)(uintptr_t)
			(expr + BKY_SP_CEXPR_NAMES_OFF + 8U));
		m->bm.protectable = 0;
		m->next = bky_expr_maps;
		bky_expr_maps = m;
	}
	oldnode = READ_ONCE(*(u64 *)(uintptr_t)(expr + BKY_SP_CEXPR_NAMES_OFF));
	oldhigh = READ_ONCE(*(u32 *)(uintptr_t)(expr + BKY_SP_CEXPR_NAMES_OFF + 8U));
	oldflags = READ_ONCE(*(u32 *)(uintptr_t)(expr + BKY_SP_CEXPR_NAMES_OFF + 12U));
	rc = bky_sp_ebset(&m->bm, bit, 1);
	if (rc)
		return rc;
	newnode = (u64)(unsigned long)m->bm.node;
	newhigh = m->bm.highbit;
	smp_wmb();
	/* Readers gate on highbit, so the prepared node copy is published first. */
	rc = bky_sp_pwrite(expr + BKY_SP_CEXPR_NAMES_OFF, 8, newnode, NULL);
	if (rc)
		goto fail;
	rc = bky_sp_pwrite(expr + BKY_SP_CEXPR_NAMES_OFF + 8U, 4, newhigh, NULL);
	if (rc)
		goto rollback_node;
	rc = bky_sp_pwrite(expr + BKY_SP_CEXPR_NAMES_OFF + 12U, 4,
			   oldflags & 0xffU, NULL);
	if (rc)
		goto rollback_high;
	return 0;

rollback_high:
	(void)bky_sp_pwrite(expr + BKY_SP_CEXPR_NAMES_OFF + 8U, 4, oldhigh, NULL);
rollback_node:
	(void)bky_sp_pwrite(expr + BKY_SP_CEXPR_NAMES_OFF, 8, oldnode, NULL);
fail:
	pr_err("bkyksu: TYPECOW constraint publish expr=%px rc=%d\n",
	       (void *)(uintptr_t)expr, rc);
	return rc;
}

static int bky_sp_update_constraints(u64 policy, u32 type_val, u32 attr_val)
{
	u64 htable, bnode, cd, cn, expr, tset;
	u32 size, b, changed = 0;
	int rc;

	htable = READ_ONCE(*(u64 *)(uintptr_t)(policy + BKY_SP_PCLASSES_OFF));
	size = READ_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_PCLASSES_OFF + 8U));
	if (!htable || (htable >> 48) != 0xffffUL || !size || size > 65536U)
		return -EINVAL;
	for (b = 0; b < size; b++) {
		u32 chain_guard = 0;

		bnode = READ_ONCE(*(u64 *)(uintptr_t)(htable + (u64)b * 8U));
		while (bnode && chain_guard++ < 4096U) {
			u32 cn_guard = 0;

			if ((bnode >> 48) != 0xffffUL)
				return -EFAULT;
			cd = READ_ONCE(*(u64 *)(uintptr_t)(bnode + 8U));
			bnode = READ_ONCE(*(u64 *)(uintptr_t)(bnode + 16U));
			if (!cd || (cd >> 48) != 0xffffUL)
				continue;
			cn = READ_ONCE(*(u64 *)(uintptr_t)
				       (cd + BKY_SP_CLASS_CONSTRAINTS_OFF));
			while (cn && cn_guard++ < 4096U) {
				u32 expr_guard = 0;

				if ((cn >> 48) != 0xffffUL)
					return -EFAULT;
				expr = READ_ONCE(*(u64 *)(uintptr_t)
						 (cn + BKY_SP_CNODE_EXPR_OFF));
				cn = READ_ONCE(*(u64 *)(uintptr_t)
					       (cn + BKY_SP_CNODE_NEXT_OFF));
				while (expr && expr_guard++ < 4096U) {
					if ((expr >> 48) != 0xffffUL)
						return -EFAULT;
					if (READ_ONCE(*(u32 *)(uintptr_t)expr) ==
					    BKY_SP_CEXPR_NAMES_TYPE) {
						tset = READ_ONCE(*(u64 *)(uintptr_t)(expr +
							BKY_SP_CEXPR_TSET_OFF));
						if (tset && (tset >> 48) == 0xffffUL) {
							rc = bky_sp_ebget((const struct
								bky_sp_ebitmap *)
								(uintptr_t)tset, attr_val - 1U);
							if (rc < 0) {
								pr_err("bkyksu: TYPECOW constraint membership probe failed rc=%d\n", rc);
								return rc;
							}
							if (rc > 0) {
								rc = bky_sp_expr_names_set(expr,
									type_val - 1U);
								if (rc)
									return rc;
								changed++;
							}
						}
					}
					expr = READ_ONCE(*(u64 *)(uintptr_t)
							 (expr + BKY_SP_CEXPR_NEXT_OFF));
				}
				if (expr_guard >= 4096U) {
					pr_err("bkyksu: TYPECOW constraint expr chain too long\n");
					return -ELOOP;
				}
			}
			if (cn_guard >= 4096U) {
				pr_err("bkyksu: TYPECOW constraint node chain too long\n");
				return -ELOOP;
			}
		}
		if (chain_guard >= 4096U) {
			pr_err("bkyksu: TYPECOW class chain too long\n");
			return -ELOOP;
		}
	}
	if (changed)
		smp_wmb();
	pr_info("bkyksu: TYPECOW type=%u attr=%u constraint_exprs=%u\n",
		type_val, attr_val, changed);
	return 0;
}

static int bky_sp_type_set_attr(u64 policy, struct bky_sp_type_datum *type,
				struct bky_sp_type_datum *attr)
{
	struct bky_sp_type_state *st = &bky_types;
	struct bky_sp_ebitmap *bm;
	struct bky_sp_ebitmap_node *chain;
	u32 idx;
	int rc;

	if (!type || !attr || type->attribute || !attr->attribute)
		return -EINVAL;
	idx = type->value - 1U;
	rc = bky_sp_types_cow(policy, idx + 1U);
	if (rc)
		return rc;
	if (idx >= st->cap)
		return -EINVAL;
	bm = &st->maps[idx];
	if (!st->map_owned[idx]) {
		chain = bky_sp_copy_nodes(READ_ONCE(bm->node));
		if (IS_ERR(chain))
			return PTR_ERR(chain);
		WRITE_ONCE(bm->node, chain);
		WRITE_ONCE(bm->protectable, 0);
		smp_wmb();
		st->map_owned[idx] = 1;
	}
	rc = bky_sp_ebset(bm, attr->value - 1U, 1);
	if (rc)
		return rc;
	smp_wmb();
	return bky_sp_update_constraints(policy, type->value, attr->value);
}

static int bky_sp_declare_attr(u64 policy, const char *name)
{
	struct bky_sp_type_datum *d = bky_sp_type_add(policy, name, true);

	if (IS_ERR(d))
		return PTR_ERR(d);
	if (!d->attribute)
		return -EEXIST;
	return 0;
}

static int bky_sp_add_type_attr(u64 policy, const char *tname, const char *aname)
{
	struct bky_sp_type_datum *t, *a;

	t = bky_sp_datum(policy, tname);
	a = bky_sp_datum(policy, aname);
	if (!t || !a)
		return -ENOENT;
	return bky_sp_type_set_attr(policy, t, a);
}

static u32 bky_sp_symtab_all_mask(u64 symtab)
{
	u64 htable, node;
	u32 size, i, mask = 0;

	if (!symtab || (symtab >> 48) != 0xffffUL)
		return 0;
	htable = READ_ONCE(*(u64 *)(uintptr_t)symtab);
	size = READ_ONCE(*(u32 *)(uintptr_t)(symtab + 8));
	if (!htable || (htable >> 48) != 0xffffUL || !size || size > 4096U)
		return 0;
	for (i = 0; i < size; i++) {
		u32 chain = 0;

		node = READ_ONCE(*(u64 *)(uintptr_t)(htable + (u64)i * sizeof(u64)));
		while (node && chain++ < 1024U) {
			u64 datum;
			u32 value;

			if ((node >> 48) != 0xffffUL || (node & 7ULL))
				break;
			datum = READ_ONCE(*(u64 *)(uintptr_t)(node + 8));
			node = READ_ONCE(*(u64 *)(uintptr_t)(node + 16));
			if (!datum || (datum >> 48) != 0xffffUL)
				continue;
			value = READ_ONCE(*(u32 *)(uintptr_t)datum);
			if (value >= 1U && value <= 32U)
				mask |= 1U << (value - 1U);
		}
	}
	return mask;
}

static bool bky_sp_class_lookup(u64 policy, const char *name, u16 *cls, u64 *cd_out)
{
	u64 cd;
	u32 value;

	cd = (u64)(unsigned long)bky_sp_symsearch(policy + BKY_SP_PCLASSES_OFF, name);
	if (!cd || (cd >> 48) != 0xffffUL)
		return false;
	value = READ_ONCE(*(u32 *)(uintptr_t)cd);
	if (!value || value >= 0xffffU)
		return false;
	*cls = (u16)value;
	*cd_out = cd;
	return true;
}

static u32 bky_sp_class_all_perms(u64 cd)
{
	u64 com;
	u32 mask;

	mask = bky_sp_symtab_all_mask(cd + 0x18);
	com = READ_ONCE(*(u64 *)(uintptr_t)(cd + 0x10));
	if (com && (com >> 48) == 0xffffUL)
		mask |= bky_sp_symtab_all_mask(com + 0x08);
	return mask;
}

static u32 bky_sp_class_perm(u64 cd, const char *perm)
{
	u64 pd, com;
	u32 value;

	if (!strcmp(perm, "*"))
		return bky_sp_class_all_perms(cd);
	pd = (u64)(unsigned long)bky_sp_symsearch(cd + 0x18, perm);
	if (!pd) {
		com = READ_ONCE(*(u64 *)(uintptr_t)(cd + 0x10));
		if (com && (com >> 48) == 0xffffUL)
			pd = (u64)(unsigned long)bky_sp_symsearch(com + 0x08, perm);
	}
	if (!pd || (pd >> 48) != 0xffffUL)
		return 0;
	value = READ_ONCE(*(u32 *)(uintptr_t)pd);
	if (value < 1U || value > 32U)
		return 0;
	return 1U << (value - 1U);
}

static void bky_sp_stats(struct bky_sp_engine *e, const char *why, int rc)
{
	e->last_rc = rc;
	pr_info("bkyksu: SEPOL_%s rc=%d rules=%u mods=%u/%u inserts=%u groups=%u nel=%u->%u mirrored=%u\n",
		why, rc, e->rule_count, e->mod_edited, e->mod_count,
		e->insert_count, e->group_count, e->nel_before, e->nel_after,
		e->nel_mirrored);
}

static void bky_sp_rollback(struct bky_sp_engine *e, u32 *errors)
{
	u32 i, errs = 0;

	for (i = e->group_count; i-- > 0;) {
		struct bky_sp_group *g = &e->groups[i];

		if (!g->published)
			continue;
		if (bky_sp_pwrite(g->anchor, 8U, g->old_head, NULL))
			errs++;
		g->published = 0;
	}
	for (i = e->mod_count; i-- > 0;) {
		struct bky_sp_mod *m = &e->mods[i];

		if (!m->edited)
			continue;
		if (bky_sp_pwrite(m->node + 8U, 4U, m->before, NULL))
			errs++;
		m->edited = 0;
	}
	if (e->nel_mirrored) {
		if (bky_sp_pwrite(e->real_policy + BKY_SP_AV_OFF + 8U, 4U,
				  e->nel_before, NULL))
			errs++;
		e->nel_mirrored = 0;
	}
	if (e->policy && e->nel_after != e->nel_before)
		WRITE_ONCE(*(u32 *)(uintptr_t)(e->policy + BKY_SP_AV_OFF + 8U),
			   e->nel_before);
	(void)bky_sp_reset_avc();
	*errors = errs;
}

static int bky_sp_add_rule(struct bky_sp_engine *e, u16 s, u16 t, u16 c, u32 perms)
{
	u32 bucket = bky_sp_hash(s, t, c, e->mask);
	u64 node, anchor, tail;
	u32 i;
	int rc;

	if (!perms)
		return -EINVAL;
	e->rule_count++;
	rc = bky_sp_scan(e, bucket, s, t, c, &node, &anchor, &tail);
	if (rc)
		return rc;
	if (node) {
		for (i = 0; i < e->mod_count; i++) {
			if (e->mods[i].node == node) {
				e->mods[i].want |= perms;
				return 0;
			}
		}
		if (e->mod_count >= BKY_SP_MAX_RULES)
			return -ENOSPC;
		e->mods[e->mod_count].node = node;
		e->mods[e->mod_count].before = READ_ONCE(*(u32 *)(uintptr_t)(node + 8U));
		e->mods[e->mod_count].want = e->mods[e->mod_count].before | perms;
		e->mods[e->mod_count].edited = 0;
		e->mods[e->mod_count].source = s;
		e->mods[e->mod_count].target = t;
		e->mods[e->mod_count].class = c;
		e->mod_count++;
		return 0;
	}
	for (i = 0; i < e->insert_count; i++) {
		struct bky_sp_insert *in = &e->inserts[i];

		if (in->source == s && in->target == t && in->class == c) {
			in->perms |= perms;
			return 0;
		}
	}
	if (e->insert_count >= BKY_SP_MAX_INSERTS)
		return -ENOSPC;
	{
		struct bky_sp_insert *in = &e->inserts[e->insert_count++];

		memset(in, 0, sizeof(*in));
		in->source = s;
		in->target = t;
		in->class = c;
		in->perms = perms;
		in->bucket = bucket;
		in->anchor = anchor;
		in->baseline_next = tail;
	}
	return 0;
}

struct bky_sp_type_list {
	u16 *vals;
	u32 count;
};

static int bky_sp_collect_primary_types(struct bky_sp_engine *e,
					struct bky_sp_type_list *out)
{
	u64 symtab = e->policy + BKY_SP_PTYPES_OFF;
	u64 htable, node;
	u32 size, nel, nprim, limit, i;

	out->vals = NULL;
	out->count = 0;
	htable = READ_ONCE(*(u64 *)(uintptr_t)symtab);
	size = READ_ONCE(*(u32 *)(uintptr_t)(symtab + 8));
	nel = READ_ONCE(*(u32 *)(uintptr_t)(symtab + 0x0cU));
	nprim = READ_ONCE(*(u32 *)(uintptr_t)(symtab + 0x10U));
	if (!htable || (htable >> 48) != 0xffffUL || !size || size > 65536U ||
	    !nel || !nprim || nel > 0x100000U || nprim > 0xfff0U)
		return -EINVAL;
	/* Exact live table cardinality, not a hash-bucket multiple.  nel counts
	 * every hashtab node (types, attributes, aliases), so it is a strict
	 * upper bound for the number of primary members. */
	limit = max(nel, nprim) + 1U;
	out->vals = kvmalloc_array(limit, sizeof(u16), GFP_KERNEL);
	if (!out->vals)
		return -ENOMEM;
	for (i = 0; i < size; i++) {
		u32 chain = 0;

		node = READ_ONCE(*(u64 *)(uintptr_t)(htable + (u64)i * sizeof(u64)));
		while (node && chain++ < 2048U) {
			u64 datum;
			u32 val;
			u8 primary, attribute;

			if ((node >> 48) != 0xffffUL || (node & 7ULL))
				break;
			datum = READ_ONCE(*(u64 *)(uintptr_t)(node + 8));
			node = READ_ONCE(*(u64 *)(uintptr_t)(node + 16));
			if (!datum || (datum >> 48) != 0xffffUL)
				continue;
			val = READ_ONCE(*(u32 *)(uintptr_t)datum);
			primary = READ_ONCE(*(u8 *)(uintptr_t)(datum + 8));
			attribute = READ_ONCE(*(u8 *)(uintptr_t)(datum + 9));
			if (!val || val >= 0xffffU || attribute || !primary)
				continue;
			if (out->count < limit)
				out->vals[out->count++] = (u16)val;
		}
	}
	return out->count ? 0 : -ENOENT;
}

static int bky_sp_add_named_rule(struct bky_sp_engine *e, const char *src,
				 const char *tgt, const char *cls, const char *perm)
{
	u64 cd;
	u16 s, t, c;
	u32 mask;

	if (!bky_sp_type_datum(e->policy, src, &s, NULL) ||
	    !bky_sp_type_datum(e->policy, tgt, &t, NULL) ||
	    !bky_sp_class_lookup(e->policy, cls, &c, &cd))
		return -ENOENT;
	mask = bky_sp_class_perm(cd, perm);
	if (!mask)
		return -EINVAL;
	return bky_sp_add_rule(e, s, t, c, mask);
}

/*
 * Vector's bundled policy predates this vendor's fd-use checks.  Its
 * dex2oat wrapper receives the interpreter and liboat_hook descriptors over
 * a SCM_RIGHTS socket from system_server; without these two allows the
 * wrapper exits through execve("/proc/self/fd/-1").  The Vector rule set
 * does not mention them, so admit only these exact object transitions when
 * the batch itself declared Vector's xposed_file/xposed_data types.
 */
static int bky_sp_vector_compat(struct bky_sp_engine *e)
{
	static const struct {
		const char *src, *tgt, *cls, *perm;
	} extra[] = {
		{ "dex2oat", "system_server", "fd", "use" },
		{ "system_server", "dex2oat", "unix_stream_socket", "*" },
	};
	u32 i;
	int rc = 0;

	for (i = 0; i < ARRAY_SIZE(extra) && !rc; i++) {
		rc = bky_sp_add_named_rule(e, extra[i].src, extra[i].tgt,
					   extra[i].cls, extra[i].perm);
		if (!rc)
			pr_info("bkyksu: sepol Vector compat allow %s %s %s %s\n",
				extra[i].src, extra[i].tgt, extra[i].cls, extra[i].perm);
	}
	return rc;
}

static int bky_sp_expand_allow(struct bky_sp_engine *e, const char *src,
			       const char *tgt, const char *cls, const char *perm)
{
	u64 cd;
	u16 c, sv, tv;
	u32 pmask;
	bool src_all = !strcmp(src, "*"), tgt_all = !strcmp(tgt, "*");
	int rc = 0;

	if (!bky_sp_class_lookup(e->policy, cls, &c, &cd))
		return -ENOENT;
	pmask = bky_sp_class_perm(cd, perm);
	if (!pmask)
		return -EINVAL;
	if (src_all) {
		struct bky_sp_type_list types;
		u32 i;

		if (tgt_all)
			return -EOPNOTSUPP;
		if (!bky_sp_resolve_type(e, tgt, &tv))
			return -ENOENT;
		rc = bky_sp_collect_primary_types(e, &types);
		if (rc)
			return rc;
		for (i = 0; i < types.count && rc == 0; i++)
			rc = bky_sp_add_rule(e, types.vals[i], tv, c, pmask);
		kvfree(types.vals);
		return rc;
	}
	if (!bky_sp_resolve_type(e, src, &sv))
		return -ENOENT;
	if (tgt_all) {
		struct bky_sp_type_list types;
		u32 i;

		rc = bky_sp_collect_primary_types(e, &types);
		if (rc)
			return rc;
		for (i = 0; i < types.count && rc == 0; i++)
			rc = bky_sp_add_rule(e, sv, types.vals[i], c, pmask);
		kvfree(types.vals);
		return rc;
	}
	if (!bky_sp_resolve_type(e, tgt, &tv))
		return -ENOENT;
	return bky_sp_add_rule(e, sv, tv, c, pmask);
}

static int bky_sp_expected_argc(u32 cmd)
{
	switch (cmd) {
	case BKY_SP_CMD_NORMAL_PERM: return 4;
	case BKY_SP_CMD_XPERM: return 5;
	case BKY_SP_CMD_TYPE_STATE: return 1;
	case BKY_SP_CMD_TYPE:
	case BKY_SP_CMD_TYPE_ATTR: return 2;
	case BKY_SP_CMD_ATTR: return 1;
	case BKY_SP_CMD_TYPE_TRANSITION: return 5;
	case BKY_SP_CMD_TYPE_CHANGE: return 4;
	case BKY_SP_CMD_GENFSCON: return 3;
	default: return -EINVAL;
	}
}

static int bky_sp_read_string(const u8 **cur, const u8 *end, const char **out)
{
	u32 len;
	const char *str;

	if ((size_t)(end - *cur) < sizeof(len))
		return -EINVAL;
	memcpy(&len, *cur, sizeof(len));
	*cur += sizeof(len);
	if (len >= (size_t)(end - *cur))
		return -EINVAL;
	str = (const char *)*cur;
	if (memchr(str, '\0', len) != NULL || str[len] != '\0')
		return -EINVAL;
	*cur += len + 1U;
	*out = len == 0 ? "*" : str;
	return 0;
}

static int bky_sp_declare_type(struct bky_sp_engine *e, const char *name,
			       const char *attr)
{
	struct bky_sp_type_datum *t, *a;
	int rc;

	/* Validate the attribute first, so a bad initial attribute does not
	 * leave a half-declared primary type behind. */
	a = bky_sp_datum(e->policy, attr);
	if (!a || !a->attribute)
		return -EINVAL;
	t = bky_sp_type_add(e->policy, name, false);
	if (IS_ERR(t))
		return PTR_ERR(t);
	if (t->attribute)
		return -EEXIST;
	rc = bky_sp_type_set_attr(e->policy, t, a);
	if (rc)
		return rc;
	if (strstr(name, "xposed_"))
		e->vector_compat = true;
	return 0;
}

/*
 * Parse and apply one KernelSU sepolicy batch.  Unsupported statements are
 * counted as failures, exactly as upstream: the return value is the number
 * of successfully applied atomic commands, or a negative errno if the batch
 * itself could not be read or the write transaction failed.
 */
long ksu_bky_sepolicy_apply(void __user *user_data, u64 data_len)
{
	struct bky_sp_engine *e;
	u8 *payload;
	const u8 *cur, *end;
	u64 state, policy, real, te, htable, pool;
	u32 nel, nslot, mask, i;
	u32 success = 0, index = 0, errors = 0;
	int rc;
	bool nel_done = false;

	if (!user_data || !data_len)
		return -EINVAL;
	if (data_len > BKY_SP_MAX_BATCH)
		return -E2BIG;
	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;
	e->mods = kvmalloc_array(BKY_SP_MAX_RULES, sizeof(*e->mods), GFP_KERNEL);
	e->inserts = kvmalloc_array(BKY_SP_MAX_INSERTS, sizeof(*e->inserts), GFP_KERNEL);
	e->groups = kvmalloc_array(BKY_SP_MAX_INSERTS, sizeof(*e->groups), GFP_KERNEL);
	if (!e->mods || !e->inserts || !e->groups) {
		rc = -ENOMEM;
		goto out_free;
	}
	memset(e->mods, 0, BKY_SP_MAX_RULES * sizeof(*e->mods));
	memset(e->inserts, 0, BKY_SP_MAX_INSERTS * sizeof(*e->inserts));
	memset(e->groups, 0, BKY_SP_MAX_INSERTS * sizeof(*e->groups));
	payload = kvmalloc(data_len, GFP_KERNEL);
	if (!payload) {
		rc = -ENOMEM;
		goto out_free;
	}
	if (copy_from_user(payload, user_data, data_len)) {
		rc = -EFAULT;
		goto out_payload;
	}
	mutex_lock(&bky_sp_mutex);
	state = (u64)(unsigned long)kallsyms_lookup_name("selinux_state");
	if (!state) {
		rc = -ENODEV;
		goto out_unlock;
	}
	policy = READ_ONCE(*(u64 *)(uintptr_t)(state + BKY_SP_STATE_POLICY_OFF));
	real = (u64)ksu_bky_real_policy_addr();
	if (policy != (u64)ksu_bky_clone_policy_addr() || (policy >> 48) != 0xffffUL) {
		pr_err("bkyksu: sepol requires active policy clone (live=%llx clone=%llx)\n",
		       (unsigned long long)policy,
		       (unsigned long long)ksu_bky_clone_policy_addr());
		rc = -EINVAL;
		goto out_unlock;
	}
	te = policy + BKY_SP_AV_OFF;
	htable = READ_ONCE(*(u64 *)(uintptr_t)te);
	nel = READ_ONCE(*(u32 *)(uintptr_t)(te + 8));
	nslot = READ_ONCE(*(u32 *)(uintptr_t)(te + 12));
	mask = READ_ONCE(*(u32 *)(uintptr_t)(te + 16));
	pool = (u64)(unsigned long)((char *)&init_task + BKY_SP_SELINUX_POOL_DELTA);
	if ((htable >> 48) != 0xffffUL || (htable & 7ULL) || !nel || !nslot ||
	    !mask || nslot != mask + 1U) {
		rc = -EINVAL;
		goto out_unlock;
	}
	if ((real >> 48) != 0xffffUL)
		real = policy; /* clone only; never dereference a bad mirror */
	e->policy = policy;
	e->real_policy = real;
	e->htable = htable;
	e->pool = pool;
	e->mask = mask;
	e->nslot = nslot;
	e->nel_before = nel;
	e->nel_after = nel;

	cur = payload;
	end = payload + data_len;
	rc = 0;
	while (cur < end) {
		struct bky_sp_hdr h;
		const char *args[BKY_SP_MAX_ARGS] = { 0 };
		int argc, a, cmd_rc;

		if ((size_t)(end - cur) < sizeof(h)) {
			rc = -EINVAL;
			break;
		}
		memcpy(&h, cur, sizeof(h));
		cur += sizeof(h);
		argc = bky_sp_expected_argc(h.cmd);
		if (argc < 0) {
			pr_err("bkyksu: sepol #%u unknown cmd=%u sub=%u\n", index, h.cmd, h.subcmd);
			rc = -EINVAL;
			break;
		}
		for (a = 0; a < argc; a++) {
			rc = bky_sp_read_string(&cur, end, &args[a]);
			if (rc)
				break;
		}
		if (rc) {
			pr_err("bkyksu: sepol #%u malformed cmd=%u\n", index, h.cmd);
			break;
		}
		rc = 0;
		switch (h.cmd) {
		case BKY_SP_CMD_NORMAL_PERM:
			if (h.subcmd != BKY_SP_SUB_PERM_ALLOW) {
				pr_info("bkyksu: sepol #%u subcmd=%u unsupported only allow\n", index, h.subcmd);
				cmd_rc = -EOPNOTSUPP;
				break;
			}
			cmd_rc = bky_sp_expand_allow(e, args[0], args[1], args[2], args[3]);
			break;
		case BKY_SP_CMD_TYPE:
			cmd_rc = bky_sp_declare_type(e, args[0], args[1]);
			break;
		case BKY_SP_CMD_TYPE_ATTR: {
			cmd_rc = bky_sp_add_type_attr(e->policy, args[0], args[1]);
			break;
		}
		case BKY_SP_CMD_ATTR:
			cmd_rc = bky_sp_declare_attr(e->policy, args[0]);
			break;
		default:
			cmd_rc = -EOPNOTSUPP;
			break;
		}
		pr_info("bkyksu: sepol #%u cmd=%u sub=%u args=[%s|%s|%s|%s|%s] rc=%d\n",
			index, h.cmd, h.subcmd,
			argc > 0 ? args[0] : "-", argc > 1 ? args[1] : "-",
			argc > 2 ? args[2] : "-", argc > 3 ? args[3] : "-",
			argc > 4 ? args[4] : "-", cmd_rc);
		if (!cmd_rc)
			success++;
		index++;
	}
	if (rc) {
		goto out_unlock;
	}
	if (e->vector_compat) {
		int compat_rc = bky_sp_vector_compat(e);

		if (compat_rc) {
			pr_err("bkyksu: sepol Vector compat rules failed rc=%d\n", compat_rc);
			rc = compat_rc;
			goto out_unlock;
		}
	}
	if (!e->insert_count && !e->mod_count) {
		pr_info("bkyksu: TYPECOW types/attributes changed=%u; resetting AVC\n",
			success);
		(void)bky_sp_reset_avc();
		bky_sp_stats(e, "NOOP", 0);
		rc = (long)success;
		goto out_unlock;
	}
	e->nel_after = e->nel_before + e->insert_count;

	/* Phase 1: widen existing protected ALLOWED datas. */
	for (i = 0; i < e->mod_count; i++) {
		struct bky_sp_mod *m = &e->mods[i];
		u32 after = 0;

		if (i < 12U)
			pr_info("bkyksu: sepol MOD #%u %u->%u cls=%u before=0x%x want=0x%x\n",
				i, m->source, m->target, m->class, m->before, m->want);
		if (m->want == m->before) {
			m->edited = 1; /* no-op, nothing to roll back */
			continue;
		}
		rc = bky_sp_pwrite(m->node + 8U, 4U, m->want, &after);
		if (i < 12U)
			pr_info("bkyksu: sepol MOD #%u after=0x%x rc=%d\n", i, after, rc);
		if (after == m->want)
			m->edited = 1;
		if (after == m->want)
			e->mod_edited++;
		if (rc) {
			bky_sp_stats(e, "MOD_FAIL", rc);
			bky_sp_rollback(e, &errors);
			pr_emerg("bkyksu: SEPOL_MOD_FAIL idx=%u rc=%d rollback_errors=%u\n", i, rc, errors);
			rc = -EIO;
			goto out_unlock;
		}
	}

	/* Phase 2: allocate new ALLOWED nodes from the vendor selinux_pool. */
	for (i = 0; i < e->insert_count; i++) {
		struct bky_sp_insert *in = &e->inserts[i];
		struct prmem_pool *pp = (struct prmem_pool *)(uintptr_t)pool;
		void *mem;
		u64 key;

		mem = pmalloc_aligned(pp, BKY_SP_NODE_SIZE, -1, PRMEM_NO_FLAGS);
		if (!mem || ((u64)(unsigned long)mem >> 48) != 0xffffUL ||
		    ((u64)(unsigned long)mem & 7ULL)) {
			rc = -ENOMEM;
			bky_sp_stats(e, "ALLOC_FAIL", rc);
			bky_sp_rollback(e, &errors);
			goto out_unlock;
		}
		memset(mem, 0, BKY_SP_NODE_SIZE);
		key = (u64)in->source | ((u64)in->target << 16) |
		      ((u64)in->class << 32) | ((u64)BKY_SP_ALLOWED << 48);
		*(u64 *)mem = key;
		*(u64 *)((u8 *)mem + 8) = (u64)in->perms;
		*(u64 *)((u8 *)mem + 16) = in->baseline_next;
		in->node = (u64)(unsigned long)mem;
	}

	/*
	 * Phase 3: build each same-anchor sub-chain in ascending tuple order,
	 * then publish its lowest node with one protected head-pointer store.
	 * New nodes are still writable pool memory until registered/published.
	 */
	for (i = 0; i < e->insert_count; i++) {
		struct bky_sp_insert *seed = &e->inserts[i];
		struct bky_sp_group *g;
		u64 head = 0;

		if (seed->scheduled)
			continue;
		if (e->group_count >= BKY_SP_MAX_INSERTS) {
			rc = -ENOSPC;
			goto publish_fail;
		}
		g = &e->groups[e->group_count++];
		g->anchor = seed->anchor;
		g->old_head = seed->baseline_next;
		g->published = 0;
		for (;;) {
			struct bky_sp_insert *best = NULL;
			u32 j;

			/* Pick the greatest remaining tuple in this anchor group. */
			for (j = i; j < e->insert_count; j++) {
				struct bky_sp_insert *cand = &e->inserts[j];

				if (cand->scheduled || cand->anchor != seed->anchor)
					continue;
				if (!best || bky_sp_cmp_tuple(cand->source, cand->target,
							      cand->class, best) > 0)
					best = cand;
			}
			if (!best)
				break;
			WRITE_ONCE(*(u64 *)(uintptr_t)(best->node + 16U),
				   head ? head : best->baseline_next);
			smp_wmb();
			head = best->node;
			best->scheduled = 1;
		}
		if (!head) {
			rc = -EINVAL;
			goto publish_fail;
		}
		g->new_head = head;
		rc = bky_sp_pwrite(g->anchor, 8U, head, NULL);
		if (rc) {
			pr_emerg("bkyksu: SEPOL_LINK_FAIL group=%u bucket=%u anchor=%px old=%px new=%px rc=%d\n",
				 e->group_count - 1U, seed->bucket, (void *)(uintptr_t)g->anchor,
				 (void *)(uintptr_t)g->old_head, (void *)(uintptr_t)head, rc);
			goto publish_fail;
		}
		g->published = 1;
	}

	/* Phase 4: mirror nel into the original object, then switch the clone. */
	if (real != policy) {
		rc = bky_sp_pwrite(real + BKY_SP_AV_OFF + 8U, 4U, e->nel_after, NULL);
		if (rc) {
			bky_sp_stats(e, "NEL_FAIL", rc);
			rc = -EIO;
			goto publish_fail;
		}
		e->nel_mirrored = 1;
	}
	WRITE_ONCE(*(u32 *)(uintptr_t)(policy + BKY_SP_AV_OFF + 8U), e->nel_after);
	smp_wmb();
	nel_done = true;
	rc = bky_sp_reset_avc();
	if (rc) {
		bky_sp_stats(e, "RESET_FAIL", rc);
		bky_sp_rollback(e, &errors);
		rc = -EIO;
		goto out_unlock;
	}
	bky_sp_stats(e, "ACTIVE", 0);
	rc = (long)success;
	goto out_unlock;

publish_fail:
	(void)nel_done;
	bky_sp_rollback(e, &errors);
	bky_sp_stats(e, "ROLLBACK", rc);
	pr_err("bkyksu: sepol rollback errors=%u\n", errors);
	rc = -EIO;
out_unlock:
	mutex_unlock(&bky_sp_mutex);
out_payload:
	kvfree(payload);
out_free:
	kvfree(e->mods);
	kvfree(e->inserts);
	kvfree(e->groups);
	kfree(e);
	return rc;
}

int ksu_bky_sepolicy_init(void)
{
	bky_sp_ebset_fn = (bky_sp_ebset_t)(unsigned long)
		kallsyms_lookup_name("ebitmap_set_bit");
	bky_sp_ebget_fn = (bky_sp_ebget_t)(unsigned long)
		kallsyms_lookup_name("ebitmap_get_bit");
	pr_info("bkyksu: policy engine ready (COW type growth + constraint names + HHEE AVTAB; ebitmap_set_bit=%pf ebitmap_get_bit=%pf)\n",
		bky_sp_ebset_fn, bky_sp_ebget_fn);
	return 0;
}

void ksu_bky_sepolicy_exit(void)
{
	mutex_lock(&bky_sp_mutex);
	bky_sp_type_state_reset();
	mutex_unlock(&bky_sp_mutex);
}

bool ksu_bky_sepolicy_generated(void)
{
	return !!READ_ONCE(bky_types.policy);
}
