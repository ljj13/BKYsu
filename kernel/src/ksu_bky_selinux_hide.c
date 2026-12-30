// SPDX-License-Identifier: GPL-2.0
/* selinux_hide (feature id=4) verified against BKY-W20N CONFIG_DEBUG_SPINLOCK ABI */
#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uidgid.h>

#include "ksu_bky_internal.h"

#define BKY_HIDE_FILE_FOP_OFF     0x28UL
#define BKY_HIDE_FILE_PRIVATE_OFF 0x110UL
#define BKY_HIDE_INODE_IFOP_OFF   0x1a0UL
#define BKY_HIDE_DENTRY_INODE_OFF 0x30UL
#define BKY_HIDE_ACCESS_PATH      "/sys/fs/selinux/access"
#define BKY_HIDE_APP_UID_MIN      10000U
#define BKY_HIDE_PERMISSIVE_FLAG  0x0001U

static_assert(offsetof(struct file, f_op) == BKY_HIDE_FILE_FOP_OFF, "file.f_op");
static_assert(offsetof(struct file, private_data) == BKY_HIDE_FILE_PRIVATE_OFF, "file.private_data");
static_assert(offsetof(struct dentry, d_inode) == BKY_HIDE_DENTRY_INODE_OFF, "dentry.d_inode");
static_assert(offsetof(struct path, dentry) == 8, "path.dentry");

static DEFINE_MUTEX(bky_hide_lock);
static atomic_t bky_hide_enabled = ATOMIC_INIT(0);
static bool bky_hide_installed;
static struct path bky_hide_path;
static struct inode *bky_hide_inode;
static const struct file_operations *bky_hide_orig_fops;
static struct file_operations bky_hide_fops;

static inline const struct file_operations *bky_inode_fop(const void *inode)
{
	return *(const struct file_operations *const *)((const char *)inode + BKY_HIDE_INODE_IFOP_OFF);
}

static inline void bky_set_inode_fop(void *inode, const struct file_operations *fops)
{
	WRITE_ONCE(*(const struct file_operations **)((char *)inode + BKY_HIDE_INODE_IFOP_OFF), fops);
}

static bool bky_hide_active(void)
{
	return atomic_read(&bky_hide_enabled) != 0 &&
	       from_kuid(&init_user_ns, current_uid()) >= BKY_HIDE_APP_UID_MIN;
}

static void bky_hide_scrub(struct file *file)
{
	struct simple_transaction_argresp *ar = file->private_data;
	char *data, out[16];
	ssize_t end, i, tok, j;
	unsigned int flags = 0, digits = 0;
	int out_len;

	if (!ar || ar->size <= 0 || ar->size > SIMPLE_TRANSACTION_LIMIT)
		return;
	data = ar->data;
	end = ar->size;
	while (end > 0 && (data[end - 1] == '\n' || data[end - 1] == '\r'))
		end--;
	i = end - 1;
	while (i >= 0 && data[i] != ' ')
		i--;
	tok = i + 1;
	if (tok >= end || (end - tok) > 8)
		return;
	for (j = tok; j < end; j++) {
		char c = data[j];
		unsigned int v;

		if (c >= '0' && c <= '9')
			v = (unsigned int)(c - '0');
		else if (c >= 'a' && c <= 'f')
			v = (unsigned int)(c - 'a' + 10);
		else
			return;
		flags = (flags << 4) | v;
		digits++;
	}
	if (!digits)
		return;
	flags &= ~BKY_HIDE_PERMISSIVE_FLAG;
	out_len = scnprintf(out, sizeof(out), "%x", flags);
	if (out_len > 0 && (ssize_t)out_len == end - tok)
		memcpy(data + tok, out, (size_t)out_len);
}

static noinline int __nocfi bky_call_orig_open(
	int (*fn)(struct inode *, struct file *), struct inode *in, struct file *f)
{
	return fn(in, f);
}

static noinline ssize_t __nocfi bky_call_orig_write(
	ssize_t (*fn)(struct file *, const char __user *, size_t, loff_t *),
	struct file *f, const char __user *b, size_t c, loff_t *p)
{
	return fn(f, b, c, p);
}

static int bky_hide_open(struct inode *inode, struct file *file)
{
	const struct file_operations *orig = READ_ONCE(bky_hide_orig_fops);
	const struct file_operations *old = file->f_op;

	if (bky_hide_active())
		return 0;
	if (!orig)
		return -EIO;
	if (orig->owner && !try_module_get(orig->owner))
		return -ENODEV;
	file->f_op = orig;
	if (old && old->owner)
		module_put(old->owner);
	if (orig->open)
		return bky_call_orig_open(orig->open, inode, file);
	return 0;
}

static ssize_t bky_hide_write(struct file *file, const char __user *buf,
			      size_t count, loff_t *ppos)
{
	const struct file_operations *orig = READ_ONCE(bky_hide_orig_fops);
	ssize_t ret;

	if (!orig || !orig->write)
		return -EIO;
	ret = bky_call_orig_write(orig->write, file, buf, count, ppos);
	if (ret > 0 && bky_hide_active())
		bky_hide_scrub(file);
	return ret;
}

static int bky_hide_install(void)
{
	struct inode *inode;
	int rc;

	memset(&bky_hide_path, 0, sizeof(bky_hide_path));
	rc = kern_path(BKY_HIDE_ACCESS_PATH, LOOKUP_FOLLOW, &bky_hide_path);
	if (rc)
		return rc;
	inode = *(struct inode **)((char *)bky_hide_path.dentry + BKY_HIDE_DENTRY_INODE_OFF);
	if (!inode || !bky_inode_fop(inode)) {
		path_put(&bky_hide_path);
		return -ENOENT;
	}
	bky_hide_inode = inode;
	bky_hide_orig_fops = bky_inode_fop(inode);
	bky_hide_fops = *bky_hide_orig_fops;
	bky_hide_fops.owner = THIS_MODULE;
	bky_hide_fops.open = bky_hide_open;
	bky_hide_fops.write = bky_hide_write;
	smp_wmb();
	bky_set_inode_fop(inode, &bky_hide_fops);
	return 0;
}

static void bky_hide_uninstall(void)
{
	if (bky_hide_inode && bky_hide_orig_fops) {
		bky_set_inode_fop(bky_hide_inode, bky_hide_orig_fops);
		path_put(&bky_hide_path);
		bky_hide_inode = NULL;
	}
}

bool ksu_selinux_hide_enabled(void) { return atomic_read(&bky_hide_enabled) != 0; }

int ksu_selinux_hide_set(bool en)
{
	int rc = 0;

	mutex_lock(&bky_hide_lock);
	if (en) {
		if (!bky_hide_installed) {
			rc = bky_hide_install();
			if (!rc)
				bky_hide_installed = true;
		}
		if (!rc)
			atomic_set(&bky_hide_enabled, 1);
	} else {
		atomic_set(&bky_hide_enabled, 0);
		if (bky_hide_installed) {
			bky_hide_uninstall();
			bky_hide_installed = false;
		}
	}
	mutex_unlock(&bky_hide_lock);
	return rc;
}

int ksu_selinux_hide_init(void) { atomic_set(&bky_hide_enabled, 0); bky_hide_installed = false; return 0; }
void ksu_selinux_hide_exit(void) { (void)ksu_selinux_hide_set(false); }
