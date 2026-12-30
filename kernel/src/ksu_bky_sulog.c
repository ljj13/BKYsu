// SPDX-License-Identifier: GPL-2.0
/* KernelSU SULog event queue and [ksu_sulog] anon fd for BKY-W20N. */
#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/build_bug.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/wait.h>

#include "ksu_bky_internal.h"

static_assert(sizeof(struct ksu_sulog_event) == 52, "sulog event size");
static_assert(sizeof(struct ksu_sulog_record_hdr) == 24, "sulog hdr size");

#define BKY_SULOG_MAX_QUEUED   256U
#define BKY_SULOG_MAX_PAYLOAD  2048U
#define BKY_SULOG_MAX_FILENAME 256U
#define BKY_SULOG_ARG_CHUNK    256U

struct bky_sulog_node {
	struct list_head list;
	struct ksu_sulog_record_hdr hdr;
	u8 data[];
};

struct bky_sulog_queue {
	spinlock_t lock;
	struct mutex read_lock;
	struct list_head pending;
	wait_queue_head_t read_wait;
	u32 queued;
	u64 next_seq, dropped_total, dropped_pending;
	u64 dropped_first_seq, dropped_last_seq;
	bool closed;
};

static struct bky_sulog_queue bky_sulog_q;
static DEFINE_MUTEX(bky_sulog_fd_lock);
static bool bky_sulog_fd_active;
static atomic_t bky_sulog_enabled = ATOMIC_INIT(0);

static inline bool bky_sulog_has_data_locked(void)
{
	return bky_sulog_q.dropped_pending || !list_empty(&bky_sulog_q.pending);
}

bool ksu_sulog_enabled(void) { return atomic_read(&bky_sulog_enabled) != 0; }
void ksu_sulog_set_enabled(bool en) { atomic_set(&bky_sulog_enabled, en ? 1 : 0); }

static int bky_sulog_push(u16 type, u16 flags, const void *data, u32 len, gfp_t gfp)
{
	struct bky_sulog_node *node = NULL;
	unsigned long irq_flags;
	u64 seq;
	int ret = 0;

	if (len > BKY_SULOG_MAX_PAYLOAD || (len && !data))
		return -EINVAL;
	node = kmalloc(sizeof(*node) + len, gfp);
	if (node) {
		INIT_LIST_HEAD(&node->list);
		node->hdr.type = type;
		node->hdr.flags = flags;
		node->hdr.len = len;
		if (len)
			memcpy(node->data, data, len);
	}
	spin_lock_irqsave(&bky_sulog_q.lock, irq_flags);
	if (bky_sulog_q.closed) {
		ret = -EPIPE;
		goto out;
	}
	seq = bky_sulog_q.next_seq++;
	if (!node || bky_sulog_q.queued >= BKY_SULOG_MAX_QUEUED) {
		bky_sulog_q.dropped_total++;
		if (!bky_sulog_q.dropped_pending)
			bky_sulog_q.dropped_first_seq = seq;
		bky_sulog_q.dropped_pending++;
		bky_sulog_q.dropped_last_seq = seq;
		ret = node ? -ENOSPC : -ENOMEM;
		goto out;
	}
	node->hdr.seq = seq;
	node->hdr.ts_ns = ktime_to_ns(ktime_get());
	list_add_tail(&node->list, &bky_sulog_q.pending);
	bky_sulog_q.queued++;
out:
	spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
	if (ret && node)
		kfree(node);
	wake_up_interruptible_poll(&bky_sulog_q.read_wait, EPOLLIN | EPOLLRDNORM);
	return ret;
}

static u32 bky_copy_filename(u64 user_addr, char *dst, u32 dst_len)
{
	if (!dst_len)
		return 0;
	if (!user_addr || !ksu_read_user_path_nofault(user_addr, dst, dst_len)) {
		dst[0] = '\0';
		return 1U;
	}
	dst[dst_len - 1] = '\0';
	return (u32)strnlen(dst, dst_len - 1) + 1U;
}

static u32 bky_flatten_argv(u64 argv_user, char *dst, u32 dst_len)
{
	u64 __user *argv = (u64 __user *)untagged_addr(argv_user);
	int i;
	u32 used = 0;

	if (!dst_len)
		return 0;
	if (!argv_user) {
		dst[0] = '\0';
		return 1U;
	}
	for (i = 0; i < 64; i++) {
		u64 argp = 0;
		char arg[BKY_SULOG_ARG_CHUNK];
		size_t len;

		if (copy_from_user_nofault(&argp, argv + i, sizeof(argp))) {
			dst[0] = '\0';
			return 1U;
		}
		if (!argp)
			break;
		memset(arg, 0, sizeof(arg));
		if (!ksu_read_user_path_nofault(argp, arg, sizeof(arg)))
			continue;
		arg[sizeof(arg) - 1] = '\0';
		len = strnlen(arg, sizeof(arg) - 1);
		if (!len)
			continue;
		if (used && used < dst_len - 1U)
			dst[used++] = ' ';
		if (used >= dst_len - 1U)
			break;
		len = min_t(size_t, len, dst_len - used - 1U);
		memcpy(dst + used, arg, len);
		used += (u32)len;
	}
	dst[used] = '\0';
	return used + 1U;
}

static void bky_sulog_emit_common(u16 event_type, u64 fn_user, u64 argv_user,
				  int retval, const u32 *uid_ov, const u32 *euid_ov, gfp_t gfp)
{
	struct ksu_sulog_event *ev;
	struct task_struct *parent;
	u8 *buf;
	char *fn, *av;
	u32 flen = 1U, alen = 1U;

	if (!ksu_sulog_enabled())
		return;
	buf = kzalloc(sizeof(*ev) + BKY_SULOG_MAX_FILENAME + BKY_SULOG_ARG_CHUNK, gfp);
	if (!buf)
		return;
	ev = (struct ksu_sulog_event *)buf;
	ev->version = KSU_SULOG_EVENT_VERSION;
	ev->event_type = event_type;
	ev->retval = retval;
	ev->pid = bky_task_pid_nr(current);
	ev->tgid = bky_task_tgid_nr(current);
	parent = (struct task_struct *)READ_ONCE(BKY_TASK_PTR(current, BKY_TASK_REAL_PARENT));
	ev->ppid = (parent && parent != current) ? bky_task_pid_nr(parent) : 0U;
	ev->uid = uid_ov ? *uid_ov : from_kuid(&init_user_ns, current_uid());
	ev->euid = euid_ov ? *euid_ov : from_kuid(&init_user_ns, current_euid());
	memcpy(ev->comm, BKY_TASK_COMM_PTR(current), KSU_TASK_COMM_LEN);
	fn = (char *)buf + sizeof(*ev);
	if (event_type != KSU_SULOG_EVENT_IOCTL_GRANT_ROOT)
		flen = bky_copy_filename(fn_user, fn, BKY_SULOG_MAX_FILENAME);
	av = fn + flen;
	if (event_type != KSU_SULOG_EVENT_IOCTL_GRANT_ROOT)
		alen = bky_flatten_argv(argv_user, av, BKY_SULOG_ARG_CHUNK);
	ev->filename_len = flen;
	ev->argv_len = alen;
	(void)bky_sulog_push(event_type, 0U, buf, (u32)sizeof(*ev) + flen + alen, gfp);
	kfree(buf);
}

void ksu_sulog_emit_grant_root(int retval, u32 uid, u32 euid, gfp_t gfp)
{
	bky_sulog_emit_common(KSU_SULOG_EVENT_IOCTL_GRANT_ROOT, 0, 0, retval, &uid, &euid, gfp);
}

void ksu_sulog_emit_sucompat_atomic(u64 fn_user, u64 argv_user, int retval, gfp_t gfp)
{
	bky_sulog_emit_common(KSU_SULOG_EVENT_SUCOMPAT, fn_user, argv_user, retval, NULL, NULL, gfp);
}

void ksu_sulog_emit_root_exec_atomic(u64 fn_user, u64 argv_user, int retval, gfp_t gfp)
{
	bky_sulog_emit_common(KSU_SULOG_EVENT_ROOT_EXECVE, fn_user, argv_user, retval, NULL, NULL, gfp);
}

static ssize_t bky_read_dropped(char __user *buf, size_t count)
{
	struct ksu_sulog_record_hdr hdr;
	struct { u64 dropped, first_seq, last_seq; } info;
	size_t rec_size = sizeof(hdr) + sizeof(info);
	unsigned long irq_flags;

	spin_lock_irqsave(&bky_sulog_q.lock, irq_flags);
	if (!bky_sulog_q.dropped_pending) {
		spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
		return 0;
	}
	if (count < rec_size) {
		spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
		return -EMSGSIZE;
	}
	hdr.type = KSU_SULOG_TYPE_DROPPED;
	hdr.flags = KSU_SULOG_RECORD_FLAG_INTERNAL;
	hdr.len = sizeof(info);
	hdr.seq = bky_sulog_q.dropped_first_seq;
	hdr.ts_ns = ktime_to_ns(ktime_get());
	info.dropped = bky_sulog_q.dropped_pending;
	info.first_seq = bky_sulog_q.dropped_first_seq;
	info.last_seq = bky_sulog_q.dropped_last_seq;
	bky_sulog_q.dropped_pending = 0;
	spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
	if (copy_to_user(buf, &hdr, sizeof(hdr)) ||
	    copy_to_user(buf + sizeof(hdr), &info, sizeof(info)))
		return -EFAULT;
	return rec_size;
}

static ssize_t bky_read_node(char __user *buf, size_t count)
{
	struct bky_sulog_node *node;
	unsigned long irq_flags;
	size_t rec_size;

	spin_lock_irqsave(&bky_sulog_q.lock, irq_flags);
	if (list_empty(&bky_sulog_q.pending)) {
		spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
		return 0;
	}
	node = list_first_entry(&bky_sulog_q.pending, struct bky_sulog_node, list);
	rec_size = sizeof(node->hdr) + node->hdr.len;
	if (count < rec_size) {
		spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
		return -EMSGSIZE;
	}
	spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
	if (copy_to_user(buf, &node->hdr, sizeof(node->hdr)) ||
	    (node->hdr.len && copy_to_user(buf + sizeof(node->hdr), node->data, node->hdr.len)))
		return -EFAULT;
	spin_lock_irqsave(&bky_sulog_q.lock, irq_flags);
	list_del(&node->list);
	bky_sulog_q.queued--;
	spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
	kfree(node);
	return rec_size;
}

static ssize_t bky_sulog_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	ssize_t total = 0;
	int ret;

	if (!count)
		return 0;
	ret = mutex_lock_interruptible(&bky_sulog_q.read_lock);
	if (ret)
		return ret;
	for (;;) {
		if (!bky_sulog_has_data_locked()) {
			if (READ_ONCE(bky_sulog_q.closed))
				break;
			if (file->f_flags & O_NONBLOCK) {
				if (!total)
					total = -EAGAIN;
				break;
			}
			ret = wait_event_interruptible(bky_sulog_q.read_wait,
						       bky_sulog_q.closed || bky_sulog_has_data_locked());
			if (ret) {
				if (!total)
					total = ret;
				break;
			}
		}
		ret = (int)bky_read_dropped(buf, count);
		if (ret == 0)
			ret = (int)bky_read_node(buf, count);
		if (ret < 0) {
			if (!total)
				total = ret;
			break;
		}
		if (ret == 0)
			break;
		total += ret;
		buf += ret;
		count -= ret;
	}
	mutex_unlock(&bky_sulog_q.read_lock);
	return total;
}

static __poll_t bky_sulog_poll(struct file *file, poll_table *wait)
{
	__poll_t mask = 0;
	unsigned long irq_flags;

	poll_wait(file, &bky_sulog_q.read_wait, wait);
	spin_lock_irqsave(&bky_sulog_q.lock, irq_flags);
	if (bky_sulog_has_data_locked())
		mask |= EPOLLIN | EPOLLRDNORM;
	if (bky_sulog_q.closed)
		mask |= EPOLLHUP;
	spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
	return mask;
}

static int bky_sulog_release(struct inode *inode, struct file *file)
{
	mutex_lock(&bky_sulog_fd_lock);
	bky_sulog_fd_active = false;
	mutex_unlock(&bky_sulog_fd_lock);
	return 0;
}

static const struct file_operations bky_sulog_fops = {
	.owner = THIS_MODULE,
	.read = bky_sulog_read,
	.poll = bky_sulog_poll,
	.release = bky_sulog_release,
	.llseek = noop_llseek,
};

int ksu_sulog_install_fd(void)
{
	int fd;

	mutex_lock(&bky_sulog_fd_lock);
	if (bky_sulog_fd_active) {
		fd = -EBUSY;
		goto out;
	}
	if (READ_ONCE(bky_sulog_q.closed)) {
		fd = -EPIPE;
		goto out;
	}
	fd = anon_inode_getfd("[ksu_sulog]", &bky_sulog_fops, NULL, O_RDONLY | O_CLOEXEC);
	if (fd >= 0)
		bky_sulog_fd_active = true;
out:
	mutex_unlock(&bky_sulog_fd_lock);
	return fd;
}

int ksu_sulog_init(void)
{
	spin_lock_init(&bky_sulog_q.lock);
	mutex_init(&bky_sulog_q.read_lock);
	INIT_LIST_HEAD(&bky_sulog_q.pending);
	init_waitqueue_head(&bky_sulog_q.read_wait);
	bky_sulog_q.queued = 0;
	bky_sulog_q.next_seq = 1;
	bky_sulog_q.dropped_total = bky_sulog_q.dropped_pending = 0;
	bky_sulog_q.closed = false;
	bky_sulog_fd_active = false;
	return 0;
}

void ksu_sulog_exit(void)
{
	struct bky_sulog_node *n, *tmp;
	unsigned long irq_flags;

	mutex_lock(&bky_sulog_q.read_lock);
	spin_lock_irqsave(&bky_sulog_q.lock, irq_flags);
	bky_sulog_q.closed = true;
	list_for_each_entry_safe(n, tmp, &bky_sulog_q.pending, list) { list_del(&n->list); kfree(n); }
	bky_sulog_q.queued = 0;
	bky_sulog_q.dropped_pending = 0;
	spin_unlock_irqrestore(&bky_sulog_q.lock, irq_flags);
	mutex_unlock(&bky_sulog_q.read_lock);
	wake_up_interruptible_poll(&bky_sulog_q.read_wait, EPOLLHUP);
}
