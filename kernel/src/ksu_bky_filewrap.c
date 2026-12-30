// SPDX-License-Identifier: GPL-2.0
/* GET_WRAPPER_FD: return a fresh CLOEXEC fd to the same open file. */
#include <linux/errno.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/types.h>

#include "ksu_bky_internal.h"

int ksu_install_file_wrapper(int fd)
{
	struct file *file;
	int nfd;

	if (fd < 0)
		return -EBADF;
	file = fget(fd);
	if (!file)
		return -EBADF;
	nfd = get_unused_fd_flags(O_CLOEXEC);
	if (nfd < 0) {
		fput(file);
		return nfd;
	}
	fd_install(nfd, file);
	return nfd;
}
