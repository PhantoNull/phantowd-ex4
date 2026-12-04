// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"errors"
	"io"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

func openRecoveryDirectory(parent *os.File, name string) (*os.File, error) {
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOATIME | unix.O_CLOEXEC, Resolve: recoveryResolve,
	})
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), "nfs-recovery-directory")
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != 0 || st.Gid != 0 ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC || fs.Flags&unix.ST_RDONLY != 0 ||
		!recoveryNoACL(fd, "system.posix_acl_access") || !recoveryNoACL(fd, "system.posix_acl_default") {
		return nil, errors.Join(ErrReviewRequired, dir.Close())
	}
	return dir, nil
}

func readRecoveryFile(parent *os.File, name string, limit int64) (_ []byte, result error) {
	fd, err := unix.Openat2(int(parent.Fd()), name, &unix.OpenHow{
		Flags: unix.O_PATH | unix.O_CLOEXEC, Resolve: recoveryResolve,
	})
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, unix.Close(fd)) }()
	var before, after unix.Stat_t
	var proc unix.Statfs_t
	if unix.Fstat(fd, &before) != nil || before.Mode != unix.S_IFREG|0600 || before.Uid != 0 ||
		before.Gid != 0 || before.Nlink != 1 || before.Size <= 0 || before.Size > limit ||
		unix.Statfs("/proc/self/fd", &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC {
		return nil, ErrReviewRequired
	}
	file, err := os.OpenFile("/proc/self/fd/"+strconv.Itoa(fd), os.O_RDONLY|unix.O_NOATIME, 0)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if unix.Fstat(int(file.Fd()), &after) != nil || before != after || !recoveryNoACL(int(file.Fd()), "system.posix_acl_access") {
		return nil, ErrReviewRequired
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) != before.Size || unix.Fstat(int(file.Fd()), &after) != nil || before != after ||
		unix.Fstatat(int(parent.Fd()), name, &after, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil || before != after {
		clear(data)
		return nil, ErrReviewRequired
	}
	return data, nil
}

func recoveryNoACL(fd int, name string) bool {
	_, err := unix.Fgetxattr(fd, name, nil)
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP)
}
