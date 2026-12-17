// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package backingpin

import (
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/constructionreview"
	"golang.org/x/sys/unix"
)

type lioPlatform struct {
	anchor   *os.File
	original lioAuthIdentity
	mounted  lioAuthIdentity
	attached bool
}

type lioConstructionReview struct {
	constructionreview.Marker
	lifetime any
	cause    error
}

func (r *lioConstructionReview) Error() string { return ErrReview.Error() }
func (r *lioConstructionReview) Unwrap() error { return r.cause }

func openLIOPlatformAnchor() (_ *os.File, id lioAuthIdentity, result error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, lioConfigMount, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, lioAuthIdentity{}, ErrUnavailable
	}
	dir := os.NewFile(uintptr(fd), "covered-configfs-anchor")
	defer func() {
		if result != nil {
			result = errors.Join(result, dir.Close())
		}
	}()
	var info unix.Statx_t
	var fs unix.Statfs_t
	const fields = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, fields, &info) != nil || info.Mask&fields != fields ||
		info.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT == 0 || info.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0 ||
		info.Mode&unix.S_IFMT != unix.S_IFDIR || info.Mode&0022 != 0 || info.Uid != 0 || info.Gid != 0 ||
		info.Ino == 0 || info.Mnt_id == 0 || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.SYSFS_MAGIC {
		return nil, lioAuthIdentity{}, ErrUnavailable
	}
	return dir, lioAuthIdentity{info.Mnt_id, info.Ino, info.Dev_major, info.Dev_minor}, nil
}

// Attach exactly one new mount to the previously captured sysfs directory.
// A second cooperating platform owner also needs the underlying directory lock.
func openLIOPlatform() (_ *lioPlatform, result error) {
	anchor, original, err := openLIOPlatformAnchor()
	if err != nil {
		return nil, err
	}
	platform := &lioPlatform{anchor: anchor, original: original}
	defer func() {
		if result == nil {
			return
		}
		if platform.attached || anchor.Close() != nil {
			result = &lioConstructionReview{lifetime: platform, cause: errors.Join(ErrReview, result)}
		}
	}()
	if err := unix.Flock(int(anchor.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, ErrUnavailable
	}
	if platform.checkAnchor() != nil {
		return nil, ErrReview
	}
	fs, err := unix.Fsopen("configfs", unix.FSOPEN_CLOEXEC)
	if err != nil {
		return nil, ErrUnavailable
	}
	configure := unix.FsconfigCreate(fs)
	mount := -1
	if configure == nil {
		mount, err = unix.Fsmount(fs, unix.FSMOUNT_CLOEXEC, unix.MOUNT_ATTR_NOSUID|unix.MOUNT_ATTR_NODEV|unix.MOUNT_ATTR_NOEXEC)
	}
	if unix.Close(fs) != nil || configure != nil || err != nil {
		if mount >= 0 {
			_ = unix.Close(mount)
		}
		return nil, ErrUnavailable
	}
	file := os.NewFile(uintptr(mount), "detached-configfs")
	id, err := lioConfigIdentity(file, true)
	if err == nil && platform.checkAnchor() == nil {
		err = unix.MoveMount(mount, "", int(anchor.Fd()), "", unix.MOVE_MOUNT_F_EMPTY_PATH|unix.MOVE_MOUNT_T_EMPTY_PATH)
		platform.attached = err == nil
		platform.mounted = id
	} else {
		err = ErrUnavailable
	}
	if file.Close() != nil || err != nil || platform.checkMount() != nil {
		return nil, ErrReview
	}
	return platform, nil
}

func (p *lioPlatform) checkAnchor() error {
	anchor, id, err := openLIOPlatformAnchor()
	if err != nil || anchor.Close() != nil || id != p.original {
		return ErrReview
	}
	return nil
}

func (p *lioPlatform) checkMount() error {
	dir, id, err := openLIOConfigDirectory(nil, lioConfigMount)
	if err != nil {
		return ErrReview
	}
	var fs unix.Statfs_t
	statErr := unix.Fstatfs(int(dir.Fd()), &fs)
	const protected = unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC
	if dir.Close() != nil || id != p.mounted || statErr != nil || fs.Flags&protected != protected {
		return ErrReview
	}
	return nil
}

func (p *lioPlatform) close() error {
	if p.checkMount() != nil || unix.Unmount(lioConfigMount, 0) != nil || p.checkAnchor() != nil {
		return ErrReview
	}
	return p.anchor.Close()
}
