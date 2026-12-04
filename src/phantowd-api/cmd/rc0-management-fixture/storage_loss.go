// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"errors"

	"golang.org/x/sys/unix"
)

func withReplacedFixtureSource(check func() error) error {
	source, err := storageMount(storageSource)
	if err != nil {
		return err
	}
	target, err := storageMount(storageTarget)
	if err != nil {
		return err
	}
	// Replace only the approved source name. The original filesystem is
	// still accessible through the distinct bind in the service hierarchy.
	if err := unix.Mount("tmpfs", storageSource, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=0700"); err != nil {
		return err
	}
	replaced := true
	defer func() {
		if replaced {
			_ = unix.Unmount(storageSource, unix.UMOUNT_NOFOLLOW)
		}
	}()
	replacement, err := storageMount(storageSource)
	if err != nil || replacement.Mnt_id == source.Mnt_id {
		return errors.Join(errors.New("fixture did not replace the approved source anchor"), err)
	}
	if err := check(); err != nil {
		return err
	}
	retained, err := storageMount(storageTarget)
	if err != nil || retained.Mnt_id != target.Mnt_id || retained.Ino != target.Ino {
		return errors.Join(errors.New("storage loss changed the original service bind"), err)
	}
	if err := unix.Unmount(storageSource, unix.UMOUNT_NOFOLLOW); err != nil {
		return err
	}
	replaced = false
	restored, err := storageMount(storageSource)
	if err != nil || restored.Mnt_id != source.Mnt_id || restored.Ino != source.Ino {
		return errors.Join(errors.New("original approved source did not reappear"), err)
	}
	return nil
}

// A per-mount read-only change leaves the distinct service bind on the same
// filesystem writable. The supervisor must still retire the approved source.
func withReadOnlyFixtureSource(check func() error) (result error) {
	source, err := storageMount(storageSource)
	if err != nil {
		return err
	}
	target, err := storageMount(storageTarget)
	if err != nil {
		return err
	}
	if source.Mnt_id == target.Mnt_id || source.Ino != target.Ino ||
		source.Dev_major != target.Dev_major || source.Dev_minor != target.Dev_minor {
		return errors.New("fixture source and service bind do not share the expected filesystem")
	}
	verify := func(readOnly bool) error {
		currentSource, sourceErr := storageMount(storageSource)
		currentTarget, targetErr := storageMount(storageTarget)
		var sourceFS, targetFS unix.Statfs_t
		sourceFlags := unix.Statfs(storageSource, &sourceFS)
		targetFlags := unix.Statfs(storageTarget, &targetFS)
		if err := errors.Join(sourceErr, targetErr, sourceFlags, targetFlags); err != nil {
			return err
		}
		if currentSource.Mnt_id != source.Mnt_id || currentSource.Ino != source.Ino ||
			currentTarget.Mnt_id != target.Mnt_id || currentTarget.Ino != target.Ino ||
			(sourceFS.Flags&unix.ST_RDONLY != 0) != readOnly || targetFS.Flags&unix.ST_RDONLY != 0 {
			return errors.New("read-only storage trial changed the original mounts or their expected write modes")
		}
		return nil
	}
	if err := verify(false); err != nil {
		return err
	}
	if err := unix.MountSetattr(unix.AT_FDCWD, storageSource, 0,
		&unix.MountAttr{Attr_set: unix.MOUNT_ATTR_RDONLY}); err != nil {
		return err
	}
	defer func() {
		restore := unix.MountSetattr(unix.AT_FDCWD, storageSource, 0,
			&unix.MountAttr{Attr_clr: unix.MOUNT_ATTR_RDONLY})
		result = errors.Join(result, restore, verify(false))
	}()
	if err := verify(true); err != nil {
		return err
	}
	return check()
}
