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
