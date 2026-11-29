// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func smbStorageLossServer(ctx context.Context, credentials []byte, peer net.Conn) error {
	source, err := storageMount(storageSource)
	if err != nil {
		return err
	}
	target, err := storageMount(storageTarget)
	if err != nil {
		return err
	}
	leader, err := fixtureSMBProcess()
	if err != nil {
		return err
	}
	defer unix.Close(leader)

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
	if err := waitForSMBQuarantine(ctx); err != nil {
		return err
	}
	settle, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := waitFixtureProcessExit(settle, leader); err != nil {
		return errors.Join(errors.New("Samba leader remained live after storage loss"), err)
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
	data, err := os.ReadFile(storageSource + "/" + smbFolder + "/written")
	if err != nil || string(data) != smbPayload {
		return errors.Join(errors.New("storage loss changed the completed write"), err)
	}
	return confirmSMBLossReview(ctx, credentials, peer,
		"PHANTOWD_RC0_SMB_STORAGE_LOSS_SERVER boot=init approved_source=replaced original_bind=retained leader=settled ingress=quarantined source_restored=review data=preserved https=preserved")
}
