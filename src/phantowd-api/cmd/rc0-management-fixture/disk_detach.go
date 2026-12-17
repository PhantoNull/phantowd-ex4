// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func detachFixtureDataDisk(check func() error) error {
	const disk = "/sys/class/block/sdc"
	const serial = "PHANTOWD-RC0-FIXTURE-DATA"
	before, err := storageMount(storageSource)
	if err != nil || before.Dev_major != 8 || before.Dev_minor != 32 {
		return errors.Join(errors.New("unexpected disposable data device number"), err)
	}
	vpd, err := os.ReadFile(disk + "/device/vpd_pg80")
	expected := append([]byte{0, 0x80, 0, byte(len(serial))}, serial...)
	if err != nil || !bytes.Equal(vpd, expected) {
		return errors.Join(errors.New("unexpected disposable data device serial"), err)
	}
	var info unix.Statfs_t
	if err := unix.Statfs(disk, &info); err != nil || info.Type != unix.SYSFS_MAGIC {
		return errors.Join(errors.New("disposable disk is outside sysfs"), err)
	}
	if err := syncFixtureFilesystems(storageSource); err != nil {
		return err
	}
	if err := os.WriteFile(disk+"/device/delete", []byte("1\n"), 0); err != nil {
		return fmt.Errorf("detach disposable SCSI disk: %w", err)
	}
	if _, err := os.Stat("/sys/dev/block/8:32"); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("disposable SCSI disk is still registered"), err)
	}
	after, err := storageMount(storageSource)
	if err != nil || after.Mnt_id != before.Mnt_id || after.Ino != before.Ino ||
		after.Dev_major != before.Dev_major || after.Dev_minor != before.Dev_minor {
		return errors.Join(errors.New("disk detach unexpectedly changed the source mount"), err)
	}
	if err := checkBootStorage(true); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_FIXTURE_DISK_DETACHED device=absent mount_id=unchanged prior_io=synced")
	return check()
}
