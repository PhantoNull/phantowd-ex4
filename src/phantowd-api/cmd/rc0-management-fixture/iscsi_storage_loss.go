// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
)

func iscsiStorageLossServer(ctx context.Context, credentials []byte, peer net.Conn, backing string) error {
	if err := checkISCSIBackings(backing, [2]byte{'X', 'Y'}); err != nil {
		return err
	}
	supervisor, err := bootSupervisorPID()
	if err != nil {
		return err
	}
	const configPath = "/sys/kernel/config"
	config, err := storageMount(configPath)
	if err != nil {
		return err
	}
	approval, err := os.ReadFile(bootDir + "/storage.json")
	if err != nil {
		return err
	}
	if err := withReplacedFixtureSource(func() error {
		if err := waitForISCSIQuarantine(ctx); err != nil {
			return err
		}
		return checkISCSIBackings(storageTarget+"/iscsi", [2]byte{'X', 'Y'})
	}); err != nil {
		return err
	}
	if err := proveISCSIPeerQuarantine(peer, backing); err != nil {
		return err
	}
	if err := readFixtureStopReply(ctx, 'S', 'R'); err != nil {
		return err
	}
	if _, err := observeServiceStatusWithReason(ctx, credentials, "iscsi", "review_required", storageReviewReason); err != nil {
		return fmt.Errorf("HTTPS after iSCSI volume loss: %w", err)
	}
	if current, err := bootSupervisorPID(); err != nil || current != supervisor {
		return errors.Join(errors.New("iSCSI volume loss changed the original supervisor"), err)
	}
	if err := errors.Join(checkBootStorage(true), checkBootRoleLock(chapRole, true)); err != nil {
		return err
	}
	if current, err := storageMount(configPath); err != nil || current.Mnt_id != config.Mnt_id || current.Ino != config.Ino {
		return errors.Join(errors.New("iSCSI volume loss changed the original configfs mount"), err)
	}
	if current, err := os.ReadFile(bootDir + "/storage.json"); err != nil || !bytes.Equal(current, approval) {
		return errors.Join(errors.New("iSCSI volume loss changed the storage approval"), err)
	}
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("init accepted a replacement after iSCSI volume loss")
	}
	if err := withdrawInitGrant(ctx); !errors.As(err, &exit) || ctx.Err() != nil {
		return errors.New("withdraw accepted after iSCSI volume loss")
	}
	fmt.Println("PHANTOWD_RC0_ISCSI_STORAGE_LOSS_SERVER approved_source=replaced original_bind=retained configfs=retained ingress=quarantined source_restored=review data=preserved https=preserved")
	return nil
}
