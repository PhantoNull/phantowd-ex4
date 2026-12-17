// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

const fixtureNFSRecoveryWorkspace = root + "/nfs-recovery-active"

func checkpointNFSRecoveryPreparation(ctx context.Context, policy, directory string, uid, gid int) error {
	if err := verifyNFSWritePayload(directory+"/"+nfsLockCheckpoint, nfsLockPayload, uid, gid); err != nil {
		return err
	}
	report, err := readNFSFixtureRecovery(ctx, policy)
	if err != nil || report.State != "recovery-required" || report.Active != 1 {
		return errors.Join(errors.New("expected retained NFS state before preparation"), err)
	}
	if _, err := runNFSRecoveryCommand(ctx, proof, nil, "--prepare-rc0-nfs-recovery="+report.Evidence); err != nil {
		return err
	}
	if err := os.Mkdir(fixtureNFSRecoveryWorkspace, 0700); err != nil {
		return err
	}
	command := exec.CommandContext(ctx, api, "--provision-rc0-nfs-state")
	if err := provision(ctx, command, fixtureNFSRecoveryWorkspace, nil); err != nil {
		return err
	}
	monitor, err := os.Open(fixtureNFSRecoveryWorkspace + "/nfs-status")
	if err != nil {
		return err
	}
	if err := errors.Join(nfsowner.PublishRecoveryCounter(ctx, monitor, report.Next), monitor.Close()); err != nil {
		return err
	}
	if err := os.Mkdir(root+"/"+nfsowner.RecoveryDeliveryRole, 0700); err != nil {
		return err
	}
	if err := syncFixtureFilesystems(directory, root); err != nil {
		return err
	}
	prepared, err := fixtureNFSPreparationIdentity(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_NFS_BOOT_PREPARATION_CHECKPOINT %s\n", prepared)
	<-ctx.Done()
	return errors.New("controller did not interrupt the completed preparation checkpoint")
}

func fixtureNFSPreparationIdentity(ctx context.Context) (string, error) {
	state, err := os.Open(root)
	if err != nil {
		return "", err
	}
	preparation, err := nfsowner.ObserveRecoveryDeliveryPreparation(ctx, state)
	if err := errors.Join(err, state.Close()); err != nil || preparation != nfsowner.RecoveryDeliveryEmpty {
		return "", errors.Join(errors.New("expected an empty private delivery journal after the power cut"), err)
	}
	return fixtureNFSMonitorJournalIdentity(fixtureNFSRecoveryWorkspace, root)
}

func fixtureNFSMonitorJournalIdentity(monitorParent, deliveryParent string) (string, error) {
	var monitor, journal unix.Stat_t
	if err := unix.Lstat(monitorParent+"/nfs-status", &monitor); err != nil {
		return "", err
	}
	if err := unix.Lstat(deliveryParent+"/"+nfsowner.RecoveryDeliveryRole, &journal); err != nil {
		return "", err
	}
	return fmt.Sprintf("monitor=%d journal=%d", monitor.Ino, journal.Ino), nil
}
