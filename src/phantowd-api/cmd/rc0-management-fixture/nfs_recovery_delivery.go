// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
)

const fixtureNFSDeliveryWorkspace = initialStateParent + "/nfs-delivery-fixture"

func prepareFixtureNFSDelivery(ctx context.Context, policy string) (nfsowner.RecoveryIntent, error) {
	var intent nfsowner.RecoveryIntent
	report, err := readNFSFixtureRecovery(ctx, policy)
	if err != nil {
		return intent, err
	}
	if report.State != "recovery-required" || report.Active != 1 || report.Retired != 0 {
		return intent, errors.New("expected one reviewed active peer before fixture notification")
	}
	if _, err := runNFSRecoveryCommand(ctx, proof, nil, "--prepare-rc0-nfs-recovery="+report.Evidence); err != nil {
		return intent, err
	}
	data, _, err := inspectFixtureNFSIntent(report)
	if err != nil {
		return intent, err
	}
	defer clear(data)
	if err := json.Unmarshal(data, &intent); err != nil {
		return intent, err
	}
	// The production startup still fences prepared intents. The fixture
	// retains the identical file in its own ext4 workspace and explicitly
	// supplies the subsequent grace experiment.
	if err := os.Mkdir(fixtureNFSDeliveryWorkspace, 0700); err != nil {
		return intent, err
	}
	if err := os.Rename(fixtureNFSIntent, fixtureNFSDeliveryWorkspace+"/"+nfsowner.RecoveryIntentRole); err != nil {
		return intent, err
	}
	return intent, syncFixtureFilesystems(fixtureNFSDeliveryWorkspace)
}

func notifyFixtureNFSRecovery(ctx context.Context, intent nfsowner.RecoveryIntent, next []byte) (result error) {
	workspace, err := os.Open(fixtureNFSDeliveryWorkspace)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, workspace.Close()) }()
	peer := netip.MustParseAddr(rc0NFSAllowed)
	delivery, err := nfsowner.OpenRecoveryDelivery(ctx, workspace, intent)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, delivery.Close()) }()
	attempt, err := delivery.Begin(ctx, peer)
	if err != nil {
		return err
	}
	pending, err := delivery.Summary(ctx)
	if err != nil || pending != (nfsowner.RecoveryDeliverySummary{Uncertain: 1}) {
		return errors.Join(errors.New("NFS notification attempt is missing before delivery"), err)
	}
	output, err := fixtureNFSNotifier(ctx, next)
	if err != nil {
		return err
	}
	if bytes.Count(output, []byte("Host "+rc0NFSAllowed+" notified successfully")) != 1 {
		return errors.New("NFS notifier did not acknowledge the exact peer")
	}
	if err := delivery.Acknowledge(ctx, attempt); err != nil {
		return err
	}
	if err := delivery.Close(); err != nil {
		return err
	}
	reopened, err := nfsowner.OpenRecoveryDelivery(ctx, workspace, intent)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, reopened.Close()) }()
	confirmed, err := reopened.Summary(ctx)
	if err != nil || confirmed != (nfsowner.RecoveryDeliverySummary{Acknowledged: 1}) {
		return errors.Join(errors.New("NFS acknowledgement did not survive reopen"), err)
	}
	if _, err := reopened.Begin(ctx, peer); !errors.Is(err, nfsowner.ErrReviewRequired) {
		return fmt.Errorf("NFS acknowledged peer was admitted for another notification: %v", err)
	}
	fmt.Println("PHANTOWD_RC0_NFS_DELIVERY attempt=durable acknowledgement=durable replay=refused")
	return nil
}

func fixtureNFSNotifier(ctx context.Context, next []byte) ([]byte, error) {
	command := exec.CommandContext(ctx, "/usr/sbin/sm-notify", "-d", "-m", "1", "-P", nfsReclaimCopy)
	output, err := command.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("fixture NFS notifier did not finish: %w", err)
	}
	copyState, err := os.ReadFile(nfsReclaimCopy + "/state")
	if err != nil || !bytes.Equal(next, copyState) {
		return nil, errors.Join(errors.New("notifier used an unexpected state counter"), err)
	}
	if _, err := os.Lstat(nfsReclaimCopy + "/sm.bak/" + rc0NFSAllowed); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("notifier did not retire the acknowledged peer")
	}
	return output, nil
}
