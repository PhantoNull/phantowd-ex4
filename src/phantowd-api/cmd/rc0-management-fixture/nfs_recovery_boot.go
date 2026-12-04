// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
)

func rehearseNFSBootRecovery(ctx context.Context, policy, directory string, uid, gid int, unreachable bool) error {
	if err := verifyNFSWritePayload(directory+"/"+nfsLockCheckpoint, nfsLockPayload, uid, gid); err != nil {
		return err
	}
	original, err := interruptedNFSLockFingerprint()
	if err != nil {
		return err
	}
	report, err := readNFSFixtureRecovery(ctx, policy)
	if err != nil {
		return err
	}
	if report.State != "recovery-required" || report.Active != 1 || report.Retired != 0 {
		return errors.New("expected one peer for recovery boot")
	}
	if _, err := runNFSRecoveryCommand(ctx, proof, nil, "--prepare-rc0-nfs-recovery="+report.Evidence); err != nil {
		return err
	}
	raw, _, err := inspectFixtureNFSIntent(report)
	if err != nil {
		return err
	}
	defer clear(raw)
	var intent nfsowner.RecoveryIntent
	if err := json.Unmarshal(raw, &intent); err != nil {
		return err
	}
	publish := func(evidence string) error {
		return publishInitGrant(ctx, proof, func(plan *bootPlan) {
			plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
			plan.NFSRecoverySHA256 = evidence
		})
	}
	var exit *exec.ExitError
	if err := publish(strings.Repeat("a", 64)); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("NFS recovery declined to reject an unrelated digest: %v", err)
	}
	if err := publish(""); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("ordinary NFS boot did not refuse the prepared intent: %v", err)
	}
	if err := verifyNFSRelease(ctx); err != nil {
		return err
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	if err := publish(report.Evidence); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_NFS_LOCK_RECLAIM_INPUT %s old_state=%d new_state=%d\n", original, report.Counter, report.Next)
	startErr := runInitHook(ctx, "start")
	if unreachable {
		if !errors.As(startErr, &exit) || ctx.Err() != nil {
			return fmt.Errorf("NFS recovery accepted an unacknowledged notification: %v", startErr)
		}
		if err := waitForNFSQuarantine(ctx); err != nil {
			return err
		}
		if err := checkFixtureNFSRecoveryEnd(ctx, original, intent, nfsowner.RecoveryDeliverySummary{Uncertain: 1}); err != nil {
			return err
		}
		fmt.Println("PHANTOWD_RC0_NFS_BOOT_RECOVERY_FAILED delivery=uncertain ingress=fenced originals=matched")
		return nil
	}
	if startErr != nil {
		return startErr
	}
	lock, err := os.OpenFile(directory+"/"+fixtureLockFile, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	reclaim, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := waitFixtureNFSReclaim(reclaim, lock); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_BOOT_RECOVERY grant=matched stale=refused ordinary=refused reclaim=verified")
	var next [4]byte
	binary.NativeEndian.PutUint32(next[:], report.Next)
	if err := finishFixtureNFSReclaim(ctx, lock, root+"/nfs-recovery-active/nfs-status/state", next[:]); err != nil {
		return err
	}
	if err := checkFixtureNFSRecoveryEnd(ctx, original, intent, nfsowner.RecoveryDeliverySummary{Acknowledged: 1}); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_BOOT_RECOVERY_END acknowledgement=retained originals=matched")
	return nil
}

func checkFixtureNFSRecoveryEnd(ctx context.Context, original string, intent nfsowner.RecoveryIntent, expected nfsowner.RecoveryDeliverySummary) error {
	current, err := interruptedNFSLockFingerprint()
	if err != nil || current != original {
		return errors.Join(errors.New("recovery boot changed the original NSM database"), err)
	}
	state, err := os.Open(root)
	if err != nil {
		return err
	}
	defer state.Close()
	journal, err := nfsowner.OpenRecoveryDelivery(ctx, state, intent)
	if err != nil {
		return err
	}
	defer journal.Close()
	status, err := journal.Summary(ctx)
	if err != nil || status != expected {
		return errors.Join(errors.New("recovery journal did not persist the expected outcome"), err)
	}
	return nil
}
