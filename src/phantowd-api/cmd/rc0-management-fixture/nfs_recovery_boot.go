// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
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
	"golang.org/x/sys/unix"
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
	before := "recovery-required"
	var prepared string
	if !unreachable {
		before = "recovery-prepared"
		prepared, err = fixtureNFSPreparationIdentity(ctx)
		if err != nil {
			return err
		}
	}
	if report.State != before || report.Active != 1 || report.Retired != 0 {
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
		if err := checkInitStatus(ctx, "review-required", "startup-nfs-recovery"); err != nil {
			return err
		}
		if err := checkFixtureNFSRecoveryEnd(ctx, root, original, intent, nfsowner.RecoveryDeliverySummary{Uncertain: 1}); err != nil {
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
	if err := finishFixtureNFSReclaim(ctx, lock, root+"/nfs-status/state", next[:]); err != nil {
		return err
	}
	archive := fmt.Sprintf("%s/nfs-recovery-archive-%d", root, intent.Counter)
	if err := checkFixtureNFSRecoveryEnd(ctx, archive, original, intent, nfsowner.RecoveryDeliverySummary{Acknowledged: 1}); err != nil {
		return err
	}
	adopted, err := fixtureNFSMonitorJournalIdentity(root, archive)
	if err != nil || adopted != prepared {
		return errors.Join(errors.New("recovery replaced its prepared monitor or journal"), err)
	}
	fmt.Printf("PHANTOWD_RC0_NFS_BOOT_PREPARATION_RESUMED %s\n", adopted)
	fmt.Println("PHANTOWD_RC0_NFS_BOOT_RECOVERY_END acknowledgement=retained originals=matched monitor=promoted")
	// Recreate the synced post-exchange, pre-archive disk state for the next
	// kernel. The supervisor has already stopped and the archive was verified.
	if err := unix.Renameat2(unix.AT_FDCWD, archive, unix.AT_FDCWD, root+"/nfs-recovery-active", unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := syncFixtureFilesystems(directory, root); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_BOOT_PROMOTION_STAGED exchange=retained archive=pending synced=true")
	return nil
}

func checkFixtureNFSRecoveryEnd(ctx context.Context, parent, original string, intent nfsowner.RecoveryIntent, expected nfsowner.RecoveryDeliverySummary) error {
	current, err := nfsLockFingerprint(parent)
	if err != nil || current != original {
		return errors.Join(errors.New("recovery boot changed the original NSM database"), err)
	}
	state, err := os.Open(parent)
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

// This phase starts a fresh kernel on the same state and data disks, using
// the ordinary grant and with no client connected to the recovery interface.
func verifyPromotedNFSAfterReboot(ctx context.Context, policy, directory string, uid, gid int) error {
	if err := verifyNFSWritePayload(directory+"/"+nfsLockCheckpoint, nfsLockPayload, uid, gid); err != nil {
		return err
	}
	const stage = root + "/nfs-recovery-active"
	raw, err := os.ReadFile(stage + "/" + nfsowner.RecoveryIntentRole)
	if err != nil {
		return err
	}
	defer clear(raw)
	var intent nfsowner.RecoveryIntent
	if err := json.Unmarshal(raw, &intent); err != nil {
		return err
	}
	record, err := os.ReadFile(stage + "/nfs-status/sm/" + rc0NFSAllowed)
	if err != nil || len(intent.Peers) != 1 || !bytes.Equal(record, intent.Peers[0].Record) {
		return errors.Join(errors.New("archived record did not survive reboot"), err)
	}
	original, err := nfsLockFingerprint(stage)
	if err != nil {
		return err
	}
	if err := checkFixtureNFSRecoveryEnd(ctx, stage, original, intent, nfsowner.RecoveryDeliverySummary{
		Acknowledged: 1, PreviousBoot: true,
	}); err != nil {
		return err
	}
	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
	}); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
	}
	for _, role := range []string{"nfs-recovery-active", nfsowner.RecoveryIntentRole, nfsowner.RecoveryDeliveryRole} {
		if _, err := os.Lstat(root + "/" + role); !errors.Is(err, os.ErrNotExist) {
			return errors.New("promotion retained a pending NFS role")
		}
	}
	archive := fmt.Sprintf("%s/nfs-recovery-archive-%d", root, intent.Counter)
	if err := checkFixtureNFSRecoveryEnd(ctx, archive, original, intent, nfsowner.RecoveryDeliverySummary{
		Acknowledged: 1, PreviousBoot: true,
	}); err != nil {
		return err
	}
	state, err := os.ReadFile(root + "/nfs-status/state")
	if err != nil || len(state) != 4 || binary.NativeEndian.Uint32(state) != intent.NextCounter {
		return errors.Join(errors.New("ordinary monitor did not use the promoted counter"), err)
	}
	if err := nfsCommand(ctx, api, "--rc0-boot-service=stop-nfs-drained"); err != nil {
		return err
	}
	if err := errors.Join(verifyNFSRelease(ctx), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_BOOT_PROMOTED ordinary=admitted counter=matched archive=matched previous_boot=verified settlement=completed")
	return nil
}
