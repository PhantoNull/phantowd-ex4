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
)

func verifyNFSRetryAfterReboot(ctx context.Context, policy, directory string, uid, gid int) error {
	if err := verifyNFSWritePayload(directory+"/"+nfsLockCheckpoint, nfsLockPayload, uid, gid); err != nil {
		return err
	}
	original, err := interruptedNFSLockFingerprint()
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(root + "/" + nfsowner.RecoveryIntentRole)
	if err != nil {
		return err
	}
	defer clear(raw)
	var prior nfsowner.RecoveryIntent
	if err := json.Unmarshal(raw, &prior); err != nil {
		return err
	}
	state, err := os.Open(root)
	if err != nil {
		return err
	}
	defer state.Close()
	summary, journalDigest, err := nfsowner.InspectRecoveryDelivery(ctx, state, prior)
	if err != nil || summary != (nfsowner.RecoveryDeliverySummary{PreviousBoot: true, Uncertain: 1}) {
		return errors.Join(errors.New("previous boot did not retain the uncertain notification"), err)
	}

	report, err := readNFSFixtureRecovery(ctx, policy)
	if err != nil || report.State != "retry-required" || report.Active != 1 || report.Counter != prior.Counter ||
		report.Reserved != prior.NextCounter || report.Next != prior.NextCounter+2 || report.Delivery.Uncertain != 1 {
		return errors.Join(errors.New("stopped review did not reserve a later counter for the retained peer"), err)
	}
	planPath := root + "/" + nfsowner.RecoveryRetryRole
	if _, err := os.Lstat(planPath); !errors.Is(err, os.ErrNotExist) {
		return errors.New("review unexpectedly wrote a retry plan")
	}
	prepare := func(digest string) error {
		_, err := runNFSRecoveryCommand(ctx, proof, nil, "--prepare-rc0-nfs-recovery="+digest)
		return err
	}
	var exit *exec.ExitError
	if err := prepare(strings.Repeat("a", 64)); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("unconfirmed successor preparation: %v", err)
	}
	if err := prepare(report.Evidence); err != nil {
		return err
	}
	first, err := os.Stat(planPath)
	if err != nil {
		return err
	}
	if err := prepare(report.Evidence); err != nil {
		return err
	}
	second, err := os.Stat(planPath)
	if err != nil || !os.SameFile(first, second) {
		return errors.Join(errors.New("retry replaced the published plan"), err)
	}
	admitted, err := readNFSFixtureRecovery(ctx, policy)
	desired := report
	desired.State = "retry-prepared"
	if err != nil || admitted != desired {
		return errors.Join(errors.New("retry review did not reopen exact confirmation"), err)
	}
	encoded, err := os.ReadFile(planPath)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(encoded)) != report.Evidence {
		return errors.Join(errors.New("published plan did not match the confirmed digest"), err)
	}
	defer clear(encoded)
	var retry struct {
		PreviousJournal string                  `json:"previous_journal_sha256"`
		Successor       nfsowner.RecoveryIntent `json:"successor"`
	}
	if err := json.Unmarshal(encoded, &retry); err != nil {
		return err
	}
	if candidate := retry.Successor; retry.PreviousJournal != journalDigest || candidate.Counter != prior.NextCounter ||
		candidate.NextCounter != report.Next || len(candidate.Peers) != 1 || len(prior.Peers) != 1 ||
		candidate.Peers[0].Address != prior.Peers[0].Address || !bytes.Equal(candidate.Peers[0].Record, prior.Peers[0].Record) {
		return errors.New("confirmed successor changed the retained client or could reuse the previous counter")
	}

	if err := publishInitGrant(ctx, proof, func(plan *bootPlan) {
		plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
	}); err != nil {
		return err
	}
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("ordinary startup accepted unresolved retry: %v", err)
	}
	if err := errors.Join(verifyNFSRelease(ctx), withdrawInitGrant(ctx)); err != nil {
		return err
	}
	after, err := nfsLockFingerprint(root)
	if err != nil || after != original {
		return errors.Join(errors.New("stopped retry changed the original NSM record"), err)
	}
	shadow, err := os.ReadFile(root + "/nfs-recovery-active/nfs-status/state")
	if err != nil || len(shadow) != 4 || binary.NativeEndian.Uint32(shadow) != prior.NextCounter {
		return errors.Join(errors.New("stopped retry changed the shadow state"), err)
	}
	afterSummary, afterJournal, err := nfsowner.InspectRecoveryDelivery(ctx, state, prior)
	if err != nil || afterSummary != summary || afterJournal != journalDigest {
		return errors.Join(errors.New("stopped retry changed the delivery evidence"), err)
	}
	fmt.Printf("PHANTOWD_RC0_NFS_LOCK_RECLAIM_INPUT %s old_state=%d new_state=%d\n", original, prior.Counter, prior.NextCounter)
	fmt.Println("PHANTOWD_RC0_NFS_RETRY_PREPARED previous_boot=verified counter=advanced original=retained stale=refused ordinary=fenced")
	return startNFSFixtureRetry(ctx, policy, directory, original, report.Evidence, prior, retry.Successor)
}

func startNFSFixtureRetry(ctx context.Context, policy, directory, original, retryDigest string, prior, successor nfsowner.RecoveryIntent) error {
	publish := func(digest string) error {
		return publishInitGrant(ctx, proof, func(plan *bootPlan) {
			plan.PolicySHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(policy)))
			plan.NFSRecoverySHA256 = digest
		})
	}
	if err := publish(retryDigest); err != nil {
		return fmt.Errorf("publish successor NFS grant: %w", err)
	}
	history := fmt.Sprintf("%s/nfs-recovery-retry-archive-%d", root, successor.Counter)
	if err := checkFixtureNFSRecoveryEnd(ctx, history, original, prior, nfsowner.RecoveryDeliverySummary{
		PreviousBoot: true, Uncertain: 1,
	}); err != nil {
		return err
	}
	shadow, err := os.ReadFile(history + "/nfs-recovery-active/nfs-status/state")
	if err != nil || len(shadow) != 4 || binary.NativeEndian.Uint32(shadow) != prior.NextCounter {
		return errors.Join(errors.New("previous shadow monitor not archived"), err)
	}
	normalized, err := nfsLockFingerprint(root)
	if err != nil || normalized == original {
		return errors.Join(errors.New("successor monitor was not installed"), err)
	}
	if err := withdrawInitGrant(ctx); err != nil {
		return err
	}
	var exit *exec.ExitError
	if err := publish(prior.Evidence); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("retired recovery digest published a new grant: %v", err)
	}
	if err := publish(retryDigest); err != nil {
		return fmt.Errorf("republish adopted successor grant: %w", err)
	}
	if err := runInitHook(ctx, "start"); err != nil {
		return err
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
	var next [4]byte
	binary.NativeEndian.PutUint32(next[:], successor.NextCounter)
	if err := finishFixtureNFSReclaim(ctx, lock, root+"/nfs-status/state", next[:]); err != nil {
		return err
	}
	archive := fmt.Sprintf("%s/nfs-recovery-archive-%d", root, successor.Counter)
	if err := checkFixtureNFSRecoveryEnd(ctx, archive, normalized, successor, nfsowner.RecoveryDeliverySummary{Acknowledged: 1}); err != nil {
		return err
	}
	if err := checkFixtureNFSRecoveryEnd(ctx, history, original, prior, nfsowner.RecoveryDeliverySummary{
		PreviousBoot: true, Uncertain: 1,
	}); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_NFS_RETRY_COMPLETE abandoned=%d delivered=%d reclaim=verified archives=verified republish=verified\n",
		prior.NextCounter, successor.NextCounter)
	return nil
}
