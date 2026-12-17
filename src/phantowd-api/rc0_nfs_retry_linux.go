// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/nfsconfig"
	"golang.org/x/sys/unix"
)

const rc0NFSRetryFormat = "phantowd-rc0-nfs-retry-v1"

type rc0NFSRetry struct {
	Format          string                  `json:"format"`
	PreviousIntent  string                  `json:"previous_intent_sha256"`
	PreviousMonitor string                  `json:"previous_monitor_sha256"`
	PreviousJournal string                  `json:"previous_journal_sha256"`
	Successor       nfsowner.RecoveryIntent `json:"successor"`
}

type rc0NFSRetryDelivery struct {
	Unattempted  int `json:"unattempted"`
	Uncertain    int `json:"uncertain"`
	Acknowledged int `json:"acknowledged"`
}

// The caller holds the withdrawn boot and state locks. The review pins and
// verifies both monitor trees and the original, read-only delivery journal.
func reviewRC0NFSRetry(ctx context.Context, root *os.File, policy nfsconfig.Policy, installation, expected string,
	report *rc0NFSRecoveryReview) (result error) {
	work, err := openRC0Role(root, rc0NFSRecoveryActiveRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, work.Close()) }()
	held, err := observeRC0PrivateStateDirectory(work)
	if err != nil || !sameRC0PrivateStateRole(root, rc0NFSRecoveryActiveRole, held) {
		return errRC0Review
	}
	roles, err := listRC0InitialRoles(work, 1)
	if err != nil || !slices.Equal(roles, []string{rc0NFSStateRole}) {
		return errRC0Review
	}
	plan, err := deriveRC0NFSRetry(ctx, root, root, root, work, policy, installation, report)
	if err != nil || !sameRC0PrivateStateRole(root, rc0NFSRecoveryActiveRole, held) {
		return errors.Join(errRC0Review, err)
	}
	if plan.Format == "" {
		if expected != "" || !rc0AbsentRole(root, nfsowner.RecoveryRetryRole) {
			return errRC0Review
		}
		return nil
	}
	defer clearRC0NFSRetryPeers(plan.Successor.Peers)
	return reconcileRC0NFSRetry(ctx, root, plan, expected, report)
}

func deriveRC0NFSRetry(ctx context.Context, originalRoot, intentParent, journalParent, shadow *os.File, policy nfsconfig.Policy,
	installation string, report *rc0NFSRecoveryReview) (retry rc0NFSRetry, result error) {
	data, err := readRC0NFSRecoveryFile(intentParent, nfsowner.RecoveryIntentRole, nfsowner.MaxRecoveryIntentBytes)
	defer clear(data)
	var previous nfsowner.RecoveryIntent
	if err != nil || json.Unmarshal(data, &previous) != nil || previous.Installation != installation ||
		previous.PolicyRevision != report.PolicyRevision || previous.PolicyDigest != report.PolicyDigest {
		return retry, errRC0Review
	}
	defer clearRC0NFSRetryPeers(previous.Peers)
	canonical, err := nfsowner.EncodeRecoveryIntent(previous)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, data) {
		return retry, errRC0Review
	}
	summary, journalDigest, err := nfsowner.InspectRecoveryDeliveryWithIntentParent(ctx, journalParent, intentParent, previous)
	if err != nil || !summary.PreviousBoot {
		return retry, errors.Join(errRC0Review, err)
	}
	if err := verifyRC0NFSIntentMonitor(ctx, originalRoot, policy, previous); err != nil {
		return retry, err
	}
	current := rc0NFSRecoveryReview{PolicyRevision: report.PolicyRevision, PolicyDigest: report.PolicyDigest}
	err = censusRC0NFSRecovery(ctx, shadow, policy, installation, &current, func(records []rc0NFSObservedPeer) error {
		if current.Counter != previous.NextCounter || current.Retired != 0 {
			return errRC0Review
		}
		report.Counter, report.ReservedCounter = previous.Counter, current.Counter
		report.Delivery = &rc0NFSRetryDelivery{summary.Unattempted, summary.Uncertain, summary.Acknowledged}
		if current.Counter == 0x7ffffffd {
			report.State = "retry-counter-exhausted"
			return nil
		}
		successor, err := makeRC0NFSRetrySuccessor(previous, records)
		if err != nil {
			return err
		}
		retry = rc0NFSRetry{
			Format: rc0NFSRetryFormat, PreviousIntent: fmt.Sprintf("%x", sha256.Sum256(data)),
			PreviousMonitor: current.Evidence, PreviousJournal: journalDigest, Successor: successor,
		}
		report.Active = len(successor.Peers)
		report.NextCounter = successor.NextCounter
		return nil
	})
	if err != nil {
		clearRC0NFSRetryPeers(retry.Successor.Peers)
		return rc0NFSRetry{}, err
	}
	return retry, nil
}

func verifyRC0NFSIntentMonitor(ctx context.Context, parent *os.File, policy nfsconfig.Policy, intent nfsowner.RecoveryIntent) error {
	report := rc0NFSRecoveryReview{PolicyRevision: intent.PolicyRevision, PolicyDigest: intent.PolicyDigest}
	return censusRC0NFSRecovery(ctx, parent, policy, intent.Installation, &report, func(records []rc0NFSObservedPeer) error {
		if report.State != "recovery-required" || report.Counter != intent.Counter ||
			report.NextCounter != intent.NextCounter || report.Evidence != intent.Evidence ||
			len(records) != len(intent.Peers) {
			return errRC0Review
		}
		for i, peer := range records {
			if peer.peer != intent.Peers[i].Address || !bytes.Equal(peer.contents, intent.Peers[i].Record) {
				return errRC0Review
			}
		}
		return nil
	})
}

func makeRC0NFSRetrySuccessor(previous nfsowner.RecoveryIntent, current []rc0NFSObservedPeer) (nfsowner.RecoveryIntent, error) {
	// The shadow record may carry a newer callback cookie for the same
	// numeric peer. Prefer it while retaining both original records on disk.
	merged := make(map[netip.Addr][]byte, len(previous.Peers)+len(current))
	for _, peer := range previous.Peers {
		merged[peer.Address] = peer.Record
	}
	for _, peer := range current {
		merged[peer.peer] = peer.contents
	}
	if len(merged) > nfsowner.MaxRecoveryPeers {
		return nfsowner.RecoveryIntent{}, errRC0Review
	}
	successor := nfsowner.RecoveryIntent{
		Format: nfsowner.RecoveryIntentFormat, Installation: previous.Installation, PolicyRevision: previous.PolicyRevision,
		PolicyDigest: previous.PolicyDigest, Counter: previous.NextCounter, NextCounter: previous.NextCounter + 2,
		Peers: make([]nfsowner.RecoveryIntentPeer, 0, len(merged)),
	}
	for address, record := range merged {
		successor.Peers = append(successor.Peers, nfsowner.RecoveryIntentPeer{Address: address, Record: bytes.Clone(record)})
	}
	slices.SortFunc(successor.Peers, func(a, b nfsowner.RecoveryIntentPeer) int {
		// The monitor's stopped census uses canonical bytewise file order.
		return strings.Compare(a.Address.String(), b.Address.String())
	})
	scan := rc0NFSRecoveryReview{PolicyRevision: successor.PolicyRevision, PolicyDigest: successor.PolicyDigest, Counter: successor.Counter}
	records := make([]rc0NFSObservedPeer, len(successor.Peers))
	for i, peer := range successor.Peers {
		records[i] = rc0NFSObservedPeer{role: rc0NFSMonitorDirectories[0], peer: peer.Address, digest: sha256.Sum256(peer.Record)}
	}
	successor.Evidence = rc0NFSRecoveryEvidence(successor.Installation, scan, records)
	data, err := nfsowner.EncodeRecoveryIntent(successor)
	clear(data)
	if err != nil {
		clearRC0NFSRetryPeers(successor.Peers)
		return nfsowner.RecoveryIntent{}, err
	}
	return successor, nil
}

func clearRC0NFSRetryPeers(peers []nfsowner.RecoveryIntentPeer) {
	for _, peer := range peers {
		clear(peer.Record)
	}
}

func reconcileRC0NFSRetry(ctx context.Context, root *os.File, plan rc0NFSRetry, expected string, report *rc0NFSRecoveryReview) error {
	data, err := json.Marshal(plan)
	defer clear(data)
	if err != nil || len(data) > nfsowner.MaxRecoveryRetryBytes {
		return errRC0Review
	}
	report.Evidence = fmt.Sprintf("%x", sha256.Sum256(data))
	report.State = "retry-required"
	if ctx.Err() != nil || (expected != "" && report.Evidence != expected) {
		return errRC0Review
	}
	if rc0AbsentRole(root, nfsowner.RecoveryRetryRole) {
		if expected == "" {
			return nil
		}
		if err := nfsowner.PublishRecoveryRetry(ctx, root, data); err != nil {
			return err
		}
	}
	found, err := readRC0NFSRecoveryFile(root, nfsowner.RecoveryRetryRole, nfsowner.MaxRecoveryRetryBytes)
	defer clear(found)
	if err != nil || !bytes.Equal(found, data) {
		return errRC0Review
	}
	if expected != "" {
		if err := unix.Fsync(int(root.Fd())); err != nil {
			return err
		}
	}
	report.State = "retry-prepared"
	return ctx.Err()
}
