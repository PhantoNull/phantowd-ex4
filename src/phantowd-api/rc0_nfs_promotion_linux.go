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
	"os"
	"slices"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

const rc0NFSPromotionFormat = "phantowd-rc0-nfs-promotion-v1"
const rc0NFSRecoveryArchivePrefix = "nfs-recovery-archive-"

type rc0NFSPromotion struct {
	Format       string `json:"format"`
	IntentSHA256 string `json:"intent_sha256"`
	Original     uint64 `json:"original_inode"`
	Recovered    uint64 `json:"recovered_inode"`
}

func (r *rc0NFSRecoveryBoot) promote(ctx context.Context, policy []byte) error {
	if err := r.check(ctx); err != nil {
		return err
	}
	summary, err := r.journal.Summary(ctx)
	if err != nil || summary != (nfsowner.RecoveryDeliverySummary{Acknowledged: len(r.intent.Peers)}) {
		return errors.Join(errRC0Review, err)
	}
	data, err := nfsowner.EncodeRecoveryIntent(r.intent)
	defer clear(data)
	if err != nil {
		return err
	}
	proof := rc0NFSPromotion{Format: rc0NFSPromotionFormat, IntentSHA256: fmt.Sprintf("%x", sha256.Sum256(data))}
	proof.Original, err = rc0NFSMonitorInode(r.root)
	if err != nil {
		return err
	}
	held, err := observeRC0StateDirectory(r.monitor.directory, rc0NFSMonitorOwner)
	if err != nil || !sameRC0PrivateStateRole(r.workspace, rc0NFSStateRole, held) {
		return errRC0Review
	}
	proof.Recovered = held.Ino
	if swapped, err := proof.checkMonitors(ctx, r.root, r.workspace, r.intent, policy); err != nil || swapped {
		return errors.Join(errRC0Review, err)
	}
	receipt, err := json.Marshal(proof)
	if err != nil {
		return err
	}
	if err := nfsowner.PublishRecoveryPromotion(ctx, r.workspace, receipt); err != nil {
		return err
	}
	if err := r.journal.Close(); err != nil {
		return err
	}
	r.journal = nil
	return settleRC0NFSPromotion(ctx, r.root, r.intent.Installation, policy)
}

// The caller holds the state lock. A cut at any rename leaves the active role
// in place, so ordinary NFS cannot start until this exact receipt is settled.
func settleRC0NFSPromotion(ctx context.Context, root *os.File, installation string, policy []byte) (result error) {
	if rc0AbsentRole(root, rc0NFSRecoveryActiveRole) {
		return nil
	}
	work, err := openRC0Role(root, rc0NFSRecoveryActiveRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, work.Close()) }()
	workspace, err := observeRC0PrivateStateDirectory(work)
	if err != nil || !sameRC0PrivateStateRole(root, rc0NFSRecoveryActiveRole, workspace) {
		return errRC0Review
	}
	proof, err := readRC0NFSPromotion(work)
	if err != nil {
		return err
	}
	intentAt, err := rc0NFSPromotionRecordParent(root, work, nfsowner.RecoveryIntentRole)
	if err != nil {
		return err
	}
	journalAt, err := rc0NFSPromotionRecordParent(root, work, nfsowner.RecoveryDeliveryRole)
	if err != nil || (journalAt == work && intentAt != work) {
		return errors.Join(errRC0Review, err)
	}
	roles := []string{rc0NFSStateRole, nfsowner.RecoveryPromotionRole}
	if intentAt == work {
		roles = append(roles, nfsowner.RecoveryIntentRole)
	}
	if journalAt == work {
		roles = append(roles, nfsowner.RecoveryDeliveryRole)
	}
	slices.Sort(roles)
	entries, err := listRC0InitialRoles(work, len(roles))
	if err != nil || !slices.Equal(entries, roles) {
		return errors.Join(errRC0Review, err)
	}
	intent, err := proof.readIntent(intentAt, installation)
	if err != nil {
		return err
	}
	defer func() {
		for _, peer := range intent.Peers {
			clear(peer.Record)
		}
	}()
	archive := rc0NFSRecoveryArchivePrefix + strconv.FormatUint(uint64(intent.Counter), 10)
	if !rc0AbsentRole(root, archive) {
		return errRC0Review
	}
	swapped, err := proof.checkMonitors(ctx, root, work, intent, policy)
	if err != nil || (swapped && journalAt != work) {
		return errors.Join(errRC0Review, err)
	}
	if err := syncRC0NFSPromotionDirs(root, work); err != nil {
		return err
	}
	// The receipt authorizes only settlement, including after a changed boot
	// ID. Check the acknowledged journal before moving it when both roles
	// are already together, then verify the installed journal again.
	if intentAt == journalAt {
		if err := verifyRC0NFSPromotionJournal(ctx, journalAt, intent); err != nil {
			return err
		}
	}
	if intentAt == root {
		if err := moveRC0NFSPromotionRole(ctx, root, work, nfsowner.RecoveryIntentRole); err != nil {
			return err
		}
	}
	if journalAt == root {
		if err := moveRC0NFSPromotionRole(ctx, root, work, nfsowner.RecoveryDeliveryRole); err != nil {
			return err
		}
	}
	if journalAt != work {
		if err := verifyRC0NFSPromotionJournal(ctx, work, intent); err != nil {
			return err
		}
	}
	if !swapped {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := unix.Renameat2(int(root.Fd()), rc0NFSStateRole, int(work.Fd()), rc0NFSStateRole, unix.RENAME_EXCHANGE); err != nil {
			return err
		}
		if err := syncRC0NFSPromotionDirs(root, work); err != nil {
			return err
		}
	}
	if installed, err := proof.checkMonitors(ctx, root, work, intent, policy); err != nil || !installed ||
		!sameRC0PrivateStateRole(root, rc0NFSRecoveryActiveRole, workspace) ||
		!rc0AbsentRole(root, nfsowner.RecoveryIntentRole) || !rc0AbsentRole(root, nfsowner.RecoveryDeliveryRole) {
		return errors.Join(errRC0Review, err)
	}
	if err := unix.Renameat2(int(root.Fd()), rc0NFSRecoveryActiveRole, int(root.Fd()), archive, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := unix.Fsync(int(root.Fd())); err != nil {
		return err
	}
	if !sameRC0PrivateStateRole(root, archive, workspace) {
		return errRC0Review
	}
	return nil
}

func rc0NFSPromotionRecordParent(root, work *os.File, role string) (*os.File, error) {
	atRoot, atWork := !rc0AbsentRole(root, role), !rc0AbsentRole(work, role)
	if atRoot == atWork {
		return nil, errRC0Review
	}
	if atRoot {
		return root, nil
	}
	return work, nil
}

func moveRC0NFSPromotionRole(ctx context.Context, root, work *os.File, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Renameat2(int(root.Fd()), name, int(work.Fd()), name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return syncRC0NFSPromotionDirs(root, work)
}

func syncRC0NFSPromotionDirs(root, work *os.File) error {
	return errors.Join(unix.Fsync(int(work.Fd())), unix.Fsync(int(root.Fd())))
}

func readRC0NFSPromotion(work *os.File) (rc0NFSPromotion, error) {
	var proof rc0NFSPromotion
	data, err := readRC0NFSPromotionFile(work, nfsowner.RecoveryPromotionRole, nfsowner.MaxRecoveryPromotionBytes)
	if err != nil || json.Unmarshal(data, &proof) != nil || proof.Format != rc0NFSPromotionFormat ||
		proof.Original == 0 || proof.Recovered == 0 || proof.Original == proof.Recovered {
		return proof, errRC0Review
	}
	canonical, err := json.Marshal(proof)
	if err != nil || !bytes.Equal(canonical, data) {
		return proof, errRC0Review
	}
	return proof, nil
}

func (p rc0NFSPromotion) readIntent(parent *os.File, installation string) (nfsowner.RecoveryIntent, error) {
	var intent nfsowner.RecoveryIntent
	data, err := readRC0NFSPromotionFile(parent, nfsowner.RecoveryIntentRole, nfsowner.MaxRecoveryIntentBytes)
	defer clear(data)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != p.IntentSHA256 ||
		json.Unmarshal(data, &intent) != nil || intent.Installation != installation {
		return intent, errRC0Review
	}
	canonical, err := nfsowner.EncodeRecoveryIntent(intent)
	defer clear(canonical)
	if err != nil || !bytes.Equal(canonical, data) {
		return intent, errRC0Review
	}
	return intent, nil
}

func readRC0NFSPromotionFile(parent *os.File, name string, limit int64) (_ []byte, result error) {
	file, err := openRC0ValidatedFile(parent, name, func(st unix.Stat_t) bool {
		return privateStartupFileSafe(st, 0, limit) && st.Gid == 0 && st.Mode == unix.S_IFREG|0600
	})
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if _, err := unix.Fgetxattr(int(file.Fd()), "system.posix_acl_access", nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return nil, errRC0Review
	}
	data, stamp, err := readPrivateStartupFile(file, 0, limit)
	if err != nil || !matchesRC0InitialStamp(parent, name, stamp) {
		clear(data)
		return nil, errRC0Review
	}
	return data, nil
}

func verifyRC0NFSPromotionJournal(ctx context.Context, work *os.File, intent nfsowner.RecoveryIntent) (result error) {
	// A promotion never creates or reinitializes the delivery journal.
	dir, err := openRC0Role(work, nfsowner.RecoveryDeliveryRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return err
	}
	names, readErr := listRC0InitialRoles(dir, 2*len(intent.Peers)+1)
	if err := errors.Join(readErr, dir.Close()); err != nil || len(names) != 2*len(intent.Peers)+1 {
		return errors.Join(errRC0Review, err)
	}
	journal, err := nfsowner.OpenRecoveryDelivery(ctx, work, intent)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, journal.Close()) }()
	summary, err := journal.Summary(ctx)
	if err != nil || summary.Acknowledged != len(intent.Peers) || summary.Uncertain != 0 || summary.Unattempted != 0 {
		return errors.Join(errRC0Review, err)
	}
	return nil
}

func rc0NFSMonitorInode(parent *os.File) (_ uint64, result error) {
	dir, err := openRC0Role(parent, rc0NFSStateRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return 0, err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	st, err := observeRC0StateDirectory(dir, rc0NFSMonitorOwner)
	if err != nil || !sameRC0PrivateStateRole(parent, rc0NFSStateRole, st) {
		return 0, errRC0Review
	}
	return st.Ino, nil
}

func (p rc0NFSPromotion) checkMonitors(ctx context.Context, root, work *os.File, intent nfsowner.RecoveryIntent, policy []byte) (bool, error) {
	primary, err := rc0NFSMonitorInode(root)
	if err != nil {
		return false, err
	}
	other, err := rc0NFSMonitorInode(work)
	if err != nil {
		return false, err
	}
	swapped := primary == p.Recovered && other == p.Original
	if !swapped && (primary != p.Original || other != p.Recovered) {
		return false, errRC0Review
	}
	old, recovered := root, work
	if swapped {
		old, recovered = work, root
	}
	desired, err := naspolicy.Decode(bytes.NewReader(policy))
	if err != nil || desired.Revision != intent.PolicyRevision || fmt.Sprintf("%x", sha256.Sum256(policy)) != intent.PolicyDigest {
		return false, errRC0Review
	}
	report := rc0NFSRecoveryReview{State: "not-provisioned", PolicyRevision: desired.Revision, PolicyDigest: intent.PolicyDigest}
	err = censusRC0NFSRecovery(ctx, old, desired.FileServices.NFS, intent.Installation, &report, func(peers []rc0NFSObservedPeer) error {
		if report.State != "recovery-required" || report.Evidence != intent.Evidence || report.Counter != intent.Counter ||
			report.NextCounter != intent.NextCounter || len(peers) != len(intent.Peers) {
			return errRC0Review
		}
		for i, peer := range peers {
			if peer.peer != intent.Peers[i].Address || !bytes.Equal(peer.contents, intent.Peers[i].Record) {
				return errRC0Review
			}
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return swapped, verifyRC0NFSRecoveredMonitor(ctx, recovered, intent.NextCounter)
}

func verifyRC0NFSRecoveredMonitor(ctx context.Context, parent *os.File, next uint32) (result error) {
	state, err := openRC0NFSMonitorLayout(ctx, parent)
	if err != nil || state == nil {
		return errors.Join(errRC0Review, err)
	}
	defer func() { result = errors.Join(result, state.close()) }()
	for _, child := range state.children {
		if _, err := listRC0InitialRoles(child, 0); err != nil || unix.Fsync(int(child.Fd())) != nil {
			return errRC0Review
		}
	}
	counter, _, err := readRC0NFSStateNumber(state.directory)
	if err != nil || !state.hasCounter || counter != next || unix.Fsync(int(state.directory.Fd())) != nil {
		return errRC0Review
	}
	return state.checkLayout(ctx)
}
