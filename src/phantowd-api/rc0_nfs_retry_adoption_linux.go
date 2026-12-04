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
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/nfsconfig"
	"golang.org/x/sys/unix"
)

const rc0NFSRetryAdoptingRole = "nfs-recovery-retry-adopting"
const rc0NFSRetryArchivePrefix = "nfs-recovery-retry-archive-"
const rc0NFSRetryExchangeFormat = "phantowd-rc0-nfs-retry-exchange-v1"

func rc0NFSRetryArchive(counter uint32) string {
	return rc0NFSRetryArchivePrefix + strconv.FormatUint(uint64(counter), 10)
}

func readRC0NFSRetryPlan(parent *os.File, digest, installation string) (rc0NFSRetry, error) {
	var plan rc0NFSRetry
	data, err := readRC0NFSRecoveryFile(parent, nfsowner.RecoveryRetryRole, nfsowner.MaxRecoveryRetryBytes)
	defer clear(data)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != digest {
		return plan, errRC0Review
	}
	if json.Unmarshal(data, &plan) != nil || plan.Format != rc0NFSRetryFormat || plan.Successor.Installation != installation {
		clearRC0NFSRetryPeers(plan.Successor.Peers)
		return rc0NFSRetry{}, errRC0Review
	}
	canonical, err := json.Marshal(plan)
	defer clear(canonical)
	encoded, encodeErr := nfsowner.EncodeRecoveryIntent(plan.Successor)
	clear(encoded)
	if errors.Join(err, encodeErr) != nil || !bytes.Equal(canonical, data) {
		clearRC0NFSRetryPeers(plan.Successor.Peers)
		return rc0NFSRetry{}, errRC0Review
	}
	return plan, nil
}

// Prepare the canonical successor while the publisher still holds the stopped
// state and boot lifecycle locks. The grant handed to init uses its effective
// intent digest. A retry of publication after the archive rename can find the
// same confirmed plan through that exact current intent.
func resolveRC0NFSRetryGrant(ctx context.Context, root *os.File, boot rc0BootPlan,
	approval *rc0StorageApproval, policy []byte) (changed rc0BootPlan, result error) {
	if !rc0NFSRecoveryGrantAllowed(boot, approval, policy) {
		return boot, errRC0Review
	}
	if rc0AbsentRole(root, rc0NFSRetryAdoptingRole) && rc0AbsentRole(root, nfsowner.RecoveryRetryRole) {
		return reopenRC0NFSRetryGrant(ctx, root, boot)
	}
	work, err := openRC0Role(root, rc0NFSRetryAdoptingRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return boot, err
	}
	var held unix.Statx_t
	if work != nil {
		defer func() { result = errors.Join(result, work.Close()) }()
		held, err = observeRC0PrivateStateDirectory(work)
		if err != nil || !sameRC0PrivateStateRole(root, rc0NFSRetryAdoptingRole, held) {
			return boot, errRC0Review
		}
	}
	parent := root
	if work != nil {
		parent, err = rc0NFSPromotionRecordParent(root, work, nfsowner.RecoveryRetryRole)
		if err != nil {
			return boot, err
		}
	}
	plan, err := readRC0NFSRetryPlan(parent, boot.NFSRecoverySHA256, boot.Installation)
	if err != nil {
		return boot, err
	}
	defer clearRC0NFSRetryPeers(plan.Successor.Peers)
	desired, err := naspolicy.Decode(bytes.NewReader(policy))
	if err != nil || desired.Revision != plan.Successor.PolicyRevision || boot.PolicySHA256 != plan.Successor.PolicyDigest {
		return boot, errRC0Review
	}
	if _, err := admitRC0NFSRecoveryBackend(approval.NFS, plan.Successor); err != nil {
		return boot, err
	}
	if !rc0AbsentRole(root, rc0NFSRetryArchive(plan.Successor.Counter)) {
		return boot, errRC0Review
	}
	sealed := work != nil && !rc0AbsentRole(work, nfsowner.RecoveryPromotionRole)
	if !sealed {
		sources := rc0NFSRetrySourceParents{originalRoot: root, intentParent: root, journalParent: root, shadowParent: root}
		if err := verifyRC0NFSRetrySources(ctx, sources, desired.FileServices.NFS, boot, plan); err != nil {
			return boot, err
		}
		if work == nil {
			if err := unix.Mkdirat(int(root.Fd()), rc0NFSRetryAdoptingRole, 0700); err != nil {
				return boot, err
			}
			if err := unix.Fsync(int(root.Fd())); err != nil {
				return boot, err
			}
			work, err = openRC0Role(root, rc0NFSRetryAdoptingRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
			if err != nil {
				return boot, err
			}
			defer func() { result = errors.Join(result, work.Close()) }()
			held, err = observeRC0PrivateStateDirectory(work)
			if err != nil || !sameRC0PrivateStateRole(root, rc0NFSRetryAdoptingRole, held) {
				return boot, errRC0Review
			}
		}
		if parent == root {
			if err := checkRC0NFSRetryWorkRoles(work, nil); err != nil {
				return boot, err
			}
			if err := moveRC0NFSPromotionRole(ctx, root, work, nfsowner.RecoveryRetryRole); err != nil {
				return boot, err
			}
		}
		if err := sealRC0NFSRetry(ctx, root, work, desired.FileServices.NFS, boot, plan.Successor); err != nil {
			return boot, err
		}
	} else if parent != work {
		return boot, errRC0Review
	}
	if err := settleRC0NFSRetryAdoption(ctx, root, work, held, desired.FileServices.NFS, boot, plan); err != nil {
		return boot, err
	}
	boot.NFSRecoverySHA256 = plan.Successor.Evidence
	return boot, nil
}

type rc0NFSRetrySourceParents struct {
	originalRoot, intentParent, journalParent, shadowParent *os.File
}

func verifyRC0NFSRetrySources(ctx context.Context, sources rc0NFSRetrySourceParents, policy nfsconfig.Policy,
	boot rc0BootPlan, plan rc0NFSRetry) (result error) {
	shadow, err := openRC0Role(sources.shadowParent, rc0NFSRecoveryActiveRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, shadow.Close()) }()
	held, err := observeRC0PrivateStateDirectory(shadow)
	roles, listErr := listRC0InitialRoles(shadow, 1)
	if err != nil || listErr != nil || !slices.Equal(roles, []string{rc0NFSStateRole}) ||
		!sameRC0PrivateStateRole(sources.shadowParent, rc0NFSRecoveryActiveRole, held) {
		return errRC0Review
	}
	report := rc0NFSRecoveryReview{PolicyRevision: plan.Successor.PolicyRevision, PolicyDigest: boot.PolicySHA256}
	derived, err := deriveRC0NFSRetry(ctx, sources.originalRoot, sources.intentParent, sources.journalParent,
		shadow, policy, boot.Installation, &report)
	if err != nil {
		return err
	}
	defer clearRC0NFSRetryPeers(derived.Successor.Peers)
	raw, err := json.Marshal(derived)
	defer clear(raw)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != boot.NFSRecoverySHA256 {
		return errRC0Review
	}
	return nil
}

func checkRC0NFSRetryWorkRoles(work *os.File, expected []string) error {
	roles, err := listRC0InitialRoles(work, len(expected))
	slices.Sort(expected)
	if err != nil || !slices.Equal(roles, expected) {
		return errRC0Review
	}
	return nil
}

func sealRC0NFSRetry(ctx context.Context, root, work *os.File, policy nfsconfig.Policy, boot rc0BootPlan, intent nfsowner.RecoveryIntent) error {
	roles := []string{nfsowner.RecoveryRetryRole}
	for _, name := range []string{rc0NFSStateRole, rc0NFSStateStage} {
		if !rc0AbsentRole(work, name) {
			roles = append(roles, name)
		}
	}
	if err := checkRC0NFSRetryWorkRoles(work, roles); err != nil {
		return err
	}
	if rc0AbsentRole(work, rc0NFSStateRole) {
		if err := provisionRC0NFSMonitorLayout(ctx, work, !rc0AbsentRole(work, rc0NFSStateStage)); err != nil {
			return err
		}
	}
	if err := populateRC0NFSRetryMonitor(ctx, work, policy, intent); err != nil {
		return err
	}
	original, err := rc0NFSMonitorInode(root)
	if err != nil {
		return err
	}
	staged, err := rc0NFSMonitorInode(work)
	if err != nil || original == staged {
		return errors.Join(errRC0Review, err)
	}
	raw, err := json.Marshal(rc0NFSPromotion{
		Format: rc0NFSRetryExchangeFormat, IntentSHA256: boot.NFSRecoverySHA256, Original: original, Recovered: staged,
	})
	if err != nil {
		return err
	}
	return nfsowner.PublishRecoveryPromotion(ctx, work, raw)
}

func populateRC0NFSRetryMonitor(ctx context.Context, work *os.File, policy nfsconfig.Policy, intent nfsowner.RecoveryIntent) (result error) {
	state, err := openRC0NFSMonitorLayout(ctx, work)
	if err != nil || state == nil {
		return errors.Join(errRC0Review, err)
	}
	defer func() { result = errors.Join(result, state.close()) }()
	if !state.hasCounter {
		if err := nfsowner.PublishRecoveryCounter(ctx, state.directory, intent.Counter); err != nil {
			return err
		}
	}
	counter, _, err := readRC0NFSStateNumber(state.directory)
	if err != nil || counter != intent.Counter {
		return errRC0Review
	}
	hostname, err := os.Hostname()
	if err != nil {
		return err
	}
	for _, peer := range intent.Peers {
		if !validRC0NFSRecoveryPeer(peer.Record, peer.Address.String(), hostname) {
			return errRC0Review
		}
		if rc0AbsentRole(state.children[0], peer.Address.String()) {
			if err := nfsowner.PublishRecoveryPeer(ctx, state.children[0], peer, rc0NFSMonitorOwner); err != nil {
				return err
			}
			continue
		}
		found, err := readRC0NFSRecoveryPeer(state.children[0], rc0NFSMonitorDirectories[0], peer.Address.String(), hostname,
			[]netip.Prefix{netip.PrefixFrom(peer.Address, 32)})
		matches := err == nil && bytes.Equal(found.contents, peer.Record)
		clear(found.contents)
		if !matches {
			return errRC0Review
		}
	}
	if err := errors.Join(unix.Fsync(int(state.children[0].Fd())), unix.Fsync(int(state.directory.Fd()))); err != nil {
		return err
	}
	return verifyRC0NFSIntentMonitor(ctx, work, policy, intent)
}

func settleRC0NFSRetryAdoption(ctx context.Context, root, work *os.File, held unix.Statx_t, policy nfsconfig.Policy,
	boot rc0BootPlan, plan rc0NFSRetry) error {
	proof, err := readRC0NFSExchangeProof(work, rc0NFSRetryExchangeFormat)
	if err != nil || proof.IntentSHA256 != boot.NFSRecoverySHA256 || !rc0AbsentRole(root, nfsowner.RecoveryRetryRole) {
		return errRC0Review
	}
	primary, err := rc0NFSMonitorInode(root)
	if err != nil {
		return err
	}
	other, err := rc0NFSMonitorInode(work)
	if err != nil {
		return err
	}
	swapped := primary == proof.Recovered && other == proof.Original
	if !swapped && (primary != proof.Original || other != proof.Recovered) {
		return errRC0Review
	}

	roles := []string{rc0NFSRecoveryActiveRole, nfsowner.RecoveryIntentRole, nfsowner.RecoveryDeliveryRole}
	expected := []string{nfsowner.RecoveryRetryRole, nfsowner.RecoveryPromotionRole, rc0NFSStateRole}
	parents := make(map[string]*os.File, len(roles))
	moved := 0
	for i, role := range roles {
		if rc0AbsentRole(work, role) {
			if rc0AbsentRole(root, role) {
				return errRC0Review
			}
			parents[role] = root
			continue
		}
		// The prior intent has a new file at the root after publication of
		// the successor. All other relocated roles must have one location.
		if i != moved || (role != nfsowner.RecoveryIntentRole && !rc0AbsentRole(root, role)) {
			return errRC0Review
		}
		expected = append(expected, role)
		parents[role] = work
		moved++
	}
	if swapped && moved != len(roles) {
		return errRC0Review
	}
	if err := checkRC0NFSRetryWorkRoles(work, expected); err != nil {
		return err
	}
	nextIntent, err := nfsowner.EncodeRecoveryIntent(plan.Successor)
	defer clear(nextIntent)
	if err != nil {
		return err
	}
	intentInstalled := moved >= 2 && !rc0AbsentRole(root, nfsowner.RecoveryIntentRole)
	if intentInstalled {
		if !swapped {
			return errRC0Review
		}
		if _, err := checkRC0NFSRecoveryIntent(root, nextIntent); err != nil {
			return err
		}
	}
	originalRoot, candidateRoot := root, work
	if swapped {
		originalRoot, candidateRoot = work, root
	}
	if err := verifyRC0NFSIntentMonitor(ctx, candidateRoot, policy, plan.Successor); err != nil {
		return err
	}
	// Verify the approved previous state at its persisted locations before
	// moving anything that survived an earlier, partial adoption.
	sources := rc0NFSRetrySourceParents{
		originalRoot: originalRoot, intentParent: parents[nfsowner.RecoveryIntentRole],
		journalParent: parents[nfsowner.RecoveryDeliveryRole], shadowParent: parents[rc0NFSRecoveryActiveRole],
	}
	if err := verifyRC0NFSRetrySources(ctx, sources, policy, boot, plan); err != nil {
		return err
	}
	if err := syncRC0NFSPromotionDirs(root, work); err != nil {
		return err
	}
	for _, role := range roles[moved:] {
		if err := moveRC0NFSPromotionRole(ctx, root, work, role); err != nil {
			return err
		}
	}
	if moved < len(roles) {
		relocated := rc0NFSRetrySourceParents{originalRoot: originalRoot, intentParent: work, journalParent: work, shadowParent: work}
		if err := verifyRC0NFSRetrySources(ctx, relocated, policy, boot, plan); err != nil {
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
	if !intentInstalled {
		if err := nfsowner.PublishRecoveryIntent(ctx, root, nextIntent); err != nil {
			return err
		}
	}
	if _, err := checkRC0NFSRecoveryIntent(root, nextIntent); err != nil {
		return err
	}
	if current, err := rc0NFSMonitorInode(root); err != nil || current != proof.Recovered ||
		!sameRC0PrivateStateRole(root, rc0NFSRetryAdoptingRole, held) {
		return errRC0Review
	}
	archive := rc0NFSRetryArchive(plan.Successor.Counter)
	if err := unix.Renameat2(int(root.Fd()), rc0NFSRetryAdoptingRole, int(root.Fd()), archive, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := unix.Fsync(int(root.Fd())); err != nil {
		return err
	}
	if !sameRC0PrivateStateRole(root, archive, held) {
		return errRC0Review
	}
	return nil
}

func reopenRC0NFSRetryGrant(ctx context.Context, root *os.File, boot rc0BootPlan) (changed rc0BootPlan, result error) {
	data, err := readRC0NFSRecoveryFile(root, nfsowner.RecoveryIntentRole, nfsowner.MaxRecoveryIntentBytes)
	defer clear(data)
	var current nfsowner.RecoveryIntent
	if err != nil || json.Unmarshal(data, &current) != nil {
		return boot, errRC0Review
	}
	defer clearRC0NFSRetryPeers(current.Peers)
	if current.Evidence == boot.NFSRecoverySHA256 {
		return boot, nil
	}
	// The normalized intent must still be unarmed before using the older
	// grant digest as an alias, including when its monitor setup was cut.
	journal, err := nfsowner.ObserveRecoveryDeliveryPreparation(ctx, root)
	if err != nil {
		return boot, err
	}
	if err := checkRC0NFSRecoveryPreparation(ctx, root, journal, current.NextCounter); err != nil {
		return boot, err
	}
	archive := rc0NFSRetryArchive(current.Counter)
	work, err := openRC0Role(root, archive, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return boot, err
	}
	defer func() { result = errors.Join(result, work.Close()) }()
	held, err := observeRC0PrivateStateDirectory(work)
	if err != nil || !sameRC0PrivateStateRole(root, archive, held) {
		return boot, errRC0Review
	}
	plan, err := readRC0NFSRetryPlan(work, boot.NFSRecoverySHA256, boot.Installation)
	if err != nil {
		return boot, err
	}
	defer clearRC0NFSRetryPeers(plan.Successor.Peers)
	next, err := nfsowner.EncodeRecoveryIntent(plan.Successor)
	defer clear(next)
	if err != nil || !bytes.Equal(next, data) {
		return boot, errRC0Review
	}
	proof, err := readRC0NFSExchangeProof(work, rc0NFSRetryExchangeFormat)
	if err != nil || proof.IntentSHA256 != boot.NFSRecoverySHA256 {
		return boot, errRC0Review
	}
	primary, err := rc0NFSMonitorInode(root)
	if err != nil || primary != proof.Recovered {
		return boot, errRC0Review
	}
	boot.NFSRecoverySHA256 = plan.Successor.Evidence
	return boot, nil
}
