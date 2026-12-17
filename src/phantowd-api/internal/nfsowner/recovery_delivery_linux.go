// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const RecoveryDeliveryRole = "nfs-recovery-delivery"
const recoveryBootRole = "boot"
const recoveryDeliveryFormat = "phantowd-rc0-nfs-delivery-v1"
const recoveryReceiptLimit = 256
const recoveryResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS

type RecoveryDeliverySummary struct {
	Unattempted  int
	Uncertain    int
	Acknowledged int
	PreviousBoot bool
}

// RecoveryDelivery retains a journal lock for one admitted intent. It records
// outcomes. The caller still owns notifier, source interface and grace authority.
type RecoveryDelivery struct {
	mu                    sync.Mutex
	self                  *RecoveryDelivery
	root, intentRoot, dir *os.File
	intentHash            [sha256.Size]byte
	state                 uint32
	peers                 []netip.Addr
	seen                  []uint8
	writeFailed           bool
	boot                  string
	bindingBoot           string
}

type RecoveryAttempt struct {
	self  *RecoveryAttempt
	owner *RecoveryDelivery
	index int
}

type recoveryDeliveryAccess uint8

const (
	recoveryDeliveryOpen recoveryDeliveryAccess = iota
	recoveryDeliveryInspect
	recoveryDeliveryStart
)

// StartRecoveryDelivery binds the admitted intent to this boot only when
// the private delivery journal is absent or has no entries. Unlike the
// general opener, it cannot reopen an earlier delivery after launch.
func StartRecoveryDelivery(ctx context.Context, workspace *os.File, intent RecoveryIntent) (*RecoveryDelivery, error) {
	boot, err := recoveryDeliveryCurrentBoot()
	if err != nil {
		return nil, err
	}
	return openRecoveryDeliveryMode(ctx, workspace, workspace, intent, boot, recoveryDeliveryStart)
}

// OpenRecoveryDelivery borrows a private ext4 workspace from the stopped
// recovery authority. The published intent must match its exact canonical bytes.
func OpenRecoveryDelivery(ctx context.Context, workspace *os.File, intent RecoveryIntent) (*RecoveryDelivery, error) {
	boot, err := recoveryDeliveryCurrentBoot()
	if err != nil {
		return nil, err
	}
	return openRecoveryDelivery(ctx, workspace, intent, boot)
}

// InspectRecoveryDelivery checks an existing journal without creating it,
// syncing it or granting authority to transmit. Its digest commits to the
// canonical intent, original boot binding and ordered individual outcomes.
func InspectRecoveryDelivery(ctx context.Context, workspace *os.File, intent RecoveryIntent) (summary RecoveryDeliverySummary, digest string, result error) {
	return InspectRecoveryDeliveryWithIntentParent(ctx, workspace, workspace, intent)
}

// InspectRecoveryDeliveryWithIntentParent verifies a split publication after
// the intent has moved. Both parents are borrowed from the stopped recovery
// authority. Inspection leaves both entries in place.
func InspectRecoveryDeliveryWithIntentParent(ctx context.Context, workspace, intentParent *os.File,
	intent RecoveryIntent) (summary RecoveryDeliverySummary, digest string, result error) {
	boot, err := recoveryDeliveryCurrentBoot()
	if err != nil {
		return summary, "", err
	}
	journal, err := openRecoveryDeliveryMode(ctx, workspace, intentParent, intent, boot, recoveryDeliveryInspect)
	if err != nil {
		return summary, "", err
	}
	defer func() { result = errors.Join(result, journal.Close()) }()
	states, summary, err := journal.census(ctx)
	if err != nil {
		return summary, "", err
	}
	h := sha256.New()
	h.Write(journal.binding())
	h.Write(states)
	return summary, fmt.Sprintf("%x", h.Sum(nil)), nil
}

func recoveryDeliveryCurrentBoot() (string, error) {
	var proc unix.Statfs_t
	if unix.Statfs("/proc/sys/kernel/random/boot_id", &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC {
		return "", ErrReviewRequired
	}
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSuffix(string(raw), "\n"), err
}

func openRecoveryDelivery(ctx context.Context, workspace *os.File, intent RecoveryIntent, boot string) (*RecoveryDelivery, error) {
	return openRecoveryDeliveryMode(ctx, workspace, workspace, intent, boot, recoveryDeliveryOpen)
}

func openRecoveryDeliveryMode(ctx context.Context, workspace, intentParent *os.File, intent RecoveryIntent,
	boot string, access recoveryDeliveryAccess) (_ *RecoveryDelivery, result error) {
	inspect := access == recoveryDeliveryInspect
	if ctx == nil || ctx.Err() != nil || workspace == nil || intentParent == nil ||
		(!inspect && intentParent != workspace) || !validRecoveryBoot(boot) {
		return nil, ErrReviewRequired
	}
	expected, err := EncodeRecoveryIntent(intent)
	if err != nil {
		return nil, err
	}
	defer clear(expected)
	root, err := openRecoveryDirectory(workspace, ".")
	if err != nil {
		return nil, err
	}
	delivery := &RecoveryDelivery{
		root: root, intentRoot: root, state: intent.NextCounter, boot: boot, intentHash: sha256.Sum256(expected),
		seen: make([]uint8, len(intent.Peers)),
	}
	delivery.self = delivery
	defer func() {
		if result != nil {
			result = errors.Join(result, delivery.Close())
		}
	}()
	if intentParent != workspace {
		pinned, err := openRecoveryDirectory(intentParent, ".")
		if err != nil {
			return nil, err
		}
		delivery.intentRoot = pinned
	}
	for _, peer := range intent.Peers {
		delivery.peers = append(delivery.peers, peer.Address)
	}
	if err := delivery.checkIntent(); err != nil {
		return nil, err
	}
	delivery.dir, err = openRecoveryDirectory(root, RecoveryDeliveryRole)
	if errors.Is(err, os.ErrNotExist) && !inspect {
		if ctx.Err() != nil {
			return nil, ErrReviewRequired
		}
		if err := unix.Mkdirat(int(root.Fd()), RecoveryDeliveryRole, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		delivery.dir, err = openRecoveryDirectory(root, RecoveryDeliveryRole)
	}
	lock := unix.LOCK_EX
	if inspect {
		lock = unix.LOCK_SH
	}
	if err != nil || unix.Flock(int(delivery.dir.Fd()), lock|unix.LOCK_NB) != nil {
		return nil, ErrReviewRequired
	}
	if !inspect {
		if err := unix.Fsync(int(root.Fd())); err != nil {
			return nil, err
		}
	}
	names, err := delivery.names()
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		if inspect {
			return nil, ErrReviewRequired
		}
		delivery.bindingBoot = boot
		if err := publishRecoveryFile(ctx, delivery.dir, recoveryBootRole, delivery.binding()); err != nil {
			return nil, err
		}
	} else {
		if access == recoveryDeliveryStart {
			return nil, ErrReviewRequired
		}
		data, err := readRecoveryFile(delivery.dir, recoveryBootRole, recoveryReceiptLimit)
		if err != nil {
			return nil, err
		}
		parts := strings.Split(string(data), "\n")
		if len(parts) != 4 || !validRecoveryBoot(parts[2]) {
			return nil, ErrReviewRequired
		}
		delivery.bindingBoot = parts[2]
		if !bytes.Equal(data, delivery.binding()) {
			return nil, ErrReviewRequired
		}
	}
	// Settle a visible binding left by an interrupted directory sync.
	if !inspect {
		if err := unix.Fsync(int(delivery.dir.Fd())); err != nil {
			return nil, err
		}
	}
	if _, _, err := delivery.census(ctx); err != nil {
		return nil, err
	}
	return delivery, nil
}

func (d *RecoveryDelivery) binding() []byte {
	return []byte(fmt.Sprintf("%s\n%x\n%s\n", recoveryDeliveryFormat, d.intentHash, d.bindingBoot))
}

func (d *RecoveryDelivery) receipt(index int, phase string) []byte {
	return []byte(fmt.Sprintf("%s\n%x\n%s\n%d\n%s\n%s\n",
		recoveryDeliveryFormat, d.intentHash, d.bindingBoot, d.state, d.peers[index], phase))
}

func (d *RecoveryDelivery) checkIntent() error {
	current, err := readRecoveryFile(d.intentRoot, RecoveryIntentRole, MaxRecoveryIntentBytes)
	defer clear(current)
	if err != nil || sha256.Sum256(current) != d.intentHash {
		return ErrReviewRequired
	}
	return nil
}

func (d *RecoveryDelivery) names() ([]string, error) {
	cursor, err := openRecoveryDirectory(d.dir, ".")
	if err != nil {
		return nil, err
	}
	limit := 2*len(d.peers) + 1
	names, readErr := cursor.Readdirnames(limit + 1)
	extra, endErr := cursor.Readdirnames(1)
	if cursor.Close() != nil || (readErr != nil && !errors.Is(readErr, io.EOF)) ||
		len(names) > limit || len(extra) != 0 || !errors.Is(endErr, io.EOF) {
		return nil, ErrReviewRequired
	}
	return names, nil
}

func (d *RecoveryDelivery) census(ctx context.Context) ([]uint8, RecoveryDeliverySummary, error) {
	if ctx == nil || ctx.Err() != nil || d.root == nil || d.dir == nil || d.writeFailed {
		return nil, RecoveryDeliverySummary{}, ErrReviewRequired
	}
	if err := d.checkIntent(); err != nil {
		return nil, RecoveryDeliverySummary{}, err
	}
	current, err := openRecoveryDirectory(d.root, RecoveryDeliveryRole)
	if err != nil {
		return nil, RecoveryDeliverySummary{}, err
	}
	owned, ownedErr := d.dir.Stat()
	observed, observedErr := current.Stat()
	closeErr := current.Close()
	if errors.Join(ownedErr, observedErr, closeErr) != nil || !os.SameFile(owned, observed) {
		return nil, RecoveryDeliverySummary{}, ErrReviewRequired
	}
	binding, err := readRecoveryFile(d.dir, recoveryBootRole, recoveryReceiptLimit)
	if err != nil || !bytes.Equal(binding, d.binding()) {
		return nil, RecoveryDeliverySummary{}, ErrReviewRequired
	}

	type role struct {
		index int
		phase string
		bit   uint8
	}
	roles := make(map[string]role, 2*len(d.peers))
	for i := range d.peers {
		roles[recoveryReceiptName(i, "attempt")] = role{i, "attempt", 1}
		roles[recoveryReceiptName(i, "ack")] = role{i, "ack", 2}
	}
	names, err := d.names()
	if err != nil {
		return nil, RecoveryDeliverySummary{}, err
	}
	states := make([]uint8, len(d.peers))
	for _, name := range names {
		if name == recoveryBootRole {
			continue
		}
		known, ok := roles[name]
		if !ok || ctx.Err() != nil {
			return nil, RecoveryDeliverySummary{}, ErrReviewRequired
		}
		record, err := readRecoveryFile(d.dir, name, recoveryReceiptLimit)
		if err != nil || !bytes.Equal(record, d.receipt(known.index, known.phase)) {
			return nil, RecoveryDeliverySummary{}, ErrReviewRequired
		}
		states[known.index] |= known.bit
	}
	summary := RecoveryDeliverySummary{PreviousBoot: d.bindingBoot != d.boot}
	for i, state := range states {
		if state&d.seen[i] != d.seen[i] {
			return nil, RecoveryDeliverySummary{}, ErrReviewRequired
		}
		switch state {
		case 0:
			summary.Unattempted++
		case 1:
			summary.Uncertain++
		case 3:
			summary.Acknowledged++
		default:
			return nil, RecoveryDeliverySummary{}, ErrReviewRequired
		}
	}
	copy(d.seen, states)
	return states, summary, ctx.Err()
}

func recoveryReceiptName(index int, phase string) string {
	return fmt.Sprintf("%03d.%s", index, phase)
}

func (d *RecoveryDelivery) Summary(ctx context.Context) (RecoveryDeliverySummary, error) {
	if d == nil || d.self != d {
		return RecoveryDeliverySummary{}, ErrReviewRequired
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, summary, err := d.census(ctx)
	return summary, err
}

// Begin persists an attempt before the caller can send to the admitted peer.
// An older or uncertain attempt cannot acquire a second authorization here.
func (d *RecoveryDelivery) Begin(ctx context.Context, peer netip.Addr) (*RecoveryAttempt, error) {
	if d == nil || d.self != d {
		return nil, ErrReviewRequired
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	states, summary, err := d.census(ctx)
	if err != nil || summary.PreviousBoot {
		return nil, ErrReviewRequired
	}
	for i, admitted := range d.peers {
		if admitted != peer {
			continue
		}
		if states[i] != 0 {
			return nil, ErrReviewRequired
		}
		if err := d.publishReceipt(ctx, i, "attempt", 1); err != nil {
			return nil, err
		}
		attempt := &RecoveryAttempt{owner: d, index: i}
		attempt.self = attempt
		return attempt, nil
	}
	return nil, ErrReviewRequired
}

// Acknowledge records the acknowledgement verified by the notifier owner for
// this original attempt. It does not infer a recovered remote lock.
func (d *RecoveryDelivery) Acknowledge(ctx context.Context, attempt *RecoveryAttempt) error {
	if d == nil || d.self != d || attempt == nil || attempt.self != attempt || attempt.owner != d {
		return ErrReviewRequired
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	states, summary, err := d.census(ctx)
	if err != nil || summary.PreviousBoot || states[attempt.index] != 1 {
		return ErrReviewRequired
	}
	return d.publishReceipt(ctx, attempt.index, "ack", 2)
}

func (d *RecoveryDelivery) publishReceipt(ctx context.Context, index int, phase string, bit uint8) error {
	if err := publishRecoveryFile(ctx, d.dir, recoveryReceiptName(index, phase), d.receipt(index, phase)); err != nil {
		d.writeFailed = true
		return err
	}
	d.seen[index] |= bit
	_, _, err := d.census(ctx)
	return err
}

func (d *RecoveryDelivery) Close() error {
	if d == nil || d.self != d {
		return ErrReviewRequired
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var result error
	if d.dir != nil {
		result = d.dir.Close()
		d.dir = nil
	}
	if d.intentRoot != nil && d.intentRoot != d.root {
		result = errors.Join(result, d.intentRoot.Close())
	}
	d.intentRoot = nil
	if d.root != nil {
		result = errors.Join(result, d.root.Close())
		d.root = nil
	}
	return result
}

func validRecoveryBoot(id string) bool {
	if len(id) != 36 || id[8] != '-' || id[13] != '-' || id[18] != '-' || id[23] != '-' {
		return false
	}
	raw := strings.ReplaceAll(id, "-", "")
	return raw != strings.Repeat("0", 32) && recoveryHex(raw, 16)
}
