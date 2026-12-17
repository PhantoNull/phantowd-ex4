// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

const rc0NFSRecoveryIntentRole = nfsowner.RecoveryIntentRole

func prepareInheritedRC0NFSRecovery(ctx context.Context, installation, expected string, output io.Writer) error {
	digest, err := hex.DecodeString(expected)
	if err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != expected {
		return errRC0Review
	}
	return writeInheritedRC0NFSRecovery(ctx, installation, expected, output)
}

// The caller holds the boot, state and policy locks and has checked the exact
// monitor layout, peer inventory and policy. A review observes an existing
// intent but only an exact confirmation can publish or settle one.
func reconcileRC0NFSRecoveryIntent(ctx context.Context, root *os.File, installation, expected string, report *rc0NFSRecoveryReview, records []rc0NFSObservedPeer) error {
	absent := rc0AbsentRole(root, rc0NFSRecoveryIntentRole)
	if absent && rc0NFSRecoveryPending(root) {
		return errRC0Review
	}
	if expected == "" && absent {
		return ctx.Err()
	}
	if ctx.Err() != nil || report.State != "recovery-required" || (expected != "" && report.Evidence != expected) {
		return errRC0Review
	}
	intent := nfsowner.RecoveryIntent{
		Format: nfsowner.RecoveryIntentFormat, Installation: installation,
		PolicyRevision: report.PolicyRevision, PolicyDigest: report.PolicyDigest, Evidence: report.Evidence,
		Counter: report.Counter, NextCounter: report.NextCounter,
		Peers: make([]nfsowner.RecoveryIntentPeer, 0, len(records)),
	}
	for _, record := range records {
		intent.Peers = append(intent.Peers, nfsowner.RecoveryIntentPeer{Address: record.peer, Record: record.contents})
	}
	data, err := nfsowner.EncodeRecoveryIntent(intent)
	defer clear(data)
	if err != nil {
		return errRC0Review
	}
	if absent {
		if err := nfsowner.PublishRecoveryIntent(ctx, root, data); err != nil {
			return err
		}
	}
	stamp, err := checkRC0NFSRecoveryIntent(root, data)
	if err != nil {
		return err
	}
	if expected != "" && !absent && unix.Fsync(int(root.Fd())) != nil {
		return errRC0Review
	}
	if !matchesRC0InitialStamp(root, rc0NFSRecoveryIntentRole, stamp) || ctx.Err() != nil {
		return errRC0Review
	}
	report.State = "recovery-prepared"
	return nil
}

func checkRC0NFSRecoveryIntent(root *os.File, expected []byte) (stamp unix.Stat_t, result error) {
	file, err := openRC0ValidatedFile(root, rc0NFSRecoveryIntentRole, func(st unix.Stat_t) bool {
		return privateStartupFileSafe(st, 0, nfsowner.MaxRecoveryIntentBytes) && st.Gid == 0 && st.Mode == unix.S_IFREG|0600
	})
	if err != nil {
		return stamp, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if _, err := unix.Fgetxattr(int(file.Fd()), "system.posix_acl_access", nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return stamp, errRC0Review
	}
	data, stamp, err := readPrivateStartupFile(file, 0, nfsowner.MaxRecoveryIntentBytes)
	defer clear(data)
	if err != nil || !bytes.Equal(data, expected) {
		return stamp, errRC0Review
	}
	return stamp, nil
}

func readRC0NFSRecoveryFile(parent *os.File, name string, limit int64) (_ []byte, result error) {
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
