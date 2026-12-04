// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

const rc0NFSRecoveryIntentRole = "nfs-recovery.json"
const rc0NFSRecoveryMaxIntent = rc0NFSRecoveryMaxPeers*(2*rc0NFSRecoveryMaxRecord+128) + 1024

type rc0NFSIntentPeer struct {
	Address netip.Addr `json:"address"`
	Record  []byte     `json:"record"`
}

type rc0NFSRecoveryIntent struct {
	Format         string             `json:"format"`
	Installation   string             `json:"installation_id"`
	PolicyRevision uint64             `json:"policy_revision"`
	PolicyDigest   string             `json:"policy_sha256"`
	Evidence       string             `json:"evidence_sha256"`
	Counter        uint32             `json:"previous_state"`
	NextCounter    uint32             `json:"next_state"`
	Peers          []rc0NFSIntentPeer `json:"peers"`
}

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
	if expected == "" && absent {
		return ctx.Err()
	}
	if ctx.Err() != nil || report.State != "recovery-required" || (expected != "" && report.Evidence != expected) {
		return errRC0Review
	}
	intent := rc0NFSRecoveryIntent{
		Format: "phantowd-rc0-nfs-recovery-intent-v1", Installation: installation,
		PolicyRevision: report.PolicyRevision, PolicyDigest: report.PolicyDigest, Evidence: report.Evidence,
		Counter: report.Counter, NextCounter: report.NextCounter,
		Peers: make([]rc0NFSIntentPeer, 0, len(records)),
	}
	for _, record := range records {
		intent.Peers = append(intent.Peers, rc0NFSIntentPeer{Address: record.peer, Record: record.contents})
	}
	data, err := json.Marshal(intent)
	defer clear(data)
	if err != nil || len(data) > rc0NFSRecoveryMaxIntent {
		return errRC0Review
	}
	if absent {
		if err := linkRC0NFSRecoveryIntent(ctx, root, data); err != nil {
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

// The unnamed file is discarded if interrupted before publication. Once
// linked, settle the parent even if cancellation arrives after the link.
func linkRC0NFSRecoveryIntent(ctx context.Context, root *os.File, data []byte) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent := int(root.Fd())
	fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "rc0-nfs-recovery-intent")
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := unix.Fchmod(fd, 0600); err != nil {
		return err
	}
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Mode != unix.S_IFREG|0600 || info.Uid != 0 || info.Gid != 0 ||
		info.Nlink != 0 || info.Size != 0 {
		return errRC0Review
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	linkErr := unix.Linkat(fd, "", parent, rc0NFSRecoveryIntentRole, unix.AT_EMPTY_PATH)
	if errors.Is(linkErr, unix.ENOENT) {
		// Linux requires CAP_DAC_READ_SEARCH for AT_EMPTY_PATH. Use only our
		// original descriptor through verified procfs when that path is refused.
		var proc unix.Statfs_t
		if unix.Statfs("/proc/self/fd", &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC {
			return errRC0Review
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		source := "/proc/self/fd/" + strconv.Itoa(fd)
		linkErr = unix.Linkat(unix.AT_FDCWD, source, parent, rc0NFSRecoveryIntentRole, unix.AT_SYMLINK_FOLLOW)
	}
	if linkErr != nil {
		return linkErr
	}
	return unix.Fsync(parent)
}

func checkRC0NFSRecoveryIntent(root *os.File, expected []byte) (stamp unix.Stat_t, result error) {
	file, err := openRC0ValidatedFile(root, rc0NFSRecoveryIntentRole, func(st unix.Stat_t) bool {
		return privateStartupFileSafe(st, 0, rc0NFSRecoveryMaxIntent) && st.Gid == 0 && st.Mode == unix.S_IFREG|0600
	})
	if err != nil {
		return stamp, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if _, err := unix.Fgetxattr(int(file.Fd()), "system.posix_acl_access", nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return stamp, errRC0Review
	}
	data, stamp, err := readPrivateStartupFile(file, 0, rc0NFSRecoveryMaxIntent)
	defer clear(data)
	if err != nil || !bytes.Equal(data, expected) {
		return stamp, errRC0Review
	}
	return stamp, nil
}
