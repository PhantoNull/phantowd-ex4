// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	RecoveryIntentRole     = "nfs-recovery.json"
	RecoveryIntentFormat   = "phantowd-rc0-nfs-recovery-intent-v1"
	MaxRecoveryPeers       = 128
	MaxRecoveryRecordBytes = 4096
	MaxRecoveryIntentBytes = MaxRecoveryPeers*(2*MaxRecoveryRecordBytes+128) + 1024
)

type RecoveryIntentPeer struct {
	Address netip.Addr `json:"address"`
	Record  []byte     `json:"record"`
}

type RecoveryIntent struct {
	Format         string               `json:"format"`
	Installation   string               `json:"installation_id"`
	PolicyRevision uint64               `json:"policy_revision"`
	PolicyDigest   string               `json:"policy_sha256"`
	Evidence       string               `json:"evidence_sha256"`
	Counter        uint32               `json:"previous_state"`
	NextCounter    uint32               `json:"next_state"`
	Peers          []RecoveryIntentPeer `json:"peers"`
}

// EncodeRecoveryIntent returns the canonical bytes of a prepared intent. The
// caller must already have validated the original records and NAS policy.
func EncodeRecoveryIntent(intent RecoveryIntent) ([]byte, error) {
	if intent.Format != RecoveryIntentFormat || !recoveryHex(intent.Installation, 16) ||
		!recoveryHex(intent.PolicyDigest, 32) || !recoveryHex(intent.Evidence, 32) ||
		intent.PolicyRevision == 0 || intent.Counter&1 == 0 || intent.Counter > 0x7ffffffb ||
		intent.NextCounter != intent.Counter+2 || len(intent.Peers) == 0 || len(intent.Peers) > MaxRecoveryPeers {
		return nil, ErrInvalid
	}
	seen := make(map[netip.Addr]bool, len(intent.Peers))
	for _, peer := range intent.Peers {
		if !peer.Address.Is4() || !peer.Address.IsGlobalUnicast() || seen[peer.Address] ||
			len(peer.Record) == 0 || len(peer.Record) > MaxRecoveryRecordBytes {
			return nil, ErrInvalid
		}
		seen[peer.Address] = true
	}
	data, err := json.Marshal(intent)
	if err != nil || len(data) > MaxRecoveryIntentBytes {
		clear(data)
		return nil, ErrInvalid
	}
	return data, nil
}

func recoveryHex(value string, length int) bool {
	b, err := hex.DecodeString(value)
	return err == nil && len(b) == length && hex.EncodeToString(b) == value
}

// PublishRecoveryIntent links the fixed role on a state root already admitted
// and locked by the stopped RC0 recovery authority.
func PublishRecoveryIntent(ctx context.Context, root *os.File, data []byte) error {
	if ctx == nil || root == nil || len(data) == 0 || len(data) > MaxRecoveryIntentBytes {
		return ErrInvalid
	}
	return publishRecoveryFile(ctx, root, RecoveryIntentRole, data)
}

const RecoveryRetryRole = "nfs-recovery-retry.json"
const MaxRecoveryRetryBytes = MaxRecoveryIntentBytes + 1024

// PublishRecoveryRetry records a confirmed successor plan under the stopped
// state lock without moving the monitors or the earlier delivery journal.
func PublishRecoveryRetry(ctx context.Context, root *os.File, data []byte) error {
	if ctx == nil || root == nil || len(data) == 0 || len(data) > MaxRecoveryRetryBytes {
		return ErrInvalid
	}
	return publishRecoveryFile(ctx, root, RecoveryRetryRole, data)
}

const RecoveryPromotionRole = "promotion.json"
const MaxRecoveryPromotionBytes = 1024

// PublishRecoveryPromotion retains the stopped owner's publication decision
// in the private recovery workspace before the monitor roles can move.
func PublishRecoveryPromotion(ctx context.Context, workspace *os.File, data []byte) error {
	if ctx == nil || workspace == nil || len(data) == 0 || len(data) > MaxRecoveryPromotionBytes {
		return ErrInvalid
	}
	return publishRecoveryFile(ctx, workspace, RecoveryPromotionRole, data)
}

// PublishRecoveryCounter initializes the fixed role on a fresh, admitted
// monitor layout. The original stopped monitor is held elsewhere.
func PublishRecoveryCounter(ctx context.Context, directory *os.File, counter uint32) error {
	if ctx == nil || directory == nil || counter&1 == 0 || counter > 0x7ffffffd {
		return ErrInvalid
	}
	var data [4]byte
	binary.NativeEndian.PutUint32(data[:], counter)
	return publishRecoveryFile(ctx, directory, "state", data[:])
}

// PublishRecoveryPeer installs one validated record in a stopped, admitted
// monitor layout. The caller supplies the qualified monitor UID and GID.
func PublishRecoveryPeer(ctx context.Context, directory *os.File, peer RecoveryIntentPeer, owner uint32) error {
	if ctx == nil || directory == nil || owner == 0 || !peer.Address.Is4() || !peer.Address.IsGlobalUnicast() ||
		len(peer.Record) == 0 || len(peer.Record) > MaxRecoveryRecordBytes {
		return ErrInvalid
	}
	return publishRecoveryFileOwned(ctx, directory, peer.Address.String(), peer.Record, owner)
}

// The unnamed file is discarded if interrupted before publication. Once
// linked, settle the parent even if cancellation arrives after the link.
func publishRecoveryFile(ctx context.Context, root *os.File, name string, data []byte) error {
	return publishRecoveryFileOwned(ctx, root, name, data, 0)
}

func publishRecoveryFileOwned(ctx context.Context, root *os.File, name string, data []byte, owner uint32) (result error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	parent := int(root.Fd())
	fd, err := unix.Openat(parent, ".", unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "rc0-nfs-recovery-file")
	defer func() { result = errors.Join(result, file.Close()) }()
	if owner != 0 {
		if err := unix.Fchown(fd, int(owner), int(owner)); err != nil {
			return err
		}
	}
	if err := unix.Fchmod(fd, 0600); err != nil {
		return err
	}
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Mode != unix.S_IFREG|0600 || info.Uid != owner || info.Gid != owner ||
		info.Nlink != 0 || info.Size != 0 {
		return ErrReviewRequired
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
	linkErr := unix.Linkat(fd, "", parent, name, unix.AT_EMPTY_PATH)
	if errors.Is(linkErr, unix.ENOENT) {
		// Linux requires CAP_DAC_READ_SEARCH for AT_EMPTY_PATH. Use only our
		// original descriptor through verified procfs when that path is refused.
		var proc unix.Statfs_t
		if unix.Statfs("/proc/self/fd", &proc) != nil || proc.Type != unix.PROC_SUPER_MAGIC {
			return ErrReviewRequired
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		source := "/proc/self/fd/" + strconv.Itoa(fd)
		linkErr = unix.Linkat(unix.AT_FDCWD, source, parent, name, unix.AT_SYMLINK_FOLLOW)
	}
	if linkErr != nil {
		return linkErr
	}
	return unix.Fsync(parent)
}
