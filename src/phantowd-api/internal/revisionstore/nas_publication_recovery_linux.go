// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package revisionstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
	"golang.org/x/sys/unix"
)

// ConfirmNASPublication records a receipt for an already published policy.
// The caller must fence consumers and independently approve the exact current
// bytes. No policy, intent, base or surviving pending record is replaced.
func ConfirmNASPublication(ctx context.Context, directory *os.File, installation string, approved []byte) (result error) {
	backend := systemNASWriterBackend()
	if !validNASWriterInput(installation, approved, backend) {
		return ErrInvalid
	}
	root, err := openBootstrapAuthority(ctx, nasEvidenceCodec(), func() (int, error) {
		return borrowDirectoryDescription(directory, unix.O_NOATIME)
	})
	if root != nil {
		defer func() { result = errors.Join(result, root.Close()) }()
	}
	if err != nil {
		return err
	}
	w := &nasWriter{retention: root, installation: installation, backend: backend, stamp: root.initial}
	root.mu.Lock()
	defer root.mu.Unlock()
	kind, err := w.refresh(ctx, nil, "")
	if err != nil || !bytes.Equal(approved, w.files["nas-services.json"].data) {
		return ErrReview
	}
	switch kind {
	case naspolicyevidence.UnconfirmedPublication:
		if len(w.files) != 4 {
			return ErrReview
		}
	case naspolicyevidence.MatchingLocalRecords:
		if len(w.files) != 5 {
			return ErrReview
		}
	default:
		return ErrReview
	}
	var prior struct {
		OperationID string `json:"operation_id"`
	}
	if json.Unmarshal(w.files[".nas-services.intent"].data, &prior) != nil {
		return ErrReview
	}
	intent, receipt, err := naspolicyevidence.EncodeOperation(installation, prior.OperationID,
		w.files[".nas-services.base"].data, approved)
	if err != nil || !bytes.Equal(intent, w.files[".nas-services.intent"].data) {
		return ErrReview
	}
	const receiptRole = ".nas-services.receipt"
	if kind == naspolicyevidence.MatchingLocalRecords && !bytes.Equal(receipt, w.files[receiptRole].data) {
		return ErrReview
	}
	if err := w.syncPublication(ctx); err != nil {
		return err
	}
	if kind == naspolicyevidence.MatchingLocalRecords {
		return nil
	}
	ops := backend.io
	ops.rename = func(oldDir int, oldName string, newDir int, newName string) error {
		return unix.Renameat2(oldDir, oldName, newDir, newName, unix.RENAME_NOREPLACE)
	}
	if stageNASEvidenceRole(ctx, root.root, receiptRole, receipt, ops) != nil ||
		!consumeNASWriterEvents(root.watch, root.descriptor, receiptRole, false) {
		return ErrReview
	}
	expected := w.files
	expected[receiptRole] = nasEvidenceFile{data: receipt}
	if kind, err := w.refresh(ctx, expected, receiptRole); err != nil || kind != naspolicyevidence.MatchingLocalRecords {
		return ErrReview
	}
	return nil
}

func (w *nasWriter) syncPublication(ctx context.Context) error {
	fd := int(w.retention.root.Fd())
	store := Store[naspolicy.Config]{dir: fd, noAtime: true, codec: nasEvidenceCodec()}
	for role, expected := range w.files {
		if err := ctx.Err(); err != nil {
			return err
		}
		store.codec.CurrentName = role
		file, err := store.openCurrent()
		if err != nil {
			return ErrReview
		}
		var actual unix.Stat_t
		if unix.Fstat(int(file.Fd()), &actual) != nil || policyStamp(actual) != policyStamp(expected.stat) {
			return errors.Join(ErrReview, file.Close())
		}
		if errors.Join(file.Sync(), file.Close()) != nil {
			return ErrReview
		}
	}
	if unix.Fsync(fd) != nil {
		return ErrReview
	}
	_, err := w.refresh(ctx, w.files, "")
	return err
}
