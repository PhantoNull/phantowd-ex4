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
	"strconv"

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
	receipt, err := approvedNASReceipt(installation, approved, w.files)
	if err != nil {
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

// RetainNASReceiptStage preserves an interrupted receipt write once the exact
// approved policy is already current. The caller excludes consumers and locks
// the trusted parent. A subsequent confirmation publishes the receipt.
func RetainNASReceiptStage(ctx context.Context, directory, parent *os.File, installation string,
	approved []byte, proof unix.Stat_t) error {
	return retainNASWriteStage(ctx, directory, parent, installation, approved, proof, nasReceiptStage)
}

// RetainNASBaseStage preserves the interrupted first write of a new
// transaction while the previous policy and its evidence remain complete.
func RetainNASBaseStage(ctx context.Context, directory, parent *os.File, installation string,
	approved []byte, proof unix.Stat_t) error {
	return retainNASWriteStage(ctx, directory, parent, installation, approved, proof, nasBaseStage)
}

type nasWriteStage string

const (
	nasBaseStage    nasWriteStage = "base"
	nasReceiptStage nasWriteStage = "receipt"
)

func retainNASWriteStage(ctx context.Context, directory, parent *os.File, installation string,
	approved []byte, proof unix.Stat_t, step nasWriteStage) (result error) {
	if ctx == nil || naspolicyevidence.Inspect(installation, approved, nil, nil, true) != naspolicyevidence.NoRecordedOperation {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, stamp, err := lockPublicationDirectory(directory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	destination, err := openNASPublicationRetentionParent(parent, stamp)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, destination.Close()) }()
	fd, parentFD := int(root.Fd()), int(destination.Fd())
	set, err := collectNASEvidenceSet(ctx, root, stamp, installation)
	if err != nil || !bytes.Equal(set.files["nas-services.json"].data, approved) {
		return ErrReview
	}
	for _, file := range set.files {
		if sameNASProofFile(file.stat, proof) {
			return ErrReview
		}
	}
	kind, revision := nasEvidenceKind(installation, set.files)
	expected, err := expectedNASWriteStage(step, kind, installation, approved, set)
	if err != nil {
		return ErrReview
	}
	codec := nasEvidenceCodec()
	retained := ".nas-policy-retained-" + string(step) + "-stage-" + strconv.FormatUint(revision, 10)
	if step == nasBaseStage {
		retained, err = selectNASBaseStageRetention(ctx, parentFD, retained, stamp, proof, expected, set.observation.Pending)
		if err != nil {
			return err
		}
	}
	stage, err := openPublicationEvidence(fd, parentFD, codec.PendingName, retained, stamp, len(expected))
	if err != nil {
		return err
	}
	if stage == nil {
		return ErrReview
	}
	defer func() { result = errors.Join(result, stage.file.Close()) }()
	if sameNASProofFile(stage.stamp, proof) || stage.inSource != set.observation.Pending ||
		(stage.inSource && stage.stamp != set.files[codec.PendingName].stat) {
		return ErrReview
	}
	staged, err := readRetainedNASPublicationRole(ctx, fd, parentFD, stage, len(expected))
	if err != nil || !bytes.HasPrefix(expected, staged) {
		return ErrReview
	}
	delete(set.files, codec.PendingName)
	if err := syncNASPublicationFiles(ctx, fd, set.files); err != nil {
		return err
	}
	if err := stage.retain(ctx, root, destination); err != nil {
		return err
	}
	roles := make([]string, 0, len(set.files))
	for role, expected := range set.files {
		if !publicationRoleMatches(fd, role, expected.stat) {
			return ErrReview
		}
		roles = append(roles, role)
	}
	store := Store[naspolicy.Config]{dir: fd, noAtime: true, codec: codec}
	return store.checkDirectoryEntries(roles...)
}

// A before-base interruption leaves the current journal complete, so multiple
// distinct save attempts can fail at the same revision. The first retention
// name is kept for compatibility. A repeat with no source resyncs the last
// retained stage, including when a prior rename returned an uncertain result.
func selectNASBaseStageRetention(ctx context.Context, parentFD int, name string, root, proof unix.Stat_t,
	expected []byte, pending bool) (string, error) {
	const maxAttempts = 32
	var latest, available string
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		slot := name
		if attempt != 1 {
			slot += "-" + strconv.Itoa(attempt)
		}
		var saved unix.Stat_t
		err := unix.Fstatat(parentFD, slot, &saved, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
		if errors.Is(err, unix.ENOENT) {
			if available == "" {
				available = slot
			}
			continue
		}
		if err != nil || available != "" || saved.Mode != unix.S_IFREG|0600 || saved.Dev != root.Dev ||
			saved.Uid != root.Uid || saved.Gid != root.Gid || saved.Nlink != 1 || sameNASProofFile(saved, proof) {
			return "", ErrReview
		}
		data, err := readNASEvidenceRole(ctx, parentFD, slot, len(expected), saved)
		if err != nil || !bytes.HasPrefix(expected, data) {
			return "", ErrReview
		}
		latest = slot
	}
	selected := latest
	if pending {
		selected = available
	}
	if selected == "" {
		return "", ErrReview
	}
	return selected, nil
}

func expectedNASWriteStage(step nasWriteStage, kind naspolicyevidence.Kind, installation string,
	approved []byte, set nasEvidenceSet) ([]byte, error) {
	if kind == naspolicyevidence.NoRecordedOperation && step == nasBaseStage {
		// First commit, before even publishing the base. Admit only the
		// two provisioned roles and an optional shared stage.
		if _, strayBase := set.files[".nas-services.base"]; strayBase {
			return nil, ErrReview
		}
		return approved, nil
	}
	if kind != naspolicyevidence.MatchingLocalRecords &&
		(kind != naspolicyevidence.UnconfirmedPublication || step != nasReceiptStage) {
		return nil, ErrReview
	}
	receipt, err := approvedNASReceipt(installation, approved, set.files)
	if err != nil {
		return nil, err
	}
	if kind == naspolicyevidence.MatchingLocalRecords {
		if !bytes.Equal(receipt, set.files[".nas-services.receipt"].data) {
			return nil, ErrReview
		}
		if step == nasBaseStage {
			return approved, nil // The previous operation is complete.
		}
		if set.observation.Pending {
			return nil, ErrReview // Only resync a retained receipt in this state.
		}
	}
	return receipt, nil
}

func approvedNASReceipt(installation string, approved []byte, files map[string]nasEvidenceFile) ([]byte, error) {
	var prior struct {
		OperationID string `json:"operation_id"`
	}
	if json.Unmarshal(files[".nas-services.intent"].data, &prior) != nil {
		return nil, ErrReview
	}
	intent, receipt, err := naspolicyevidence.EncodeOperation(installation, prior.OperationID, files[".nas-services.base"].data, approved)
	if err != nil || !bytes.Equal(intent, files[".nas-services.intent"].data) {
		return nil, ErrReview
	}
	return receipt, nil
}

func (w *nasWriter) syncPublication(ctx context.Context) error {
	if err := syncNASPublicationFiles(ctx, int(w.retention.root.Fd()), w.files); err != nil {
		return err
	}
	_, err := w.refresh(ctx, w.files, "")
	return err
}

func syncNASPublicationFiles(ctx context.Context, fd int, files map[string]nasEvidenceFile) error {
	store := Store[naspolicy.Config]{dir: fd, noAtime: true, codec: nasEvidenceCodec()}
	for role, expected := range files {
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
	return nil
}
