// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package revisionstore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
	"golang.org/x/sys/unix"
)

const maxNASRetentionAttempts = 32

// RetainUnpublishedNASPolicy preserves a before-rename transaction beside
// the journal. The caller excludes consumers and locks the trusted parent.
// The current policy and the transaction's base must match an independent
// approval. A prior receipt can outlive publication of the new intent.
func RetainUnpublishedNASPolicy(ctx context.Context, directory, parent *os.File, installation string,
	approved []byte, proof unix.Stat_t) error {
	return RetainUnpublishedNASPolicyAtAttempt(ctx, directory, parent, installation, approved, proof, 1)
}

// RetainUnpublishedNASPolicyAtAttempt preserves a distinct interruption at
// the same approved revision. Resume a partial move with the same attempt.
func RetainUnpublishedNASPolicyAtAttempt(ctx context.Context, directory, parent *os.File, installation string,
	approved []byte, proof unix.Stat_t, attempt uint64) (result error) {
	if ctx == nil || attempt < 1 || attempt > maxNASRetentionAttempts ||
		naspolicyevidence.Inspect(installation, approved, nil, nil, true) != naspolicyevidence.NoRecordedOperation {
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
	current := set.files["nas-services.json"]
	if err != nil || !bytes.Equal(current.data, approved) || sameNASProofFile(current.stat, proof) {
		return ErrReview
	}
	store := Store[naspolicy.Config]{dir: fd, noAtime: true, codec: nasEvidenceCodec()}
	currentFile, currentStamp, err := store.openApprovedPublication(approved)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, currentFile.Close()) }()
	if currentStamp != current.stat {
		return ErrReview
	}
	header := set.files["nas-evidence.json"].stat
	roles := []string{"nas-services.json", "nas-evidence.json"}
	revision := set.observation.CurrentRevision
	for prior := uint64(1); prior < attempt; prior++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := ".nas-policy-retained-base" + nasUnpublishedRetentionSuffix(revision, prior)
		var saved unix.Stat_t
		if unix.Fstatat(parentFD, name, &saved, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil ||
			saved.Mode != unix.S_IFREG|0600 || saved.Dev != stamp.Dev || saved.Uid != stamp.Uid ||
			saved.Gid != stamp.Gid || saved.Nlink != 1 || sameNASProofFile(saved, proof) {
			return ErrReview
		}
		data, err := readNASEvidenceRole(ctx, parentFD, name, naspolicy.MaxInputBytes, saved)
		if err != nil || !bytes.Equal(data, approved) {
			return ErrReview
		}
	}
	suffix := nasUnpublishedRetentionSuffix(revision, attempt)
	// Retire the final publication barrier last. A retry can reopen a prefix
	// of the original evidence under the retained names.
	evidence := make([]*publicationEvidence, 0, 4)
	for _, spec := range []struct {
		name, label string
		limit       int
	}{
		{".nas-services.pending", "stage", naspolicy.MaxInputBytes},
		{".nas-services.base", "base", naspolicy.MaxInputBytes},
		{".nas-services.intent", "intent", naspolicyevidence.MaxRecordBytes},
		{".nas-services.receipt", "receipt", naspolicyevidence.MaxRecordBytes},
	} {
		retained := ".nas-policy-retained-" + spec.label + suffix
		if attempt < maxNASRetentionAttempts {
			// A later set can own a prefix of the active transaction.
			// Reopening an earlier set must never combine the two.
			next := ".nas-policy-retained-" + spec.label + nasUnpublishedRetentionSuffix(revision, attempt+1)
			var saved unix.Stat_t
			if err := unix.Fstatat(parentFD, next, &saved, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT); !errors.Is(err, unix.ENOENT) {
				return ErrReview
			}
		}
		entry, err := openPublicationEvidence(fd, parentFD, spec.name, retained, stamp, spec.limit)
		if err != nil {
			return err
		}
		if entry != nil {
			defer func() { result = errors.Join(result, entry.file.Close()) }()
			if sameNASProofFile(entry.stamp, proof) {
				return ErrReview
			}
			if entry.inSource {
				roles = append(roles, spec.name)
				if entry.stamp != set.files[spec.name].stat {
					return ErrReview
				}
			}
		}
		evidence = append(evidence, entry)
	}
	stage, base, intent, receipt := evidence[0], evidence[1], evidence[2], evidence[3]
	if base == nil || (receipt != nil && intent == nil) || store.checkDirectoryEntries(roles...) != nil {
		return ErrReview
	}
	sourceSeen := false
	for _, role := range evidence {
		if role != nil {
			if sourceSeen && !role.inSource {
				return ErrReview
			}
			sourceSeen = role.inSource
		}
	}
	if stage != nil && (intent == nil || receipt != nil) && stage.stamp.Size > naspolicyevidence.MaxRecordBytes {
		return ErrReview // This stage can only be the new intent.
	}
	baseBytes, err := readRetainedNASPublicationRole(ctx, fd, parentFD, base, naspolicy.MaxInputBytes)
	if err != nil || !bytes.Equal(baseBytes, approved) {
		return ErrReview
	}
	if intent != nil {
		intentBytes, err := readRetainedNASPublicationRole(ctx, fd, parentFD, intent, naspolicyevidence.MaxRecordBytes)
		if err != nil {
			return ErrReview
		}
		var receiptBytes []byte
		want := naspolicyevidence.UnconfirmedBase
		if receipt != nil {
			receiptBytes, err = readRetainedNASPublicationRole(ctx, fd, parentFD, receipt, naspolicyevidence.MaxRecordBytes)
			if err != nil {
				return ErrReview
			}
			want = naspolicyevidence.MatchingLocalRecords
		}
		kind := naspolicyevidence.Inspect(installation, approved, intentBytes, receiptBytes, true)
		// The writer retires the previous receipt before staging the new
		// policy. A pending file is foreign to that publication boundary.
		if kind != want && !(kind == naspolicyevidence.UnconfirmedBaseWithPreviousReceipt && stage == nil) {
			return ErrReview
		}
	}
	if currentFile.Sync() != nil || root.Sync() != nil {
		return ErrIO
	}
	for _, role := range evidence {
		if role != nil {
			if !publicationRoleMatches(fd, store.codec.CurrentName, currentStamp) || !publicationRoleMatches(fd, "nas-evidence.json", header) {
				return ErrReview
			}
			if err := role.retain(ctx, root, destination); err != nil {
				return err
			}
		}
	}
	if !publicationRoleMatches(fd, store.codec.CurrentName, currentStamp) || !publicationRoleMatches(fd, "nas-evidence.json", header) ||
		store.checkDirectoryEntries("nas-services.json", "nas-evidence.json") != nil {
		return ErrReview
	}
	for _, role := range evidence {
		if role != nil && !publicationRoleMatches(parentFD, role.retained, role.stamp) {
			return ErrReview
		}
	}
	return nil
}

func nasUnpublishedRetentionSuffix(revision, attempt uint64) string {
	suffix := "-" + strconv.FormatUint(revision, 10)
	if attempt > 1 {
		suffix += "-" + strconv.FormatUint(attempt, 10)
	}
	return suffix
}

func openNASPublicationRetentionParent(parent *os.File, journal unix.Stat_t) (*os.File, error) {
	fd, err := borrowDirectoryDescription(parent, unix.O_NOATIME)
	if err != nil {
		return nil, err
	}
	destination := os.NewFile(uintptr(fd), "nas-publication-evidence-parent")
	var observed unix.Stat_t
	if unix.Fstat(fd, &observed) != nil || observed.Mode != unix.S_IFDIR|0700 ||
		observed.Dev != journal.Dev || observed.Ino == journal.Ino || observed.Uid != journal.Uid || observed.Gid != journal.Gid {
		return nil, errors.Join(ErrUnsafe, destination.Close())
	}
	return destination, nil
}

func readRetainedNASPublicationRole(ctx context.Context, fd, parentFD int, role *publicationEvidence, limit int) ([]byte, error) {
	if role.inSource {
		return readNASEvidenceRole(ctx, fd, role.source, limit, role.stamp)
	}
	return readNASEvidenceRole(ctx, parentFD, role.retained, limit, role.stamp)
}

func sameNASProofFile(info, proof unix.Stat_t) bool {
	return info.Dev == proof.Dev && info.Ino == proof.Ino
}
