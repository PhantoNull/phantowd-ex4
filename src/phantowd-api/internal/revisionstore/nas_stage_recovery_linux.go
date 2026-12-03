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

// RetainUnpublishedNASPolicy preserves a before-rename transaction beside
// the journal. The caller excludes consumers and locks the trusted parent.
// The current policy must match an independent approval and the intent's base.
func RetainUnpublishedNASPolicy(ctx context.Context, directory, parent *os.File, installation string,
	approved []byte, proof unix.Stat_t) (result error) {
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
	suffix := "-" + strconv.FormatUint(set.observation.CurrentRevision, 10)
	// Retire the barrier (intent) last. Earlier interrupted moves can be
	// completed by reopening the same evidence in its retained role.
	evidence := make([]*publicationEvidence, 0, 3)
	for _, spec := range []struct {
		name, label string
		limit       int
	}{
		{".nas-services.pending", "stage", naspolicy.MaxInputBytes},
		{".nas-services.base", "base", naspolicy.MaxInputBytes},
		{".nas-services.intent", "intent", naspolicyevidence.MaxRecordBytes},
	} {
		retained := ".nas-policy-retained-" + spec.label + suffix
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
	stage, base, intent := evidence[0], evidence[1], evidence[2]
	if base == nil || intent == nil || (!intent.inSource && (base.inSource || stage != nil && stage.inSource)) ||
		(stage != nil && stage.inSource && !base.inSource) || store.checkDirectoryEntries(roles...) != nil {
		return ErrReview
	}
	baseBytes, err := readRetainedNASPublicationRole(ctx, fd, parentFD, base, naspolicy.MaxInputBytes)
	if err != nil || !bytes.Equal(baseBytes, approved) {
		return ErrReview
	}
	intentBytes, err := readRetainedNASPublicationRole(ctx, fd, parentFD, intent, naspolicyevidence.MaxRecordBytes)
	if err != nil || naspolicyevidence.Inspect(installation, approved, intentBytes, nil, true) != naspolicyevidence.UnconfirmedBase {
		return ErrReview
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
