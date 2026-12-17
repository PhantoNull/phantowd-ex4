// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package revisionstore

import (
	"context"
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// ResumeUnpublishedIntent publishes only the already staged, independently
// approved successor of the approved base. The durable intent remains in
// place for a separate confirmation. A repeat can verify the exact published
// successor while the same intent still fences it.
func ResumeUnpublishedIntent[T any](ctx context.Context, directory *os.File, codec Codec[T],
	base, next T, baseProof, nextProof unix.Stat_t) (result error) {
	baseBytes, err := prepareApprovedPublication(ctx, codec, base)
	defer clear(baseBytes)
	if err != nil {
		return err
	}
	nextBytes, err := prepareApprovedPublication(ctx, codec, next)
	defer clear(nextBytes)
	if err != nil {
		return err
	}
	nextRevision := codec.Revision(next)
	if nextRevision <= 1 || codec.Revision(base) != nextRevision-1 || codec.ValidateTransition == nil ||
		codec.ValidateTransition(base, next) != nil || baseProof.Ino == 0 || nextProof.Ino == 0 ||
		samePublicationInode(baseProof, nextProof) {
		return ErrInvalid
	}
	root, directoryStamp, err := lockPublicationDirectory(directory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	fd := int(root.Fd())
	store := Store[T]{dir: fd, noAtime: true, io: systemOps(), codec: codec}
	intent, err := openPublicationEvidence(fd, fd, codec.IntentName, "", directoryStamp, 0)
	if err != nil || intent == nil {
		return errors.Join(ErrReview, err)
	}
	defer func() { result = errors.Join(result, intent.file.Close()) }()

	stage, err := openPublicationEvidence(fd, fd, codec.PendingName, "", directoryStamp, codec.MaxBytes)
	if err != nil {
		return err
	}
	roles := []string{codec.CurrentName, codec.IntentName}
	want := nextBytes
	if stage != nil {
		defer func() { result = errors.Join(result, stage.file.Close()) }()
		if !readApprovedPublication(stage.file, stage.stamp, nextBytes) ||
			samePublicationInode(stage.stamp, baseProof) || samePublicationInode(stage.stamp, nextProof) {
			return ErrReview
		}
		roles = append(roles, codec.PendingName)
		want = baseBytes
	}
	if err := store.checkDirectoryEntries(roles...); err != nil {
		return err
	}
	current, stamp, err := store.openApprovedPublication(want)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, current.Close()) }()
	if samePublicationInode(stamp, baseProof) || samePublicationInode(stamp, nextProof) {
		return ErrReview
	}
	if err := errors.Join(current.Sync(), intent.file.Sync()); err != nil {
		return ErrIO
	}
	if stage != nil && stage.file.Sync() != nil {
		return ErrIO
	}
	if root.Sync() != nil {
		return ErrIO
	}
	var after unix.Stat_t
	if ctx.Err() != nil || unix.Fstat(fd, &after) != nil || after != directoryStamp ||
		!publicationRoleMatches(fd, codec.CurrentName, stamp) || !publicationRoleMatches(fd, codec.IntentName, intent.stamp) ||
		(stage != nil && !publicationRoleMatches(fd, codec.PendingName, stage.stamp)) {
		return ErrReview
	}
	if stage == nil {
		return nil
	}
	if err := store.replaceStaged(false); err != nil {
		return err
	}
	if unix.Fstat(int(stage.file.Fd()), &after) != nil {
		return ErrUncertain
	}
	original := stage.stamp
	original.Ctim = after.Ctim
	if after != original || !publicationRoleMatches(fd, codec.CurrentName, after) ||
		!publicationRoleMatches(fd, codec.IntentName, intent.stamp) ||
		store.checkDirectoryEntries(codec.CurrentName, codec.IntentName) != nil {
		return ErrUncertain
	}
	return nil
}

func samePublicationInode(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino
}
