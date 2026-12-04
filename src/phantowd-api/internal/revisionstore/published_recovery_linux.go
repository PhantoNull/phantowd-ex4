// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package revisionstore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// PublicationReview reports the private directory's observed roles without
// granting authority to complete a publication or preserve a stage.
type PublicationReview struct {
	CurrentRevision uint64
	StagePresent    bool
	IntentPresent   bool
}

func ReviewPublication[T any](ctx context.Context, directory *os.File, codec Codec[T]) (_ PublicationReview, result error) {
	if ctx == nil || !codec.valid() || codec.IntentName == "" {
		return PublicationReview{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return PublicationReview{}, err
	}
	root, before, err := lockPublicationDirectory(directory)
	if err != nil {
		return PublicationReview{}, err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	store := Store[T]{dir: int(root.Fd()), noAtime: true, codec: codec}
	roles := map[string]unix.Stat_t{}
	for _, name := range []string{codec.CurrentName, codec.PendingName, codec.IntentName} {
		var entry unix.Stat_t
		err := unix.Fstatat(store.dir, name, &entry, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil || entry.Mode != unix.S_IFREG|0600 || entry.Nlink != 1 ||
			entry.Dev != before.Dev || entry.Uid != before.Uid || entry.Gid != before.Gid ||
			entry.Size < 0 || entry.Size > int64(codec.MaxBytes) || name == codec.IntentName && entry.Size != 0 {
			return PublicationReview{}, ErrReview
		}
		roles[name] = entry
	}
	if err := store.checkDirectoryEntries(codec.CurrentName, codec.PendingName, codec.IntentName); err != nil {
		return PublicationReview{}, err
	}
	var review PublicationReview
	_, review.StagePresent = roles[codec.PendingName]
	_, review.IntentPresent = roles[codec.IntentName]
	if current, present := roles[codec.CurrentName]; present {
		file, err := store.openCurrent()
		if err != nil {
			return PublicationReview{}, err
		}
		var opened, read unix.Stat_t
		if unix.Fstat(int(file.Fd()), &opened) != nil || opened != current {
			return PublicationReview{}, errors.Join(ErrReview, file.Close())
		}
		value, decodeErr := codec.Decode(file)
		if unix.Fstat(int(file.Fd()), &read) != nil || read != current ||
			decodeErr != nil || codec.Validate(value) != nil || codec.Revision(value) == 0 {
			return PublicationReview{}, errors.Join(ErrReview, file.Close())
		}
		if err := file.Close(); err != nil {
			return PublicationReview{}, err
		}
		review.CurrentRevision = codec.Revision(value)
	}
	for name, entry := range roles {
		if !publicationRoleMatches(store.dir, name, entry) {
			return PublicationReview{}, ErrReview
		}
	}
	var after unix.Stat_t
	if unix.Fstat(store.dir, &after) != nil || before != after || ctx.Err() != nil {
		return PublicationReview{}, ErrReview
	}
	return review, nil
}

// ReconcilePublishedIntent completes an interrupted transaction only when
// the current file already contains the caller's independently approved
// document. It never uses the pending file or writes a replacement record.
// The caller must fence its own readers and verify the external authority for
// expected before entering this operation.
func ReconcilePublishedIntent[T any](ctx context.Context, directory *os.File, codec Codec[T], expected T) error {
	return reconcileApprovedPublication(ctx, directory, codec, expected, true, nil, nil)
}

// ReconcilePublishedIntentWithCheck rechecks external authority after the
// approved record and directory have been synced. The check runs under the
// journal lock and must not access the locked directory.
func ReconcilePublishedIntentWithCheck[T any](ctx context.Context, directory *os.File, codec Codec[T], expected T, check func() error) error {
	if check == nil {
		return ErrInvalid
	}
	return reconcileApprovedPublication(ctx, directory, codec, expected, true, check, nil)
}

// ConfirmCurrentPublication confirms and syncs an exact approved document in
// a directory whose publication has already finished.
func ConfirmCurrentPublication[T any](ctx context.Context, directory *os.File, codec Codec[T], expected T) error {
	return reconcileApprovedPublication(ctx, directory, codec, expected, false, nil, nil)
}

// RecoverPublishedIntent replaces an interrupted approved publication with
// a verified outcome at the same revision. The caller derives the recovery
// outcome from its independent copy of the interrupted record. A repeat can
// confirm that outcome after its rename. A current record with no active
// intent is only checked and synced.
func RecoverPublishedIntent[T any](ctx context.Context, directory *os.File, codec Codec[T], expected, recovery T) error {
	if !codec.valid() || codec.Revision(recovery) != codec.Revision(expected) {
		return ErrInvalid
	}
	replacement, err := prepareApprovedPublication(ctx, codec, recovery)
	defer clear(replacement)
	if err != nil {
		return err
	}
	return reconcileApprovedPublication(ctx, directory, codec, expected, true, nil, &publicationRecovery{data: replacement})
}

// RestorePreviousPublication restores the exact predecessor of an attempted
// update that is still fenced by its publication intent. Once the intent has
// retired, only an exact already restored predecessor is accepted on retry.
func RestorePreviousPublication[T any](ctx context.Context, directory *os.File, codec Codec[T], attempted, previous T) error {
	if !codec.valid() || codec.ValidateTransition == nil || codec.Revision(attempted) <= 1 ||
		codec.Revision(previous) != codec.Revision(attempted)-1 || codec.ValidateTransition(previous, attempted) != nil {
		return ErrInvalid
	}
	data, err := prepareApprovedPublication(ctx, codec, previous)
	defer clear(data)
	if err != nil {
		return err
	}
	return reconcileApprovedPublication(ctx, directory, codec, attempted, true, nil, &publicationRecovery{
		data: data, previousRevision: true,
	})
}

type publicationRecovery struct {
	data             []byte
	previousRevision bool
}

func reconcileApprovedPublication[T any](ctx context.Context, directory *os.File, codec Codec[T], expected T,
	allowIntent bool, check func() error, replacement *publicationRecovery) (result error) {
	approved, err := prepareApprovedPublication(ctx, codec, expected)
	defer clear(approved)
	if err != nil {
		return err
	}
	root, dirStamp, err := lockPublicationDirectory(directory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	fd := int(root.Fd())
	var intent unix.Stat_t
	store := Store[T]{dir: fd, noAtime: true, io: systemOps(), codec: codec}
	roles := []string{codec.CurrentName}
	err = unix.Fstatat(fd, codec.IntentName, &intent, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
	hasIntent := err == nil
	if hasIntent {
		if !allowIntent {
			return ErrReview
		}
		if intent.Mode != unix.S_IFREG|0600 || intent.Size != 0 || intent.Nlink != 1 ||
			intent.Uid != dirStamp.Uid || intent.Gid != dirStamp.Gid || intent.Dev != dirStamp.Dev {
			return ErrUnsafe
		}
		roles = append(roles, codec.IntentName)
	} else if !errors.Is(err, unix.ENOENT) {
		return ErrIO
	}
	if err := store.checkDirectoryEntries(roles...); err != nil {
		return err
	}
	want := approved
	if replacement != nil && replacement.previousRevision && !hasIntent {
		want = replacement.data
	}
	file, current, err := store.openApprovedPublication(want)
	replace := hasIntent && replacement != nil
	if err != nil && replacement != nil && (hasIntent || !replacement.previousRevision) {
		file, current, err = store.openApprovedPublication(replacement.data)
		replace = false
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := errors.Join(file.Sync(), root.Sync()); err != nil {
		return ErrIO
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	var after unix.Stat_t
	if unix.Fstat(fd, &after) != nil || after != dirStamp ||
		!publicationRoleMatches(fd, codec.CurrentName, current) ||
		(hasIntent && !publicationRoleMatches(fd, codec.IntentName, intent)) {
		return ErrReview
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if replace {
		if err := store.writeStage(replacement.data); err != nil {
			return err
		}
		if ctx.Err() != nil || !publicationRoleMatches(fd, codec.CurrentName, current) ||
			!publicationRoleMatches(fd, codec.IntentName, intent) ||
			store.checkDirectoryEntries(codec.CurrentName, codec.PendingName, codec.IntentName) != nil {
			return ErrReview
		}
		if err := store.replaceStaged(false); err != nil {
			return err
		}
		published, stamp, err := store.openApprovedPublication(replacement.data)
		if err != nil {
			return err
		}
		current = stamp
		if err := published.Close(); err != nil {
			return err
		}
		if !publicationRoleMatches(fd, codec.CurrentName, current) ||
			!publicationRoleMatches(fd, codec.IntentName, intent) || ctx.Err() != nil {
			return ErrReview
		}
	}
	if hasIntent {
		// Commit already replaced the current name. Its contents and directory
		// entry are durable before the empty replay barrier can be removed.
		if unix.Unlinkat(fd, codec.IntentName, 0) != nil || root.Sync() != nil {
			return ErrUncertain
		}
	}
	if !publicationRoleMatches(fd, codec.CurrentName, current) ||
		store.checkDirectoryEntries(codec.CurrentName) != nil {
		return ErrReview
	}
	return nil
}

func prepareApprovedPublication[T any](ctx context.Context, codec Codec[T], expected T) ([]byte, error) {
	if ctx == nil || !codec.valid() || codec.IntentName == "" || codec.Validate(expected) != nil || codec.Revision(expected) == 0 {
		return nil, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	approved, err := json.Marshal(expected)
	if err != nil || len(approved) > codec.MaxBytes {
		clear(approved)
		return nil, ErrInvalid
	}
	return approved, nil
}

func lockPublicationDirectory(directory *os.File) (*os.File, unix.Stat_t, error) {
	var stamp unix.Stat_t
	fd, err := borrowDirectoryDescription(directory, unix.O_NOATIME)
	if err != nil {
		return nil, stamp, err
	}
	root := os.NewFile(uintptr(fd), "publication-recovery-directory")
	if unix.Fstat(fd, &stamp) != nil || stamp.Mode != unix.S_IFDIR|0700 || stamp.Uid != uint32(os.Geteuid()) {
		return nil, stamp, errors.Join(ErrUnsafe, root.Close())
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		failure := ErrIO
		if errors.Is(err, unix.EWOULDBLOCK) {
			failure = ErrBusy
		}
		return nil, stamp, errors.Join(failure, root.Close())
	}
	return root, stamp, nil
}

func (s *Store[T]) openApprovedPublication(approved []byte) (*os.File, unix.Stat_t, error) {
	var stamp unix.Stat_t
	file, err := s.openCurrent()
	if err != nil {
		return nil, stamp, err
	}
	if unix.Fstat(int(file.Fd()), &stamp) != nil || !readApprovedPublication(file, stamp, approved) ||
		!publicationRoleMatches(s.dir, s.codec.CurrentName, stamp) {
		return nil, stamp, errors.Join(ErrReview, file.Close())
	}
	return file, stamp, nil
}

func readApprovedPublication(file *os.File, stamp unix.Stat_t, approved []byte) bool {
	if stamp.Size != int64(len(approved)) {
		return false
	}
	observed, err := io.ReadAll(io.LimitReader(file, int64(len(approved))+1))
	defer clear(observed)
	return err == nil && bytes.Equal(observed, approved)
}

func publicationRoleMatches(fd int, name string, expected unix.Stat_t) bool {
	var observed unix.Stat_t
	return unix.Fstatat(fd, name, &observed, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) == nil && observed == expected
}
