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

// ReconcilePublishedIntent completes an interrupted transaction only when
// the current file already contains the caller's independently approved
// document. It never uses the pending file or writes a replacement record.
// The caller must fence its own readers and verify the external authority for
// expected before entering this operation.
func ReconcilePublishedIntent[T any](ctx context.Context, directory *os.File, codec Codec[T], expected T) (result error) {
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
	store := Store[T]{dir: fd, noAtime: true, codec: codec}
	roles := []string{codec.CurrentName}
	err = unix.Fstatat(fd, codec.IntentName, &intent, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT)
	hasIntent := err == nil
	if hasIntent {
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
	file, current, err := store.openApprovedPublication(approved)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	if err := errors.Join(file.Sync(), root.Sync()); err != nil {
		return ErrIO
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
	if unix.Fstat(int(file.Fd()), &stamp) != nil || stamp.Size != int64(len(approved)) {
		return nil, stamp, errors.Join(ErrReview, file.Close())
	}
	observed, err := io.ReadAll(io.LimitReader(file, int64(len(approved))+1))
	defer clear(observed)
	if err != nil || !bytes.Equal(observed, approved) ||
		!publicationRoleMatches(s.dir, s.codec.CurrentName, stamp) {
		return nil, stamp, errors.Join(ErrReview, file.Close())
	}
	return file, stamp, nil
}

func publicationRoleMatches(fd int, name string, expected unix.Stat_t) bool {
	var observed unix.Stat_t
	return unix.Fstatat(fd, name, &observed, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) == nil && observed == expected
}
