// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package revisionstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// RetainUnpublishedStage preserves an opaque interrupted stage beside its
// registry and leaves the independently approved current record untouched.
// The caller retains the original state-root lock and selects private,
// revision-specific evidence names. A repeat can finish syncing both roles.
func RetainUnpublishedStage[T any](ctx context.Context, directory, parent *os.File, codec Codec[T],
	expected T, retainedStage, retainedIntent string) error {
	if !validRetainedPublicationName(retainedIntent) {
		return ErrInvalid
	}
	return retainUnpublishedStage(ctx, directory, parent, codec, expected, retainedStage, retainedIntent)
}

// RetainStageForPublicationReview preserves an interrupted stage and keeps
// the active intent in the journal to fence the current record.
func RetainStageForPublicationReview[T any](ctx context.Context, directory, parent *os.File, codec Codec[T],
	expected T, retainedStage string) error {
	return retainUnpublishedStage(ctx, directory, parent, codec, expected, retainedStage, "")
}

func retainUnpublishedStage[T any](ctx context.Context, directory, parent *os.File, codec Codec[T],
	expected T, retainedStage, retainedIntent string) (result error) {
	approved, err := prepareApprovedPublication(ctx, codec, expected)
	defer clear(approved)
	if err != nil {
		return err
	}
	if !validRetainedPublicationName(retainedStage) || retainedStage == retainedIntent {
		return ErrInvalid
	}
	root, directoryStamp, err := lockPublicationDirectory(directory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	parentFD, err := borrowDirectoryDescription(parent, unix.O_NOATIME)
	if err != nil {
		return err
	}
	destination := os.NewFile(uintptr(parentFD), "publication-evidence-parent")
	defer func() { result = errors.Join(result, destination.Close()) }()
	var parentStamp unix.Stat_t
	if unix.Fstat(parentFD, &parentStamp) != nil || parentStamp.Mode != unix.S_IFDIR|0700 ||
		parentStamp.Dev != directoryStamp.Dev || parentStamp.Ino == directoryStamp.Ino ||
		parentStamp.Uid != directoryStamp.Uid || parentStamp.Gid != directoryStamp.Gid {
		return ErrUnsafe
	}
	sourceFD := int(root.Fd())
	stage, err := openPublicationEvidence(sourceFD, parentFD, codec.PendingName, retainedStage, directoryStamp, codec.MaxBytes)
	if err != nil {
		return err
	}
	if stage == nil {
		return ErrReview
	}
	defer func() { result = errors.Join(result, stage.file.Close()) }()
	intent, err := openPublicationEvidence(sourceFD, parentFD, codec.IntentName, retainedIntent, directoryStamp, 0)
	if err != nil {
		return err
	}
	if intent != nil {
		defer func() { result = errors.Join(result, intent.file.Close()) }()
		if stage.inSource && !intent.inSource {
			return ErrReview
		}
	}
	keepIntent := retainedIntent == ""
	if keepIntent && (intent == nil || !intent.inSource) {
		return ErrReview
	}
	store := Store[T]{dir: sourceFD, noAtime: true, codec: codec}
	roles := []string{codec.CurrentName}
	if stage.inSource {
		roles = append(roles, codec.PendingName)
	}
	if intent != nil && intent.inSource {
		roles = append(roles, codec.IntentName)
	}
	if err := store.checkDirectoryEntries(roles...); err != nil {
		return err
	}
	current, stamp, err := store.openApprovedPublication(approved)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, current.Close()) }()
	if current.Sync() != nil {
		return ErrIO
	}
	if err := stage.retain(ctx, root, destination); err != nil {
		return err
	}
	if !publicationRoleMatches(sourceFD, codec.CurrentName, stamp) {
		return ErrReview
	}
	remaining := []string{codec.CurrentName}
	if keepIntent {
		if !publicationRoleMatches(sourceFD, codec.IntentName, intent.stamp) {
			return ErrReview
		}
		remaining = append(remaining, codec.IntentName)
	} else if intent != nil {
		if err := intent.retain(ctx, root, destination); err != nil {
			return err
		}
		if !publicationRoleMatches(parentFD, intent.retained, intent.stamp) {
			return ErrReview
		}
	}
	if !publicationRoleMatches(sourceFD, codec.CurrentName, stamp) ||
		!publicationRoleMatches(parentFD, stage.retained, stage.stamp) ||
		store.checkDirectoryEntries(remaining...) != nil {
		return ErrReview
	}
	return nil
}

func validRetainedPublicationName(name string) bool {
	return name != "" && len(name) <= 64 && name != "." && name != ".." && filepath.Base(name) == name
}

type publicationEvidence struct {
	file             *os.File
	stamp            unix.Stat_t
	source, retained string
	inSource         bool
}

func openPublicationEvidence(sourceFD, parentFD int, source, retained string, directory unix.Stat_t, maxSize int) (*publicationEvidence, error) {
	flags := unix.AT_SYMLINK_NOFOLLOW | unix.AT_NO_AUTOMOUNT
	var pending, saved unix.Stat_t
	sourceErr := unix.Fstatat(sourceFD, source, &pending, flags)
	var retainedErr error = unix.ENOENT
	if retained != "" {
		retainedErr = unix.Fstatat(parentFD, retained, &saved, flags)
	}
	var fd int
	var name string
	var stamp unix.Stat_t
	switch {
	case errors.Is(sourceErr, unix.ENOENT) && errors.Is(retainedErr, unix.ENOENT):
		return nil, nil
	case sourceErr == nil && errors.Is(retainedErr, unix.ENOENT):
		fd, name, stamp = sourceFD, source, pending
	case errors.Is(sourceErr, unix.ENOENT) && retainedErr == nil:
		fd, name, stamp = parentFD, retained, saved
	default:
		return nil, ErrReview
	}
	if stamp.Mode != unix.S_IFREG|0600 || stamp.Uid != directory.Uid || stamp.Gid != directory.Gid ||
		stamp.Dev != directory.Dev || stamp.Nlink != 1 || stamp.Size < 0 || stamp.Size > int64(maxSize) {
		return nil, ErrUnsafe
	}
	opened, err := unix.Openat2(fd, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOATIME | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrUnsafe
	}
	file := os.NewFile(uintptr(opened), "publication-evidence")
	var actual unix.Stat_t
	if unix.Fstat(opened, &actual) != nil || actual != stamp {
		return nil, errors.Join(ErrReview, file.Close())
	}
	return &publicationEvidence{file, stamp, source, retained, fd == sourceFD}, nil
}

func (e *publicationEvidence) retain(ctx context.Context, source, destination *os.File) error {
	fd, parent := int(source.Fd()), int(destination.Fd())
	if ctx.Err() != nil || e.file.Sync() != nil {
		return ErrReview
	}
	if e.inSource {
		if !publicationRoleMatches(fd, e.source, e.stamp) ||
			unix.Renameat2(fd, e.source, parent, e.retained, unix.RENAME_NOREPLACE) != nil {
			return ErrReview
		}
		var actual unix.Stat_t
		if unix.Fstat(int(e.file.Fd()), &actual) != nil {
			return ErrUncertain
		}
		original := e.stamp
		original.Ctim = actual.Ctim // Rename changes ctime while preserving the inode.
		if actual != original {
			return ErrUncertain
		}
		e.stamp = actual
	}
	var old unix.Stat_t
	if !errors.Is(unix.Fstatat(fd, e.source, &old, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT), unix.ENOENT) ||
		!publicationRoleMatches(parent, e.retained, e.stamp) {
		return ErrReview
	}
	// Make the retained name durable before syncing the source removal.
	if destination.Sync() != nil || source.Sync() != nil {
		return ErrUncertain
	}
	return nil
}
