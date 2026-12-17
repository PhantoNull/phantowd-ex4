//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package iscsicredentials

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

const (
	InitialRole  = "iscsi-credentials"
	InitialStage = ".iscsi-credentials.provisioning"
)

// ProvisionInitial publishes one credential role under the caller's admitted,
// locked RC0 state directory. The caller retains the confirmed policy and
// excludes live readers. A failed durable stage remains for review.
func ProvisionInitial(ctx context.Context, parent *os.File, policy *naspolicystore.Lease, input io.Reader) (result error) {
	fd, err := initialCredentialParent(parent)
	if err != nil {
		return err
	}
	doc, err := readInitialCredentialInput(ctx, policy, input)
	if err != nil {
		return err
	}
	for _, name := range []string{InitialStage, InitialRole} {
		if !initialCredentialRoleAbsent(fd, name) {
			return ErrReview
		}
	}
	if unix.Mkdirat(fd, InitialStage, 0700) != nil || unix.Fsync(fd) != nil {
		return ErrReview
	}
	dir, err := openInitialCredentialRole(fd, InitialStage)
	if err != nil {
		return ErrReview
	}
	defer func() {
		if dir.Close() != nil {
			result = errors.Join(result, ErrReview)
		}
	}()
	if dir.Chown(0, 0) != nil || dir.Chmod(0700) != nil {
		return ErrReview
	}
	store, err := revisionstore.OpenDirectoryWithCodec(dir, codec())
	if err != nil {
		return ErrReview
	}
	if err := errors.Join(store.CommitPristine(doc), store.Close()); err != nil {
		return ErrReview
	}
	return publishInitialCredentialRole(ctx, fd, dir, policy)
}

// ResumeInitial publishes a complete private stage after independent approval,
// or rechecks the exact published revision after an uncertain outer rename.
// The caller holds the state and boot exclusions throughout.
func ResumeInitial(ctx context.Context, parent *os.File, policy *naspolicystore.Lease, input io.Reader) (result error) {
	fd, err := initialCredentialParent(parent)
	if err != nil {
		return err
	}
	doc, err := readInitialCredentialInput(ctx, policy, input)
	if err != nil {
		return err
	}
	role := InitialStage
	if initialCredentialRoleAbsent(fd, InitialStage) {
		role = InitialRole
	} else if !initialCredentialRoleAbsent(fd, InitialRole) {
		return ErrReview
	}
	dir, err := openInitialCredentialRole(fd, role)
	if err != nil {
		return ErrReview
	}
	defer func() {
		if dir.Close() != nil {
			result = errors.Join(result, ErrReview)
		}
	}()
	if !initialCredentialRoleMatches(fd, role, dir) || policy.Verify(ctx) != nil {
		return ErrReview
	}
	var current unix.Stat_t
	if unix.Fstatat(int(dir.Fd()), CurrentFile, &current, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil ||
		current.Gid != 0 {
		return ErrReview
	}
	if role == InitialStage {
		if err := revisionstore.ReconcilePublishedIntent(ctx, dir, codec(), doc); err != nil {
			return mapError(err)
		}
		return publishInitialCredentialRole(ctx, fd, dir, policy)
	}
	if err := revisionstore.ConfirmCurrentPublication(ctx, dir, codec(), doc); err != nil {
		return mapError(err)
	}
	return verifyInitialCredentialPublication(ctx, fd, dir, policy)
}

func readInitialCredentialInput(ctx context.Context, policy *naspolicystore.Lease, input io.Reader) (document, error) {
	if ctx == nil || ctx.Err() != nil || policy == nil || input == nil ||
		os.Getuid() != 0 || os.Geteuid() != 0 {
		return document{}, ErrInvalid
	}
	doc, err := readCredentialInput(input)
	if err != nil || doc.Revision != 1 || len(doc.Entries) == 0 {
		return document{}, ErrInvalid
	}
	confirmed, err := policy.Snapshot(ctx)
	if err != nil {
		return document{}, ErrReview
	}
	if count, err := matchPolicyCredentials(confirmed, credentialValues(doc)); err != nil || count != len(doc.Entries) {
		return document{}, ErrInvalid
	}
	if ctx.Err() != nil {
		return document{}, ErrUnavailable
	}
	return doc, nil
}

func initialCredentialParent(parent *os.File) (int, error) {
	if parent == nil {
		return -1, ErrInvalid
	}
	fd := int(parent.Fd())
	var info unix.Stat_t
	if unix.Fstat(fd, &info) != nil || info.Mode != unix.S_IFDIR|0700 || info.Uid != 0 {
		return -1, ErrUnavailable
	}
	return fd, nil
}

func openInitialCredentialRole(parent int, role string) (*os.File, error) {
	fd, err := unix.Openat2(parent, role, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOATIME,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), role), nil
}

func initialCredentialRoleAbsent(parent int, role string) bool {
	var info unix.Stat_t
	return errors.Is(unix.Fstatat(parent, role, &info, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT), unix.ENOENT)
}

func initialCredentialRoleMatches(parent int, role string, dir *os.File) bool {
	var info, named unix.Stat_t
	return unix.Fstat(int(dir.Fd()), &info) == nil &&
		unix.Fstatat(parent, role, &named, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) == nil &&
		info.Dev == named.Dev && info.Ino == named.Ino && named.Mode == unix.S_IFDIR|0700 &&
		named.Uid == 0 && named.Gid == 0
}

func publishInitialCredentialRole(ctx context.Context, parent int, dir *os.File, policy *naspolicystore.Lease) error {
	if policy.Verify(ctx) != nil || !initialCredentialRoleMatches(parent, InitialStage, dir) ||
		unix.Renameat2(parent, InitialStage, parent, InitialRole, unix.RENAME_NOREPLACE) != nil {
		return ErrReview
	}
	return verifyInitialCredentialPublication(ctx, parent, dir, policy)
}

func verifyInitialCredentialPublication(ctx context.Context, parent int, dir *os.File, policy *naspolicystore.Lease) error {
	if !initialCredentialRoleAbsent(parent, InitialStage) || !initialCredentialRoleMatches(parent, InitialRole, dir) ||
		unix.Fsync(parent) != nil || policy.Verify(ctx) != nil {
		return ErrReview
	}
	return nil
}

func readCredentialInput(input io.Reader) (document, error) {
	raw, err := io.ReadAll(io.LimitReader(input, MaxInputBytes+1))
	defer clear(raw)
	if err != nil || len(raw) > MaxInputBytes {
		return document{}, ErrInvalid
	}
	return decode(bytes.NewReader(raw))
}
