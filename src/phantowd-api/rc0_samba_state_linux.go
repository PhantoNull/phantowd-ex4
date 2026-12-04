// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"

	"golang.org/x/sys/unix"
)

const (
	rc0SambaStateRole  = "samba-state"
	rc0SambaStateStage = ".samba-state.provisioning"
)

var rc0SambaPersistentRoles = [...]string{"private", "state"}

type rc0SambaState struct {
	dir   *os.File
	roles [len(rc0SambaPersistentRoles)]*os.File
}

func provisionInheritedRC0SambaState(ctx context.Context, resume bool) error {
	if ctx == nil || ctx.Err() != nil {
		return errRC0Review
	}
	if resume {
		return withWithdrawnRC0Boot(ctx, func() error {
			root, err := lockInheritedRC0StateRoot()
			if err != nil {
				return err
			}
			return errors.Join(resumeRC0SambaState(ctx, root), root.Close())
		})
	}
	root, err := lockInheritedRC0StateRoot()
	if err != nil {
		return err
	}
	return errors.Join(provisionRC0SambaState(ctx, root), root.Close())
}

// The caller holds the admitted state lock.
func provisionRC0SambaState(ctx context.Context, root *os.File) error {
	if _, err := observeRC0PrivateStateDirectory(root); err != nil || ctx == nil || ctx.Err() != nil ||
		!rc0AbsentRole(root, rc0SambaStateStage) || !rc0AbsentRole(root, rc0SambaStateRole) {
		return errRC0Review
	}
	parentFD := int(root.Fd())
	if unix.Mkdirat(parentFD, rc0SambaStateStage, 0700) != nil || unix.Fsync(parentFD) != nil {
		return errRC0Review
	}
	return completeRC0SambaState(ctx, root)
}

// A retry after publication only confirms and syncs the same empty state.
// The caller holds the state lock and keeps the boot grant withdrawn.
func resumeRC0SambaState(ctx context.Context, root *os.File) (result error) {
	if _, err := observeRC0PrivateStateDirectory(root); err != nil || ctx.Err() != nil {
		return errRC0Review
	}
	if !rc0AbsentRole(root, rc0SambaStateStage) {
		return completeRC0SambaState(ctx, root)
	}
	published, err := openRC0SambaState(root)
	if err != nil || published == nil {
		return errRC0Review
	}
	defer func() { result = errors.Join(result, published.Close()) }()
	if syncEmptyRC0SambaState(ctx, root, rc0SambaStateRole, published) != nil ||
		!rc0AbsentRole(root, rc0SambaStateStage) || root.Sync() != nil {
		return errRC0Review
	}
	return nil
}

// Only an empty provisioning stage can be completed. Open role descriptors
// without crossing mounts and validate every existing role before creating one.
func completeRC0SambaState(ctx context.Context, root *os.File) (result error) {
	if _, err := observeRC0PrivateStateDirectory(root); err != nil || ctx.Err() != nil ||
		!rc0AbsentRole(root, rc0SambaStateRole) {
		return errRC0Review
	}
	stage, err := openRC0Role(root, rc0SambaStateStage, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return errRC0Review
	}
	defer func() { result = errors.Join(result, stage.Close()) }()
	original, err := observeRC0PrivateStateDirectory(stage)
	if err != nil || !sameRC0PrivateStateRole(root, rc0SambaStateStage, original) {
		return errRC0Review
	}
	names, err := readRC0SambaRoleNames(stage)
	if err != nil {
		return err
	}
	for _, name := range names {
		role, err := openRC0Role(stage, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return errRC0Review
		}
		if err := errors.Join(checkEmptyRC0SambaRole(role), role.Close()); err != nil {
			return err
		}
	}
	for _, role := range rc0SambaPersistentRoles {
		if slices.Contains(names, role) {
			continue
		}
		if ctx.Err() != nil {
			return errRC0Review
		}
		if err := unix.Mkdirat(int(stage.Fd()), role, 0700); err != nil {
			return errRC0Review
		}
	}
	dirs, err := retainRC0SambaState(root, rc0SambaStateStage)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, dirs.Close()) }()
	if syncEmptyRC0SambaState(ctx, root, rc0SambaStateStage, dirs) != nil ||
		!sameRC0PrivateStateRole(root, rc0SambaStateStage, original) {
		return errRC0Review
	}
	parentFD := int(root.Fd())
	if unix.Renameat2(parentFD, rc0SambaStateStage, parentFD, rc0SambaStateRole, unix.RENAME_NOREPLACE) != nil ||
		unix.Fsync(parentFD) != nil {
		return errRC0Review
	}
	return nil
}

func syncEmptyRC0SambaState(ctx context.Context, root *os.File, name string, state *rc0SambaState) error {
	for _, dir := range state.roles {
		if ctx.Err() != nil || checkEmptyRC0SambaRole(dir) != nil || dir.Sync() != nil {
			return errRC0Review
		}
	}
	if state.check(root, name) != nil || state.dir.Sync() != nil || ctx.Err() != nil {
		return errRC0Review
	}
	return nil
}

func checkEmptyRC0SambaRole(role *os.File) error {
	if _, err := observeRC0PrivateStateDirectory(role); err != nil {
		return err
	}
	empty, err := rc0SambaRoleEmpty(role)
	if err != nil || !empty {
		return errRC0Review
	}
	return nil
}

func rc0SambaRoleEmpty(role *os.File) (bool, error) {
	names, err := role.Readdirnames(1)
	switch {
	case len(names) == 0 && errors.Is(err, io.EOF):
		return true, nil
	case len(names) == 1 && err == nil:
		return false, nil
	default:
		return false, errRC0Review
	}
}

func readRC0SambaRoleNames(dir *os.File) ([]string, error) {
	names, err := dir.Readdirnames(len(rc0SambaPersistentRoles) + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(names) > len(rc0SambaPersistentRoles) {
		return nil, errRC0Review
	}
	for _, name := range names {
		if !slices.Contains(rc0SambaPersistentRoles[:], name) {
			return nil, errRC0Review
		}
	}
	return names, nil
}

func openRC0SambaState(root *os.File) (*rc0SambaState, error) {
	if !rc0AbsentRole(root, rc0SambaStateStage) {
		return nil, errRC0Review
	}
	return retainRC0SambaState(root, rc0SambaStateRole)
}

func retainRC0SambaState(root *os.File, name string) (_ *rc0SambaState, result error) {
	dir, err := openRC0Role(root, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if name == rc0SambaStateRole && errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, errRC0Review
	}
	state := &rc0SambaState{dir: dir}
	defer func() {
		if result != nil {
			result = errors.Join(result, state.Close())
		}
	}()
	_, err = observeRC0PrivateStateDirectory(dir)
	if err != nil || unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return nil, errRC0Review
	}
	names, err := readRC0SambaRoleNames(dir)
	if err != nil || len(names) != len(rc0SambaPersistentRoles) {
		return nil, errRC0Review
	}
	for i, role := range rc0SambaPersistentRoles {
		state.roles[i], err = openRC0Role(dir, role, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return nil, errRC0Review
		}
	}
	if err := state.check(root, name); err != nil {
		return nil, err
	}
	return state, nil
}

func (s *rc0SambaState) check(parent *os.File, name string) error {
	original, err := observeRC0PrivateStateDirectory(s.dir)
	if err != nil || !sameRC0PrivateStateRole(parent, name, original) {
		return errRC0Review
	}
	for i, role := range rc0SambaPersistentRoles {
		observed, err := observeRC0PrivateStateDirectory(s.roles[i])
		if err != nil || !sameRC0PrivateStateRole(s.dir, role, observed) {
			return errRC0Review
		}
	}
	return nil
}

const rc0PrivateStateDirMask = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID |
	unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE

func observeRC0PrivateStateDirectory(dir *os.File) (unix.Statx_t, error) {
	return observeRC0StateDirectory(dir, 0)
}

func observeRC0StateDirectory(dir *os.File, owner uint32) (unix.Statx_t, error) {
	st, readOnly, err := inspectRC0StateDirectory(dir, owner)
	if err != nil || readOnly {
		return st, errRC0Review
	}
	return st, nil
}

func inspectRC0StateDirectory(dir *os.File, owner uint32) (unix.Statx_t, bool, error) {
	var st unix.Statx_t
	var fs unix.Statfs_t
	if dir == nil {
		return st, false, errRC0Review
	}
	fd := int(dir.Fd())
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_NO_AUTOMOUNT, rc0PrivateStateDirMask, &st) != nil ||
		st.Mask&rc0PrivateStateDirMask != rc0PrivateStateDirMask || st.Mode != unix.S_IFDIR|0700 ||
		st.Uid != owner || st.Gid != owner ||
		unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC {
		return st, false, errRC0Review
	}
	for _, acl := range []string{"system.posix_acl_access", "system.posix_acl_default"} {
		if _, err := unix.Fgetxattr(fd, acl, nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
			return st, false, errRC0Review
		}
	}
	return st, fs.Flags&unix.ST_RDONLY != 0, nil
}

func sameRC0PrivateStateRole(parent *os.File, name string, original unix.Statx_t) bool {
	var current unix.Statx_t
	return unix.Statx(int(parent.Fd()), name, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, rc0PrivateStateDirMask, &current) == nil &&
		current.Mask&rc0PrivateStateDirMask == rc0PrivateStateDirMask && current.Dev_major == original.Dev_major &&
		current.Dev_minor == original.Dev_minor && current.Mnt_id == original.Mnt_id &&
		current.Ino == original.Ino && current.Mode == original.Mode &&
		current.Uid == original.Uid && current.Gid == original.Gid
}

func (s *rc0SambaState) Close() error {
	var result error
	for i, dir := range s.roles {
		if dir != nil {
			result = errors.Join(result, dir.Close())
			s.roles[i] = nil
		}
	}
	return errors.Join(result, s.dir.Close())
}
