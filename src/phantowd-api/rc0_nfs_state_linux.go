// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"os"
	"os/user"
	"slices"
	"strconv"

	"golang.org/x/sys/unix"
)

const (
	rc0NFSStateRole    = "nfs-status"
	rc0NFSStateStage   = ".nfs-status.provisioning"
	rc0NFSMonitorUser  = "phantowd-nsm"
	rc0NFSMonitorOwner = 465
)

var rc0NFSMonitorDirectories = [...]string{"sm", "sm.bak"}

func checkRC0NFSMonitorIdentity() error {
	id := strconv.Itoa(rc0NFSMonitorOwner)
	account, err := user.Lookup(rc0NFSMonitorUser)
	group, groupErr := user.LookupGroup(rc0NFSMonitorUser)
	if err != nil || groupErr != nil || account.Uid != id || account.Gid != id || group.Gid != id {
		return errRC0Review
	}
	effective, err := user.LookupId(id)
	primary, groupErr := user.LookupGroupId(id)
	if err != nil || groupErr != nil || effective.Username != rc0NFSMonitorUser || primary.Name != rc0NFSMonitorUser {
		return errRC0Review
	}
	return nil
}

func provisionInheritedRC0NFSState(ctx context.Context, resume bool) error {
	return withWithdrawnRC0Boot(ctx, func() error {
		if err := checkRC0NFSMonitorIdentity(); err != nil {
			return err
		}
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		return errors.Join(provisionRC0NFSState(ctx, root, resume), root.Close())
	})
}

// The caller holds both the boot lifecycle and state-root locks. An explicit
// recovery also covers a completed rename whose parent sync was interrupted.
func provisionRC0NFSState(ctx context.Context, root *os.File, resume bool) error {
	if rc0NFSRecoveryPending(root) {
		return errRC0Review
	}
	return provisionRC0NFSMonitorLayout(ctx, root, resume)
}

func provisionRC0NFSMonitorLayout(ctx context.Context, root *os.File, resume bool) error {
	if _, err := observeRC0PrivateStateDirectory(root); err != nil || ctx.Err() != nil {
		return errRC0Review
	}
	staged := !rc0AbsentRole(root, rc0NFSStateStage)
	published := !rc0AbsentRole(root, rc0NFSStateRole)
	switch {
	case staged && published:
		return errRC0Review
	case resume && published:
		return completeRC0NFSState(ctx, root, rc0NFSStateRole)
	case resume && staged:
		return completeRC0NFSState(ctx, root, rc0NFSStateStage)
	case resume || staged || published:
		return errRC0Review
	}
	parent := int(root.Fd())
	if unix.Mkdirat(parent, rc0NFSStateStage, 0700) != nil || unix.Fsync(parent) != nil {
		return errRC0Review
	}
	return completeRC0NFSState(ctx, root, rc0NFSStateStage)
}

func completeRC0NFSState(ctx context.Context, root *os.File, name string) (result error) {
	layout, err := openEmptyRC0NFSStateLayout(root, name)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, layout.close()) }()
	staged := name == rc0NFSStateStage
	directory, children := layout.directory, &layout.children
	fd := int(directory.Fd())
	for i, entry := range rc0NFSMonitorDirectories {
		if ctx.Err() != nil {
			return errRC0Review
		}
		if children[i] == nil {
			if unix.Mkdirat(fd, entry, 0700) != nil {
				return errRC0Review
			}
			children[i], err = openEmptyRC0NFSStateChild(directory, entry, true)
			if err != nil {
				return err
			}
		}
		if err := syncRC0NFSStateDirectory(directory, entry, children[i], staged); err != nil {
			return err
		}
	}
	if ctx.Err() != nil || syncRC0NFSStateDirectory(root, name, directory, staged) != nil {
		return errRC0Review
	}
	parent := int(root.Fd())
	if staged {
		if ctx.Err() != nil ||
			unix.Renameat2(parent, name, parent, rc0NFSStateRole, unix.RENAME_NOREPLACE) != nil {
			return errRC0Review
		}
	}
	// Settle publication even if cancellation arrives after the rename.
	if unix.Fsync(parent) != nil ||
		checkRC0NFSStateDirectory(root, rc0NFSStateRole, directory, false) != nil {
		return errRC0Review
	}
	return nil
}

// Inspect the whole known provisioning footprint before creating or changing
// any child. Partially provisioned directories may be root- or monitor-owned.
func openEmptyRC0NFSStateLayout(root *os.File, name string) (_ *rc0NFSMonitorState, result error) {
	staged := name == rc0NFSStateStage
	directory, err := openRC0Role(root, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return nil, errRC0Review
	}
	layout := &rc0NFSMonitorState{root: root, directory: directory}
	defer func() {
		if result != nil {
			result = errors.Join(result, layout.close())
		}
	}()
	if err := checkRC0NFSStateDirectory(root, name, directory, staged); err != nil {
		return nil, err
	}
	names, err := listRC0InitialRoles(directory, len(rc0NFSMonitorDirectories))
	if err != nil || !staged && len(names) != len(rc0NFSMonitorDirectories) {
		return nil, errRC0Review
	}
	for _, entry := range names {
		if !slices.Contains(rc0NFSMonitorDirectories[:], entry) {
			return nil, errRC0Review
		}
	}
	for i, entry := range rc0NFSMonitorDirectories {
		if slices.Contains(names, entry) {
			layout.children[i], err = openEmptyRC0NFSStateChild(directory, entry, staged)
			if err != nil {
				return nil, err
			}
		}
	}
	return layout, nil
}

func openEmptyRC0NFSStateChild(parent *os.File, name string, staged bool) (*os.File, error) {
	child, err := openRC0Role(parent, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return nil, errRC0Review
	}
	names, err := listRC0InitialRoles(child, 0)
	if err != nil || len(names) != 0 || checkRC0NFSStateDirectory(parent, name, child, staged) != nil {
		return nil, errors.Join(errRC0Review, child.Close())
	}
	return child, nil
}

func checkRC0NFSStateDirectory(parent *os.File, name string, directory *os.File, staged bool) error {
	observed, err := observeRC0StateDirectory(directory, rc0NFSMonitorOwner)
	if err != nil && staged {
		observed, err = observeRC0PrivateStateDirectory(directory)
	}
	if err != nil || !sameRC0PrivateStateRole(parent, name, observed) {
		return errRC0Review
	}
	return nil
}

func syncRC0NFSStateDirectory(parent *os.File, name string, directory *os.File, staged bool) error {
	if checkRC0NFSStateDirectory(parent, name, directory, staged) != nil {
		return errRC0Review
	}
	fd := int(directory.Fd())
	if staged && unix.Fchown(fd, rc0NFSMonitorOwner, rc0NFSMonitorOwner) != nil {
		return errRC0Review
	}
	if checkRC0NFSStateDirectory(parent, name, directory, false) != nil || unix.Fsync(fd) != nil {
		return errRC0Review
	}
	return nil
}
