// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

// Inspect the only preparation states that can precede a boot binding.
// A journal is created only after the new monitor and counter are durable.
func checkRC0NFSRecoveryPreparation(ctx context.Context, root *os.File, journal nfsowner.RecoveryDeliveryPreparation,
	counter uint32) (result error) {
	if ctx.Err() != nil || (journal != nfsowner.RecoveryDeliveryAbsent && journal != nfsowner.RecoveryDeliveryEmpty) {
		return errRC0Review
	}
	work, err := openRC0Role(root, rc0NFSRecoveryActiveRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if errors.Is(err, os.ErrNotExist) && journal == nfsowner.RecoveryDeliveryAbsent {
		return nil
	}
	if err != nil {
		return errors.Join(errRC0Review, err)
	}
	defer func() { result = errors.Join(result, work.Close()) }()
	held, err := observeRC0PrivateStateDirectory(work)
	if err != nil || !sameRC0PrivateStateRole(root, rc0NFSRecoveryActiveRole, held) {
		return errRC0Review
	}
	roles, err := listRC0InitialRoles(work, 1)
	if err != nil {
		return err
	}
	if len(roles) == 0 {
		if journal != nfsowner.RecoveryDeliveryAbsent {
			return errRC0Review
		}
		return ctx.Err()
	}
	switch roles[0] {
	case rc0NFSStateStage:
		if journal != nfsowner.RecoveryDeliveryAbsent {
			return errRC0Review
		}
		staged, err := openEmptyRC0NFSStateLayout(work, rc0NFSStateStage)
		if err != nil {
			return err
		}
		return errors.Join(ctx.Err(), staged.close())
	case rc0NFSStateRole:
		monitor, err := openRC0NFSMonitorState(ctx, work)
		if err != nil || monitor == nil {
			return errors.Join(errRC0Review, err)
		}
		defer func() { result = errors.Join(result, monitor.close()) }()
		if !monitor.hasCounter {
			if journal != nfsowner.RecoveryDeliveryAbsent {
				return errRC0Review
			}
			return ctx.Err()
		}
		observed, _, err := readRC0NFSStateNumber(monitor.directory)
		if err != nil || observed != counter {
			return errRC0Review
		}
		return ctx.Err()
	default:
		return errRC0Review
	}
}

func (r *rc0NFSRecoveryBoot) prepareMonitor(ctx context.Context) error {
	parent := int(r.root.Fd())
	if err := ctx.Err(); err != nil {
		return err
	}
	if rc0AbsentRole(r.root, rc0NFSRecoveryActiveRole) {
		if err := unix.Mkdirat(parent, rc0NFSRecoveryActiveRole, 0700); err != nil {
			return err
		}
	}
	if err := unix.Fsync(parent); err != nil {
		return err
	}
	var err error
	r.workspace, err = openRC0Role(r.root, rc0NFSRecoveryActiveRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return err
	}
	if rc0AbsentRole(r.workspace, rc0NFSStateRole) {
		if err := provisionRC0NFSState(ctx, r.workspace, !rc0AbsentRole(r.workspace, rc0NFSStateStage)); err != nil {
			return err
		}
	}
	r.monitor, err = openRC0NFSMonitorState(ctx, r.workspace)
	if err != nil || r.monitor == nil {
		return errors.Join(errRC0Review, err)
	}
	if !r.monitor.hasCounter {
		if err := nfsowner.PublishRecoveryCounter(ctx, r.monitor.directory, r.intent.NextCounter); err != nil {
			return err
		}
	}
	if counter, _, err := readRC0NFSStateNumber(r.monitor.directory); err != nil || counter != r.intent.NextCounter {
		return errors.Join(errRC0Review, err)
	}
	r.monitor.hasCounter = true
	// A rediscovered publication may have been interrupted before the parent
	// sync. Settle the monitor and its directories before binding delivery.
	for _, child := range r.monitor.children {
		if err := unix.Fsync(int(child.Fd())); err != nil {
			return err
		}
	}
	if err := unix.Fsync(int(r.monitor.directory.Fd())); err != nil {
		return err
	}
	return errors.Join(unix.Fsync(int(r.workspace.Fd())), r.check(ctx))
}
