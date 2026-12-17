// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"slices"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

func rc0NFSRecoveryPending(root *os.File) bool {
	return !rc0AbsentRole(root, rc0NFSRecoveryIntentRole) || !rc0AbsentRole(root, nfsowner.RecoveryDeliveryRole) ||
		!rc0AbsentRole(root, rc0NFSRecoveryActiveRole) || !rc0AbsentRole(root, nfsowner.RecoveryRetryRole) ||
		!rc0AbsentRole(root, rc0NFSRetryAdoptingRole)
}

type rc0NFSMonitorState struct {
	root, directory *os.File
	children        [len(rc0NFSMonitorDirectories)]*os.File
	hasCounter      bool
	verifyRecovery  func(context.Context) error
}

// The provisioning role opts this RC0 state root into managed NSM. A peer
// database left behind by a crash requires a separate reboot-recovery
// transaction before starting another monitor.
func openRC0NFSMonitorState(ctx context.Context, root *os.File) (_ *rc0NFSMonitorState, result error) {
	if rc0NFSRecoveryPending(root) {
		return nil, errRC0Review
	}
	state, err := openRC0NFSMonitorLayout(ctx, root)
	if err != nil || state == nil {
		return state, err
	}
	defer func() {
		if result != nil {
			result = errors.Join(result, state.close())
		}
	}()
	for _, directory := range state.children {
		if _, err := listRC0InitialRoles(directory, 0); err != nil {
			return nil, err
		}
	}
	if state.hasCounter {
		if _, _, err := readRC0NFSStateNumber(state.directory); err != nil {
			return nil, err
		}
	}
	return state, state.check(ctx)
}

func openRC0NFSMonitorLayout(ctx context.Context, root *os.File) (_ *rc0NFSMonitorState, result error) {
	if ctx.Err() != nil || !rc0AbsentRole(root, rc0NFSStateStage) {
		return nil, errRC0Review
	}
	directory, err := openRC0Role(root, rc0NFSStateRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, errRC0Review
	}
	s := &rc0NFSMonitorState{root: root, directory: directory}
	defer func() {
		if result != nil {
			result = errors.Join(result, s.close())
		}
	}()
	if err := checkRC0NFSMonitorIdentity(); err != nil {
		return nil, err
	}
	if err := checkRC0NFSStateDirectory(root, rc0NFSStateRole, directory, false); err != nil {
		return nil, err
	}
	names, err := listRC0InitialRoles(directory, len(rc0NFSMonitorDirectories)+1)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if name != "state" && !slices.Contains(rc0NFSMonitorDirectories[:], name) {
			return nil, errRC0Review
		}
	}
	for i, child := range rc0NFSMonitorDirectories {
		s.children[i], err = openRC0Role(directory, child, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return nil, errRC0Review
		}
	}
	s.hasCounter = slices.Contains(names, "state")
	return s, s.checkLayout(ctx)
}

func readRC0NFSStateNumber(directory *os.File) (_ uint32, stamp unix.Stat_t, result error) {
	file, err := openRC0ValidatedFile(directory, "state", func(st unix.Stat_t) bool {
		return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07022 == 0 &&
			st.Nlink == 1 && st.Uid == 0 && st.Gid == 0 && st.Size == 4
	})
	if err != nil {
		return 0, stamp, errRC0Review
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	var number [4]byte
	if unix.Fstat(int(file.Fd()), &stamp) != nil {
		return 0, stamp, errRC0Review
	}
	if _, err := file.ReadAt(number[:], 0); err != nil || !matchesRC0InitialStamp(directory, "state", stamp) {
		return 0, stamp, errRC0Review
	}
	value := binary.NativeEndian.Uint32(number[:])
	if value&1 == 0 || value > 0x7ffffffd {
		return 0, stamp, errRC0Review
	}
	return value, stamp, nil
}

func (s *rc0NFSMonitorState) check(ctx context.Context) error {
	if rc0NFSRecoveryPending(s.root) {
		return errRC0Review
	}
	if s.verifyRecovery != nil {
		if err := s.verifyRecovery(ctx); err != nil {
			return err
		}
	}
	return s.checkLayout(ctx)
}

func (s *rc0NFSMonitorState) checkLayout(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !rc0AbsentRole(s.root, rc0NFSStateStage) ||
		checkRC0NFSStateDirectory(s.root, rc0NFSStateRole, s.directory, false) != nil {
		return errRC0Review
	}
	for i, name := range rc0NFSMonitorDirectories {
		if err := checkRC0NFSStateDirectory(s.directory, name, s.children[i], false); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (s *rc0NFSMonitorState) close() error {
	var result error
	for _, child := range s.children {
		if child != nil {
			result = errors.Join(result, child.Close())
		}
	}
	return errors.Join(result, s.directory.Close())
}
