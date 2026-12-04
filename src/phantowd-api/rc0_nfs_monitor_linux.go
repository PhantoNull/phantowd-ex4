// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"slices"

	"golang.org/x/sys/unix"
)

type rc0NFSMonitorState struct {
	root, directory *os.File
	children        [len(rc0NFSMonitorDirectories)]*os.File
}

// The provisioning role opts this RC0 state root into managed NSM. A peer
// database left behind by a crash requires a separate reboot-recovery
// transaction before starting another monitor.
func openRC0NFSMonitorState(ctx context.Context, root *os.File) (_ *rc0NFSMonitorState, result error) {
	if !rc0AbsentRole(root, rc0NFSStateStage) {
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
		s.children[i], err = openEmptyRC0NFSStateChild(directory, child, false)
		if err != nil {
			return nil, err
		}
	}
	if slices.Contains(names, "state") {
		if err := checkRC0NFSStateNumber(directory); err != nil {
			return nil, err
		}
	}
	return s, s.check(ctx)
}

func checkRC0NFSStateNumber(directory *os.File) (result error) {
	file, err := openRC0Role(directory, "state", unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOATIME)
	if err != nil {
		return errRC0Review
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	var st unix.Stat_t
	if unix.Fstat(int(file.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&07022 != 0 || st.Nlink != 1 || st.Uid != 0 || st.Gid != 0 || st.Size != 4 {
		return errRC0Review
	}
	var number [4]byte
	if _, err := io.ReadFull(file, number[:]); err != nil {
		return errRC0Review
	}
	if value := binary.NativeEndian.Uint32(number[:]); value&1 == 0 || value > 0x7ffffffd {
		return errRC0Review
	}
	return nil
}

func (s *rc0NFSMonitorState) check(ctx context.Context) error {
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
