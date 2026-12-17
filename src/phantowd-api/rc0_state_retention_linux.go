// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

var rc0StateRetainedNames = [...]string{".rc0-state.retained", ".rc0-state.retained-2", ".rc0-state.retained-3"}

// Retention is an explicit offline operation on interrupted first provisioning.
// A complete stage stays available for independent resumption.
func retainInheritedIncompleteRC0State() (result error) {
	root, err := lockInheritedRC0StateRoot()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	return retainIncompleteRC0State(root)
}

func retainIncompleteRC0State(root *os.File) error {
	if !rc0AbsentRole(root, rc0StateName) {
		return errRC0Review
	}
	retained, count, err := inspectRC0RetainedStages(root)
	if err != nil {
		return errRC0Review
	}
	name := rc0StateStage
	stageAbsent := rc0AbsentRole(root, name)
	if stageAbsent {
		if count == 0 {
			return errRC0Review
		}
		name = rc0StateRetainedNames[count-1]
	} else if count == len(rc0StateRetainedNames) {
		return errRC0Review
	}
	stamp, err := inspectIncompleteRC0State(root, name, true)
	if err != nil || !matchesRC0RetainedStages(root, retained) ||
		!matchesRC0InitialStamp(root, name, stamp) || !rc0AbsentRole(root, rc0StateName) {
		return errRC0Review
	}
	if stageAbsent {
		if stamp != retained[count-1] || !rc0AbsentRole(root, rc0StateStage) {
			return errRC0Review
		}
		return root.Sync()
	}
	parent := int(root.Fd())
	destination := rc0StateRetainedNames[count]
	if unix.Renameat2(parent, name, parent, destination, unix.RENAME_NOREPLACE) != nil {
		return errRC0Review
	}
	if err := root.Sync(); err != nil {
		return err
	}
	var published unix.Stat_t
	if unix.Fstatat(parent, destination, &published, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil {
		return errRC0Review
	}
	// Renaming updates ctime. Retain the identity and all other metadata.
	stamp.Ctim = published.Ctim
	retained[count] = stamp
	if !matchesRC0RetainedStages(root, retained) || !rc0AbsentRole(root, rc0StateStage) || !rc0AbsentRole(root, rc0StateName) {
		return errRC0Review
	}
	return nil
}

func inspectRC0RetainedStages(root *os.File) (stamps [len(rc0StateRetainedNames)]unix.Stat_t, count int, err error) {
	for i, name := range rc0StateRetainedNames {
		stamp, err := inspectIncompleteRC0State(root, name, false)
		if err == unix.ENOENT {
			continue
		}
		if err != nil || i != count {
			return stamps, 0, errRC0Review
		}
		stamps[i] = stamp
		count++
	}
	return stamps, count, nil
}

func matchesRC0RetainedStages(root *os.File, stamps [len(rc0StateRetainedNames)]unix.Stat_t) bool {
	for i, name := range rc0StateRetainedNames {
		if stamps[i].Ino == 0 {
			if !rc0AbsentRole(root, name) {
				return false
			}
		} else if !matchesRC0InitialStamp(root, name, stamps[i]) {
			return false
		}
	}
	return true
}

func inspectIncompleteRC0State(root *os.File, name string, syncFiles bool) (stamp unix.Stat_t, result error) {
	pin, err := openRC0Role(root, name, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return stamp, err
	}
	defer func() { result = errors.Join(result, pin.Close()) }()
	stage, err := lockRC0StateRoot(pin)
	if err != nil {
		return stamp, errRC0Review
	}
	defer func() { result = errors.Join(result, stage.Close()) }()
	if unix.Fstat(int(stage.Fd()), &stamp) != nil {
		return stamp, errRC0Review
	}
	missing, err := inspectRC0InitialStage(stage, false)
	if err != nil || len(missing) == 0 || !matchesRC0InitialStamp(root, name, stamp) {
		return stamp, errRC0Review
	}
	if syncFiles {
		if missing, err := inspectRC0InitialStage(stage, true); err != nil || len(missing) == 0 {
			return stamp, errRC0Review
		}
		return stamp, stage.Sync()
	}
	return stamp, nil
}
