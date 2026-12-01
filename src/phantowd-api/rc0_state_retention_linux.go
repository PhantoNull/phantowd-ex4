// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const rc0StateRetained = ".rc0-state.retained"

// Retention is an explicit offline operation on interrupted first provisioning.
// A complete stage stays available for independent resumption.
func retainInheritedIncompleteRC0State() (result error) {
	root, err := lockInheritedRC0InitialParent()
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	return retainIncompleteRC0State(root)
}

func retainIncompleteRC0State(root *os.File) (result error) {
	if !rc0AbsentRole(root, rc0StateName) {
		return errRC0Review
	}
	stageAbsent, retainedAbsent := rc0AbsentRole(root, rc0StateStage), rc0AbsentRole(root, rc0StateRetained)
	if stageAbsent == retainedAbsent {
		return errRC0Review
	}
	name := rc0StateStage
	if stageAbsent {
		name = rc0StateRetained
	}
	pin, err := openRC0Role(root, name, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, pin.Close()) }()
	stage, err := lockRC0StateRoot(pin)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, stage.Close()) }()
	var stamp unix.Stat_t
	if unix.Fstat(int(stage.Fd()), &stamp) != nil {
		return errRC0Review
	}
	missing, err := inspectRC0InitialStage(stage, false)
	if err != nil || len(missing) == 0 {
		return errRC0Review
	}
	if stageAbsent {
		if !matchesRC0InitialStamp(root, name, stamp) || !rc0AbsentRole(root, rc0StateStage) || !rc0AbsentRole(root, rc0StateName) {
			return errRC0Review
		}
		return root.Sync()
	}
	missing, err = inspectRC0InitialStage(stage, true)
	if err != nil || len(missing) == 0 || stage.Sync() != nil ||
		!matchesRC0InitialStamp(root, name, stamp) || !rc0AbsentRole(root, rc0StateName) {
		return errRC0Review
	}
	parent := int(root.Fd())
	if unix.Renameat2(parent, name, parent, rc0StateRetained, unix.RENAME_NOREPLACE) != nil {
		return errRC0Review
	}
	return root.Sync()
}
