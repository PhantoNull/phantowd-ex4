// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

const rc0BootStartupStageRole = "startup-stage"

func openRC0BootControl() (*os.File, error) {
	run, err := os.Open("/run")
	if err != nil {
		return nil, err
	}
	defer run.Close()
	return openRC0BootDirectory(run, rc0BootControlName)
}

func retainRC0BootStartupStage(failure error) error {
	var diagnostic *rc0StartupError
	if !errors.As(failure, &diagnostic) || !diagnostic.stage.valid() {
		return nil
	}
	control, err := openRC0BootControl()
	if err != nil {
		return err
	}
	return errors.Join(writeRC0BootRole(control, rc0BootStartupStageRole, []byte(string(diagnostic.stage)+"\n")), control.Close())
}

func observeRC0BootStartupStage(expected unix.Stat_t) rc0StartupStage {
	control, err := openRC0BootControl()
	if err != nil {
		return ""
	}
	defer control.Close()
	var current unix.Stat_t
	if unix.Fstat(int(control.Fd()), &current) != nil || current.Dev != expected.Dev || current.Ino != expected.Ino {
		return ""
	}
	return readRC0BootStartupStage(control)
}

func readRC0BootStartupStage(control *os.File) rc0StartupStage {
	const limit = 32
	file, err := openRC0PrivateFile(control, rc0BootStartupStageRole, limit)
	if err != nil {
		return ""
	}
	data, stamp, err := readPrivateStartupFile(file, 0, limit)
	if errors.Join(err, file.Close()) != nil || !matchesRC0InitialStamp(control, rc0BootStartupStageRole, stamp) {
		return ""
	}
	label, terminated := strings.CutSuffix(string(data), "\n")
	stage := rc0StartupStage(label)
	if !terminated || !stage.valid() {
		return ""
	}
	return stage
}
