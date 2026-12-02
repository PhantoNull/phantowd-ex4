// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
	"golang.org/x/sys/unix"
)

const rc0UpdateTrialStatusRole = "update-trial"

func openRC0UpdateTrialDirectory(state *os.File) (*os.File, error) {
	return openRC0Role(state, rc0UpdateTrialStatusRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
}

func observeRC0UpdateTrialStatus(ctx context.Context, state *os.File) updatetrial.RuntimeStatus {
	role, err := openRC0UpdateTrialDirectory(state)
	if errors.Is(err, unix.ENOENT) {
		return updatetrial.StatusUnavailable
	}
	if err != nil {
		return updatetrial.StatusReviewRequired
	}
	report, observeErr := updatetrial.InspectRunningBoot(ctx, role)
	if errors.Join(observeErr, role.Close()) != nil {
		return updatetrial.StatusUnavailable
	}
	return report.RuntimeStatus()
}
