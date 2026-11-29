// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"io"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
	"golang.org/x/sys/unix"
)

func writeInheritedUpdateTrialReview(ctx context.Context, output io.Writer, compareBoot bool) error {
	directory, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return err
	}
	inspect := updatetrial.InspectReview
	if compareBoot {
		inspect = updatetrial.InspectRunningBoot
	}
	report, err := inspect(ctx, directory)
	closeErr := directory.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return json.NewEncoder(output).Encode(report)
}
