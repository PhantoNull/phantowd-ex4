// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
	"golang.org/x/sys/unix"
)

func writeUpdateTrialReview(ctx context.Context, output io.Writer, fromBoot, compareBoot bool, candidate, fallback string) error {
	options := updatetrial.ReviewOptions{
		CompareCurrentBoot:      fromBoot || compareBoot,
		ExpectedCandidateSHA256: candidate,
		ExpectedFallbackSHA256:  fallback,
	}
	if fromBoot {
		return writeRC0BootTrialReview(ctx, output, options)
	}
	directory, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return err
	}
	return encodeUpdateTrialReview(ctx, output, directory, options)
}

func writeRC0BootTrialReview(ctx context.Context, output io.Writer, options updatetrial.ReviewOptions) error {
	if developmentBrowserEnrollment || os.Getuid() != 0 || os.Geteuid() != 0 || !safeRC0RunDirectory() {
		return errRC0Review
	}
	lock, err := lockRC0BootLifecycle()
	if err != nil {
		return err
	}
	defer lock.Close()
	grants, _, err := openRC0BootGrants()
	if err != nil || grants == nil {
		return errors.Join(errRC0Review, err)
	}
	defer func() {
		for _, grant := range grants {
			grant.Close()
		}
	}()
	directory, err := openRC0UpdateTrialDirectory(grants[0])
	if err != nil {
		return err
	}
	return encodeUpdateTrialReview(ctx, output, directory, options)
}

func encodeUpdateTrialReview(ctx context.Context, output io.Writer, directory *os.File, options updatetrial.ReviewOptions) error {
	report, err := updatetrial.InspectReviewWithOptions(ctx, directory, options)
	if err := errors.Join(err, directory.Close()); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
