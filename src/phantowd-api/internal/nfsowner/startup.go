// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"context"
	"errors"
)

type startupFailure struct {
	step  string
	cause error
}

func (err *startupFailure) Error() string { return "NFS startup step=" + err.step }
func (err *startupFailure) Unwrap() error { return err.cause }

// StartupFailureStep returns only an operation name assigned by this package.
func StartupFailureStep(err error) string {
	var failure *startupFailure
	if errors.As(err, &failure) {
		return failure.step
	}
	return ""
}

func preserveStartupStep(original, review error) error {
	if step := StartupFailureStep(original); step != "" {
		return &startupFailure{step: step, cause: review}
	}
	return review
}

type startupCheck struct {
	name string
	run  func(context.Context) error
}

func checkStartup(ctx context.Context, checks ...startupCheck) error {
	for _, check := range checks {
		err := ctx.Err()
		if err == nil {
			err = check.run(ctx)
		}
		step := StartupFailureStep(err)
		if step == "" {
			step = check.name
		}
		if cause := ctx.Err(); cause != nil {
			err = cause
		}
		if err != nil {
			return &startupFailure{step: step, cause: err}
		}
	}
	return nil
}
