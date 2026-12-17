// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"
)

func TestRC0StartupDiagnosticRetainsPrivateCause(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cause  error
		reason string
	}{
		{"policy refusal", os.ErrPermission, "refused"},
		{"process context canceled", context.Canceled, "canceled"},
		{"canceled while unblocking a read", errors.Join(context.Canceled, os.ErrDeadlineExceeded), "canceled"},
		{"process context deadline", context.DeadlineExceeded, "deadline"},
		{"pipe deadline", os.ErrDeadlineExceeded, "deadline"},
		{"child acknowledgment closed", io.EOF, "closed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cause := &os.PathError{Op: "read", Path: "/private/boot-state", Err: tc.cause}
			interrupted := rc0StartupFailure(rc0StartupReadiness, cause)
			joined := errors.Join(errors.New("requires review"), interrupted, errors.New("cleanup result"))
			var reported *rc0StartupError
			if !errors.As(joined, &reported) || !errors.Is(joined, cause) {
				t.Fatal("boot review lost its original error")
			}
			if got, want := reported.Error(), "stage=readiness reason="+tc.reason; got != want {
				t.Fatalf("serial diagnostic = %q, want %q", got, want)
			}
		})
	}
}

func TestRC0NFSPreparationDiagnosticDiffersFromStartup(t *testing.T) {
	err := rc0StartupFailure(rc0StartupNFSConfig, context.DeadlineExceeded)
	if err.Error() != "stage=nfs-prepare reason=deadline" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}
