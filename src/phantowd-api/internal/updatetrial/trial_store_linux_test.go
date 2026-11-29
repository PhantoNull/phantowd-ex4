// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

const (
	childMode = "PHANTOWD_UPDATE_TRIAL_TEST_CHILD"
	childExit = 67
)

var trialCodec = revisionstore.Codec[Record]{
	CurrentName: "trial.json",
	PendingName: "trial.pending",
	MaxBytes:    MaxRecordBytes,
	Decode: func(r io.Reader) (Record, error) {
		data, err := io.ReadAll(io.LimitReader(r, MaxRecordBytes+1))
		if err != nil {
			return Record{}, err
		}
		return Decode(data)
	},
	Validate:           Record.Validate,
	Revision:           Record.Revision,
	ValidateTransition: ValidateTransition,
}

func TestTrialRecordAfterProcessExit(t *testing.T) {
	for _, name := range []string{"same boot requires new confirmation", "different boot enters review"} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			if err := os.Chmod(directory, 0700); err != nil {
				t.Fatal(err)
			}
			retainedDirectory, err := os.Open(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer retainedDirectory.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTrialRecordChild$")
			cmd.Env = append(os.Environ(), childMode+"=1")
			cmd.ExtraFiles = []*os.File{retainedDirectory}
			output, err := cmd.CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != childExit {
				t.Fatalf("fixture did not exit at the recorded observation: %v %s", err, output)
			}
			store, err := revisionstore.OpenWithCodec(directory, trialCodec)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			pending, boot, health := newFixture(t)
			expected, err := pending.ObserveBoot(boot)
			current, loadErr := store.Load()
			if err != nil || loadErr != nil || current != expected || current.Phase() != BootObserved {
				t.Fatalf("process exit failed to preserve unconfirmed record: %v, %v, %+v", err, loadErr, current)
			}
			if err := store.Commit(1, expected); !errors.Is(err, revisionstore.ErrConflict) {
				t.Fatalf("stale write unexpectedly succeeded: %v", err)
			}
			if _, err := current.ConfirmHealth(boot, Health{}, time.Second); !errors.Is(err, ErrHealthPending) {
				t.Fatalf("reopen confirmed a boot without current health: %v", err)
			}
			want := HealthConfirmed
			boot.At = 6 * time.Second
			if name == "different boot enters review" {
				want = ReviewRequired
				boot.BootID = strings.Repeat("9", 32)
			}
			next, err := current.ConfirmHealth(boot, health, time.Second)
			if err != nil || next.Phase() != want {
				t.Fatalf("unexpected result with a fresh boot observation: %v, %+v", err, next)
			}
			if err := store.Commit(current.Revision(), next); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := revisionstore.OpenWithCodec(directory, trialCodec)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			terminal, err := reopened.Load()
			if err != nil || terminal != next {
				t.Fatalf("terminal record not retained: %v, %+v", err, terminal)
			}
			if _, err := terminal.ConfirmHealth(boot, health, time.Second); !errors.Is(err, ErrTransition) {
				t.Fatalf("terminal record could be replayed: %v", err)
			}
		})
	}
}

func TestTrialRecordChild(t *testing.T) {
	if os.Getenv(childMode) != "1" {
		return
	}
	directory := os.NewFile(3, "test-trial-directory")
	store, err := revisionstore.OpenDirectoryWithCodec(directory, trialCodec)
	if err != nil {
		t.Fatal(err)
	}
	pending, boot, _ := newFixture(t)
	if err := store.CommitPristine(pending); err != nil {
		t.Fatal(err)
	}
	observed, err := pending.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Commit(pending.Revision(), observed); err != nil {
		t.Fatal(err)
	}
	// Exit before close or any health decision. The parent reopens the files.
	os.Exit(childExit)
}
