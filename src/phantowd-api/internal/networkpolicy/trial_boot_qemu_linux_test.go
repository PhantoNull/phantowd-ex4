// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package networkpolicy

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

const networkTrialMedia = "/run/phantowd-revisionstore-media"
const networkTrialGuestEnv = "PHANTOWD_NETWORK_TRIAL_GUEST"

func requireNetworkTrialMedia(t *testing.T) {
	t.Helper()
	model, err := os.ReadFile("/sys/firmware/devicetree/base/model")
	var mounted, disk unix.Stat_t
	var root, data unix.Statfs_t
	if runtime.GOARCH != "arm" || err != nil || string(model) != "ARM Versatile PB\x00" ||
		unix.Statfs("/", &root) != nil || root.Flags&unix.ST_RDONLY == 0 ||
		unix.Statfs(networkTrialMedia, &data) != nil || data.Type != unix.EXT4_SUPER_MAGIC || data.Blocks*uint64(data.Bsize) > 32<<20 ||
		unix.Stat(networkTrialMedia, &mounted) != nil || unix.Stat("/dev/sdb", &disk) != nil || mounted.Dev != disk.Rdev {
		t.Fatal("expected a disposable Versatile PB trial disk")
	}
}

func openNetworkTrialFixture(t *testing.T, path string) *TrialJournal {
	t.Helper()
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directory.Close() })
	journal, err := OpenTrialJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	return journal
}

func seedNetworkTrialFixture(t *testing.T, path string) *TrialJournal {
	t.Helper()
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal := openNetworkTrialFixture(t, path)
	now, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	previous, candidate := trialPolicies()
	trial, err := NewTrial(previous, candidate, now, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Begin(trial); err != nil {
		t.Fatal(err)
	}
	_, digest, err := trial.Candidate()
	if err != nil {
		t.Fatal(err)
	}
	observed, err := trial.ObserveApplied(now, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Advance(trial.Revision(), observed); err != nil {
		t.Fatal(err)
	}
	return journal
}

func TestNetworkTrialAcrossGuestBoots(t *testing.T) {
	phase := os.Getenv(networkTrialGuestEnv)
	if phase == "" {
		t.Skip("dedicated two-boot fixture")
	}
	requireNetworkTrialMedia(t)
	path := filepath.Join(networkTrialMedia, "network-trial")
	interrupted := filepath.Join(networkTrialMedia, "interrupted-confirmation")
	switch phase {
	case "prepare":
		seedNetworkTrialFixture(t, path)
		writer := seedNetworkTrialFixture(t, interrupted)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		killNetworkTrialConfirmation(t)
		verifyInterruptedNetworkConfirmation(t, interrupted)
	case "recover":
		journal := openNetworkTrialFixture(t, path)
		now, err := ReadTrialClock()
		if err != nil {
			t.Fatal(err)
		}
		trial, err := journal.Load()
		if err != nil || trial.Phase() != TrialApplied || trial.doc.BootID == now.BootID || now.Elapsed >= trial.doc.Deadline {
			t.Fatalf("expected a different boot while the old trial was open: %v", err)
		}
		_, digest, err := trial.Candidate()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := trial.Confirm(now, digest); err == nil {
			t.Fatal("new boot confirmed the old candidate")
		}
		fallback, err := trial.CheckRecovery(now)
		selected, selectionErr := fallback.BootPolicy()
		if err != nil || selectionErr != nil || fallback.Phase() != TrialUsePrevious || selected.Revision != 1 {
			t.Fatalf("restart failed to select the prior policy: %v %v", err, selectionErr)
		}
		if err := journal.Advance(trial.Revision(), fallback); err != nil {
			t.Fatal(err)
		}
		retained, err := journal.Load()
		if err != nil || retained.Phase() != TrialUsePrevious || retained.Revision() != fallback.Revision() {
			t.Fatal("previous selection was not retained", err)
		}
		verifyInterruptedNetworkConfirmation(t, interrupted)
	default:
		t.Fatal("unknown two-boot fixture phase")
	}
}

func killNetworkTrialConfirmation(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNetworkTrialConfirmationWriterForQEMU$")
	cmd.Env = append(os.Environ(), networkTrialGuestEnv+"=confirm-writer")
	output, err := cmd.CombinedOutput()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || ctx.Err() != nil {
		t.Fatalf("confirmation writer did not reach the post-rename kill: %v\n%s", err, output)
	}
	status, ok := exited.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || string(output) != "network trial confirmation renamed\n" {
		t.Fatalf("confirmation writer did not stop at the post-rename barrier: %v\n%s", err, output)
	}
}

func TestNetworkTrialConfirmationWriterForQEMU(t *testing.T) {
	if os.Getenv(networkTrialGuestEnv) != "confirm-writer" {
		t.Skip("dedicated post-rename fixture")
	}
	requireNetworkTrialMedia(t)
	journal := openNetworkTrialFixture(t, filepath.Join(networkTrialMedia, "interrupted-confirmation"))
	trial, err := journal.Load()
	if err != nil || trial.Phase() != TrialApplied {
		t.Fatal("missing observed candidate", err)
	}
	now, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := trial.Candidate()
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := trial.Confirm(now, digest)
	if err != nil {
		t.Fatal(err)
	}
	journal.store.PauseAfterRenameForQEMU(func() {
		if _, err := os.Stdout.WriteString("network trial confirmation renamed\n"); err != nil {
			t.Fatal(err)
		}
		if err := unix.Kill(unix.Getpid(), unix.SIGKILL); err != nil {
			t.Fatal(err)
		}
		t.Fatal("confirmation writer survived SIGKILL")
	})
	t.Fatalf("confirmation returned before the crash barrier: %v", journal.Advance(trial.Revision(), confirmed))
}

func verifyInterruptedNetworkConfirmation(t *testing.T, path string) {
	t.Helper()
	file, err := os.Open(filepath.Join(path, "network-trial.json"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := decodeTrial(file)
	if err := errors.Join(err, file.Close()); err != nil || record.Phase() != TrialConfirmed || record.Revision() != 3 {
		t.Fatal("replacement lacks the interrupted confirmation", err)
	}
	intent, err := os.Lstat(filepath.Join(path, "network-trial.intent"))
	if err != nil || !intent.Mode().IsRegular() || intent.Size() != 0 {
		t.Fatal("missing retained publication intent", err)
	}
	if _, err := os.Lstat(filepath.Join(path, "network-trial.pending")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("interruption occurred before replacement", err)
	}
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if journal, err := OpenTrialJournal(dir); journal != nil || !errors.Is(err, revisionstore.ErrReview) {
		if journal != nil {
			_ = journal.Close()
		}
		t.Fatal("retained intent did not block replay on reopen", err)
	}
}
