// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package updatetrial

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

const interruptedFallbackDirectory = mediaMount + "/interrupted-fallback-trial"
const recoverableFallbackDirectory = mediaMount + "/recoverable-fallback-trial"
const independentFallbackReceipt = mediaMount + "/fallback-publication-receipt.json"
const fallbackRecoveryFixture = "PHANTOWD_FALLBACK_PUBLICATION_RECOVERY_FIXTURE"

func interruptFallbackPublication(t *testing.T, review Record, running BootObservation, recoverable bool) {
	t.Helper()
	path := interruptedFallbackDirectory
	if recoverable {
		path = recoverableFallbackDirectory
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	data, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(path+"/"+currentName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Sync(), file.Close(), directory.Sync()); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(mediaMount)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestFallbackPublicationWriterForQEMU$")
	if recoverable {
		cmd.Env = append(os.Environ(), fallbackRecoveryFixture+"=1")
	}
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	var marker [1]byte
	if _, err := io.ReadFull(output, marker[:]); err != nil || marker[0] != 'K' {
		t.Fatalf("fallback writer did not reach the post-rename barrier: %v", err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	err = cmd.Wait()
	waited = true
	var exited *exec.ExitError
	if !errors.As(err, &exited) || ctx.Err() != nil {
		t.Fatalf("fallback writer did not exit after the fixture kill: %v", err)
	}
	if status, ok := exited.Sys().(syscall.WaitStatus); !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("fallback writer exit was not SIGKILL: %v", exited)
	}
	if reopened, err := OpenJournal(directory); reopened != nil || !errors.Is(err, revisionstore.ErrReview) {
		if reopened != nil {
			reopened.Close()
		}
		t.Fatalf("publication intent did not block reopening the journal: %v", err)
	}
	checkInterruptedFallbackPublication(t, path, review, running.BootID)
	if recoverable {
		recoverFallbackPublication(t, directory, path, review.data.Binding)
	} else {
		t.Log("Fallback publication interrupted after rename retained its intent and withheld confirmation.")
	}
}

func TestFallbackPublicationWriterForQEMU(t *testing.T) {
	_, running := syntheticRunningBoot(t, "reopen")
	path := interruptedFallbackDirectory
	recoverable := os.Getenv(fallbackRecoveryFixture) == "1"
	if recoverable {
		path = recoverableFallbackDirectory
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	review, err := journal.Load()
	if err != nil || review.Phase() != ReviewRequired || review.data.FallbackSHA256 != running.ImageSHA256 {
		t.Fatal("fallback writer did not reopen the reviewed trial", err)
	}
	journal.store.PauseAfterRenameForQEMU(func() {
		if _, err := os.Stdout.Write([]byte{'K'}); err != nil {
			t.Fatal(err)
		}
		_, err := io.Copy(io.Discard, os.Stdin)
		t.Fatalf("fallback writer resumed before termination: %v", err)
	})
	if recoverable {
		_, err = journal.ConfirmFallbackWithReceipt(t.Context(), review.Revision(), running.TrialID, running.ImageSHA256,
			readyHealth(running.BootID, running.At), time.Second, saveFallbackPublicationReceipt)
	} else {
		_, err = journal.ConfirmFallback(review.Revision(), running.TrialID, running.ImageSHA256,
			readyHealth(running.BootID, running.At), time.Second)
	}
	t.Fatalf("fallback confirmation returned before the crash barrier: %v", err)
}

func checkInterruptedFallbackPublication(t *testing.T, path string, review Record, fallbackBootID string) {
	t.Helper()
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	currentPath := path + "/" + currentName
	intentPath := path + "/" + intentName
	currentInfo, intentInfo := reviewStat(t, currentPath), reviewStat(t, intentPath)
	readCurrent := func() ([]byte, error) {
		fd, err := unix.Open(currentPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOATIME|unix.O_NOFOLLOW, 0)
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(fd), currentName)
		data, err := io.ReadAll(io.LimitReader(file, MaxRecordBytes+1))
		return data, errors.Join(err, file.Close())
	}
	before, err := readCurrent()
	if err != nil {
		t.Fatal(err)
	}
	replaced, err := Decode(before)
	if err != nil || replaced.Phase() != FallbackConfirmed || replaced.reviewedCandidate() != review ||
		replaced.data.FallbackBootID != fallbackBootID {
		t.Fatalf("replacement did not retain the candidate review and the interrupted fallback boot: %v", err)
	}
	if info, err := os.Lstat(intentPath); err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
		t.Fatalf("publication intent was lost or changed: %v", err)
	}
	if _, err := os.Lstat(path + "/" + pendingName); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("post-rename fixture still has a pending record: %v", err)
	}
	options := ReviewOptions{CompareCurrentBoot: true, ExpectedCandidateSHA256: review.data.CandidateSHA256,
		ExpectedFallbackSHA256: review.data.FallbackSHA256}
	report, err := InspectReviewWithOptions(t.Context(), directory, options)
	want := ReviewReport{SchemaVersion: 1, State: "publication-intent", ReviewRequired: true,
		RunningBoot: "unavailable", ExpectedImageBinding: "unavailable"}
	if err != nil || report != want {
		t.Fatalf("review exposed a usable fallback confirmation despite the intent: %+v, %v", report, err)
	}
	if fixtureReviewCLIEnabled(t) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		output, err := runFixtureReviewCLI(ctx, directory, options.ExpectedCandidateSHA256, options.ExpectedFallbackSHA256)
		var cli ReviewReport
		if decodeErr := json.Unmarshal(output, &cli); err != nil || decodeErr != nil || cli != want {
			t.Fatalf("packaged fallback CLI lost the interrupted publication evidence: %+v, %v", cli, errors.Join(err, decodeErr))
		}
		t.Log("Packaged fallback CLI required review with no usable image binding while publication intent remained.")
	}
	after, err := readCurrent()
	if err != nil || string(after) != string(before) || reviewStat(t, currentPath) != currentInfo || reviewStat(t, intentPath) != intentInfo {
		t.Fatal("diagnostics changed the retained fallback publication evidence", err)
	}
}

func saveFallbackPublicationReceipt(approved Record) error {
	encoded, err := json.Marshal(approved)
	if err != nil {
		return err
	}
	parent, err := os.Open(mediaMount)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(independentFallbackReceipt, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.Join(err, parent.Close())
	}
	_, err = file.Write(encoded)
	return errors.Join(err, file.Sync(), file.Close(), parent.Sync(), parent.Close())
}

func recoverFallbackPublication(t *testing.T, directory *os.File, path string, binding Binding) {
	t.Helper()
	encoded, err := os.ReadFile(independentFallbackReceipt)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	currentPath := path + "/" + currentName
	before, err := os.Stat(currentPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	_, running := syntheticRunningBoot(t, "reopen")
	health := readyHealth(running.BootID, running.At)
	stale := readyHealth(running.BootID, approved.data.FallbackConfirmedAt-time.Nanosecond)
	if err := ReconcilePublishedFallback(ctx, directory, approved, binding, running.ImageSHA256, stale, time.Second); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("recovery reused readiness from before the receipt: %v", err)
	}
	intentPath := path + "/" + intentName
	intent := reviewStat(t, intentPath)
	reads := 0
	expiringBoot := func() (string, time.Duration, error) {
		reads++
		if reads == 1 {
			return running.BootID, running.At, nil
		}
		return running.BootID, running.At + 2*time.Second, nil
	}
	if err := reconcilePublishedFallback(ctx, directory, approved, binding, running.ImageSHA256, health, time.Second,
		expiringBoot); !errors.Is(err, ErrHealthPending) || reads != 2 || reviewStat(t, intentPath) != intent {
		t.Fatalf("recovery retired intent after readiness expired: reads=%d err=%v", reads, err)
	}
	t.Log("Expired readiness retained the fallback publication intent for review.")
	if err := ReconcilePublishedFallback(ctx, directory, approved, binding, binding.CandidateSHA256, health, time.Second); !errors.Is(err, ErrTransition) {
		t.Fatalf("recovery accepted the candidate as the running fallback: %v", err)
	}
	wrong := approved
	wrong.data.FallbackConfirmedAt--
	if err := ReconcilePublishedFallback(ctx, directory, wrong, binding, running.ImageSHA256, health, time.Second); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("recovery accepted an approval for different record bytes: %v", err)
	}
	for range 2 {
		_, running = syntheticRunningBoot(t, "reopen")
		health = readyHealth(running.BootID, running.At)
		if err := ReconcilePublishedFallback(ctx, directory, approved, binding, running.ImageSHA256, health, time.Second); err != nil {
			t.Fatal(err)
		}
	}
	after, statErr := os.Stat(currentPath)
	current, readErr := os.ReadFile(currentPath)
	if statErr != nil || readErr != nil || !os.SameFile(before, after) || string(current) != string(encoded) {
		t.Fatal("recovery changed the published fallback record", errors.Join(statErr, readErr))
	}
	if _, err := os.Lstat(path + "/" + intentName); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("successful recovery retained its intent", err)
	}
	report, err := InspectRunningBoot(ctx, directory)
	if err != nil || report.RuntimeStatus() != StatusFallbackConfirmed || report.Revision != approved.Revision() {
		t.Fatalf("normal status did not resume the confirmed fallback: %+v, %v", report, err)
	}
	verifyRunningFallbackCLI(t, directory, approved, path, "same-boot")
	t.Log("Fallback publication recovered from an independent receipt and fresh readiness on the same boot.")
}
