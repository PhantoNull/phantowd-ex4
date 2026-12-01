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

func interruptFallbackPublication(t *testing.T, review Record, running BootObservation) {
	t.Helper()
	if err := os.Mkdir(interruptedFallbackDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(interruptedFallbackDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	data, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(interruptedFallbackDirectory+"/"+currentName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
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
	checkInterruptedFallbackPublication(t, review, running.BootID)
	t.Log("Fallback publication interrupted after rename retained its intent and withheld confirmation.")
}

func TestFallbackPublicationWriterForQEMU(t *testing.T) {
	_, running := syntheticRunningBoot(t, "reopen")
	directory, err := os.Open(interruptedFallbackDirectory)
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
	_, err = journal.ConfirmFallback(review.Revision(), running.TrialID, running.ImageSHA256,
		readyHealth(running.BootID, running.At), time.Second)
	t.Fatalf("fallback confirmation returned before the crash barrier: %v", err)
}

func checkInterruptedFallbackPublication(t *testing.T, review Record, fallbackBootID string) {
	t.Helper()
	directory, err := os.Open(interruptedFallbackDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	currentPath := interruptedFallbackDirectory + "/" + currentName
	intentPath := interruptedFallbackDirectory + "/" + intentName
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
	if _, err := os.Lstat(interruptedFallbackDirectory + "/" + pendingName); !errors.Is(err, os.ErrNotExist) {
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
