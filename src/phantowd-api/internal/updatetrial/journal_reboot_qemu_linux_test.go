//go:build linux && qemu

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const bootTrialDirectory = mediaMount + "/retained-boot-trial"

func syntheticRunningBoot(t *testing.T, phase string) (Record, BootObservation) {
	t.Helper()
	requireSyntheticTrialMediaMode(t, phase == "audit")
	line, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.Contains(" "+strings.TrimSpace(string(line))+" ", " phantowd_update_trial_reboot="+phase+" ") {
		t.Skip("dedicated multi-boot fixture phase only")
	}
	id, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || len(id) != 37 {
		t.Fatal("cannot read the fixture kernel boot identity", err)
	}
	var clock unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock); err != nil || clock.Nano() <= 0 {
		t.Fatal("cannot observe elapsed time in the fixture boot", err)
	}
	record, boot, _ := newFixture(t)
	record = bindTrialFixtureImages(t, string(line), phase, record)
	boot.ImageSHA256 = record.data.CandidateSHA256
	if phase != "seed" {
		boot.ImageSHA256 = record.data.FallbackSHA256
	}
	boot.BootID = strings.ReplaceAll(strings.TrimSpace(string(id)), "-", "")
	boot.At = time.Duration(clock.Nano())
	if !boot.valid() {
		t.Fatal("invalid fixture boot")
	}
	return record, boot
}

func revisionStoreFixturePath(name string) string {
	directory := os.Getenv("PHANTOWD_REVISIONSTORE_FIXTURE_DIR")
	if directory == "" {
		directory = "/usr/sbin"
	}
	return filepath.Join(directory, "phantowd-revisionstore-media-"+name)
}

func bindTrialFixtureImages(t *testing.T, commandLine, phase string, record Record) Record {
	t.Helper()
	const prefix = "phantowd_update_trial_images="
	var bindings []string
	for _, field := range strings.Fields(commandLine) {
		if value, found := strings.CutPrefix(field, prefix); found {
			bindings = append(bindings, value)
		}
	}
	identity, err := os.ReadFile(revisionStoreFixturePath("boot-set-sha256"))
	if len(bindings) == 0 && errors.Is(err, os.ErrNotExist) {
		return record
	}
	if len(bindings) != 1 || err != nil {
		t.Fatalf("expected one fixture image binding and its boot set witness: %v", err)
	}
	candidate, fallback, ok := strings.Cut(bindings[0], ":")
	if !ok || !nonzeroHex(candidate, 64) || !nonzeroHex(fallback, 64) || candidate == fallback {
		t.Fatal("invalid candidate and fallback image digests")
	}
	expected := candidate
	if phase != "seed" {
		expected = fallback
	}
	if string(identity) != expected+"\n" {
		t.Fatal("booted fixture witness does not match the selected archive boot set")
	}
	binding := record.data.Binding
	binding.CandidateSHA256, binding.FallbackSHA256 = candidate, fallback
	record, err = NewPending(binding)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Verified %s witness for archive boot set SHA-256 %s", phase, expected)
	return record
}

func TestPersistTrialBeforeGuestReset(t *testing.T) {
	legacy, boot := syntheticRunningBoot(t, "seed")
	verifyFallbackTrialReader(t, legacy.data.Binding)
	pending, err := NewPendingWithHealthDeadline(legacy.data.Binding, boot.At+30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(bootTrialDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(unobservedTrialDirectory, 0700); err != nil {
		t.Fatal(err)
	}
	// Persist the new journal directory as well as the journal entries.
	parent, err := os.Open(mediaMount)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(parent.Sync(), parent.Close()); err != nil {
		t.Fatal(err)
	}
	directory, journal := openTrialDirectory(t, bootTrialDirectory)
	defer directory.Close()
	defer journal.Close()
	if err := journal.Begin(pending); err != nil {
		t.Fatal(err)
	}
	observed, err := journal.ObserveBoot(pending.Revision(), boot.TrialID, boot.ImageSHA256)
	if err != nil || observed.Phase() != BootObserved || observed.data.BootID != boot.BootID || observed.data.ObservedAt < boot.At {
		t.Fatal("current boot was not observed", err)
	}
	mixed := readyHealth(observed.data.BootID, observed.data.ObservedAt)
	mixed.Storage.BootID = strings.Repeat("4", 32)
	if _, err := journal.ConfirmHealth(observed.Revision(), boot.TrialID, boot.ImageSHA256, mixed, time.Second); !errors.Is(err, ErrHealthPending) {
		t.Fatal("mixed-boot storage evidence advanced the trial", err)
	}
	t.Log("Storage readiness from a different boot left the trial pending for confirmation.")
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := InspectRunningBoot(context.Background(), directory)
	if err != nil || report.State != "current-record" || report.Revision != 2 || report.Phase != BootObserved ||
		report.RunningBoot != "same-boot" || report.HealthDeadlineStatus != "open" || report.ReviewRequired {
		t.Fatalf("boot observation is not ready to survive reset: %+v, %v", report, err)
	}
	t.Log("Running-boot diagnostic matched the recorded boot without advancing the journal.")
	persistUnobservedTrial(t, legacy.data.Binding, boot)
}

func TestTrialAfterGuestResetRetainsOriginalBoot(t *testing.T) {
	pending, boot := syntheticRunningBoot(t, "reopen")
	directory, journal := openTrialDirectory(t, bootTrialDirectory)
	defer directory.Close()
	defer journal.Close()
	retained, err := journal.Load()
	if err != nil || retained.Phase() != BootObserved || retained.Revision() != 2 ||
		retained.data.Binding != pending.data.Binding || retained.data.BootID == boot.BootID || retained.data.HealthDeadline <= 0 {
		t.Fatal("original trial and distinct kernel boot were not retained", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := InspectRunningBoot(context.Background(), directory)
	if err != nil || report.Phase != BootObserved || report.Revision != 2 ||
		report.RunningBoot != "different-boot" || report.HealthDeadlineStatus != "unavailable" || !report.ReviewRequired || report.Reason != "" {
		t.Fatalf("running-boot diagnostic missed a retained observation: %+v, %v", report, err)
	}
	journal, err = OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	afterReview, err := journal.Load()
	if err != nil || afterReview != retained {
		t.Fatal("read-only diagnostic changed the retained record", err)
	}
	t.Log("Running-boot diagnostic found a different boot without advancing the journal.")
	allReady := readyHealth(retained.data.BootID, retained.data.ObservedAt)
	review, err := journal.ConfirmHealth(retained.Revision(), boot.TrialID, retained.data.CandidateSHA256, allReady, time.Second)
	if err != nil || review.Phase() != ReviewRequired || review.Reason() != BootMismatch ||
		review.data.BootID != retained.data.BootID || review.data.ObservedAt != retained.data.ObservedAt ||
		review.data.Binding != retained.data.Binding || review.data.HealthDeadline != retained.data.HealthDeadline {
		t.Fatal("new boot did not preserve the original trial in review", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	report, err = InspectRunningBoot(context.Background(), directory)
	if err != nil || !report.ReviewRequired || report.Revision != 3 || report.Phase != ReviewRequired ||
		report.Reason != BootMismatch || report.RunningBoot != "different-boot" {
		t.Fatalf("read-only review lost the boot mismatch: %+v, %v", report, err)
	}
	if _, err := review.ConfirmHealth(boot, allReady, time.Second); !errors.Is(err, ErrTransition) {
		t.Fatal("terminal review accepted new health", err)
	}
	t.Log("Journal refused replayed ready health from the prior kernel boot and retained the original record in review.")

	recoveryJournal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer recoveryJournal.Close()
	if _, err := recoveryJournal.ConfirmFallback(review.Revision(), boot.TrialID, boot.ImageSHA256, allReady, time.Second); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("fallback accepted candidate health from the prior boot: %v", err)
	}
	_, running := syntheticRunningBoot(t, "reopen")
	fallbackHealth := readyHealth(running.BootID, running.At)
	if _, err := recoveryJournal.ConfirmFallback(review.Revision(), boot.TrialID, review.data.CandidateSHA256, fallbackHealth, time.Second); !errors.Is(err, ErrTransition) {
		t.Fatalf("fallback accepted the candidate image identity: %v", err)
	}
	interruptFallbackPublication(t, review, running, leaveFallbackIntent)
	interruptFallbackPublication(t, review, running, finishFallback)
	for _, mode := range []string{retainFallbackStage, restoreTrialReview} {
		t.Run(mode, func(t *testing.T) {
			interruptFallbackPublication(t, review, running, mode)
		})
	}
	_, running = syntheticRunningBoot(t, "reopen")
	fallbackHealth = readyHealth(running.BootID, running.At)
	fallback, err := recoveryJournal.ConfirmFallback(review.Revision(), running.TrialID, running.ImageSHA256, fallbackHealth, time.Second)
	if err != nil || fallback.Phase() != FallbackConfirmed || fallback.Reason() != BootMismatch ||
		fallback.data.FallbackBootID != running.BootID || fallback.reviewedCandidate() != review {
		t.Fatalf("fallback proof lost the candidate review: %+v, %v", fallback, err)
	}
	if err := recoveryJournal.Close(); err != nil {
		t.Fatal(err)
	}
	report, err = InspectRunningBoot(context.Background(), directory)
	if err != nil || report.Phase != FallbackConfirmed || report.Reason != BootMismatch ||
		report.RunningBoot != "same-boot" || report.ReviewRequired || report.Revision != fallback.Revision() {
		t.Fatalf("durable review missed the confirmed fallback boot: %+v, %v", report, err)
	}
	verifyRunningFallbackCLI(t, directory, fallback, bootTrialDirectory, "same-boot")
	confirmUnobservedFallback(t, pending.data.Binding)
}

func TestRetainedFallbackAfterAnotherBootRequiresReview(t *testing.T) {
	pending, boot := syntheticRunningBoot(t, "audit")
	directory, err := os.Open(bootTrialDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	path := bootTrialDirectory + "/" + currentName
	metadata := reviewStat(t, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	record, err := Decode(before)
	if err != nil || record.Phase() != FallbackConfirmed || record.Revision() != 4 ||
		record.Reason() != BootMismatch || record.data.Binding != pending.data.Binding ||
		record.data.FallbackSHA256 != boot.ImageSHA256 || record.data.FallbackBootID == boot.BootID {
		t.Fatalf("read-only boot did not retain the previous fallback confirmation: %v", err)
	}
	report, err := InspectReviewWithOptions(t.Context(), directory, ReviewOptions{
		CompareCurrentBoot: true, ExpectedCandidateSHA256: record.data.CandidateSHA256,
		ExpectedFallbackSHA256: record.data.FallbackSHA256,
	})
	if err != nil || report.Phase != FallbackConfirmed || report.Reason != BootMismatch ||
		report.Revision != record.Revision() || report.RunningBoot != "different-boot" ||
		report.ExpectedImageBinding != "matched" || !report.ReviewRequired {
		t.Fatalf("prior fallback confirmation did not request review: %+v, %v", report, err)
	}
	verifyRunningFallbackCLI(t, directory, record, bootTrialDirectory, "different-boot")
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) || reviewStat(t, path) != metadata {
		t.Fatal("review on the next boot changed the prior confirmation", err)
	}
	checkInterruptedFallbackPublication(t, interruptedFallbackDirectory, record.reviewedCandidate(), record.data.FallbackBootID)
	t.Log("Read-only reboot retained the interrupted fallback publication and still refused confirmation.")
	recovered, err := os.Open(recoverableFallbackDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	encoded, err := os.ReadFile(independentFallbackReceipt)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := Decode(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReconcilePublishedFallback(t.Context(), recovered, approved, pending.data.Binding, boot.ImageSHA256,
		readyHealth(boot.BootID, boot.At), time.Second); !errors.Is(err, ErrTransition) {
		t.Fatalf("another boot could reuse the previous fallback approval: %v", err)
	}
	t.Log("A new boot could not reuse the previous fallback publication receipt.")
	inspectUnobservedFallback(t, pending.data.Binding, boot)
}

func fixtureReviewCLIEnabled(t *testing.T) bool {
	t.Helper()
	line, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		t.Fatal("cannot read fixture arguments", err)
	}
	return strings.Contains(" "+strings.TrimSpace(string(line))+" ", " phantowd_update_trial_review_cli=1 ")
}

func runFixtureReviewCLI(ctx context.Context, directory *os.File, candidate, fallback string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, revisionStoreFixturePath("api"),
		"--review-update-trial", "--compare-current-boot",
		"--expected-trial-candidate", candidate, "--expected-trial-fallback", fallback)
	cmd.ExtraFiles = []*os.File{directory}
	return cmd.Output()
}

func verifyRunningFallbackCLI(t *testing.T, directory *os.File, record Record, journalPath, relation string) {
	t.Helper()
	if !fixtureReviewCLIEnabled(t) {
		return
	}
	path := journalPath + "/" + currentName
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	metadata := reviewStat(t, path)
	candidate, fallback := record.data.CandidateSHA256, record.data.FallbackSHA256
	preparationRelation := ""
	if record.data.InitialBootID != "" {
		preparationRelation = "different-boot"
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for _, check := range []struct {
		candidate, fallback, binding string
		reviewRequired               bool
	}{
		{candidate, fallback, "matched", relation != "same-boot"},
		{fallback, candidate, "mismatched", true},
	} {
		output, err := runFixtureReviewCLI(ctx, directory, check.candidate, check.fallback)
		if err != nil {
			t.Fatal("ordinary update-trial review command failed", err)
		}
		var report ReviewReport
		if err := json.Unmarshal(output, &report); err != nil || report.State != "current-record" ||
			report.Phase != FallbackConfirmed || report.Reason != record.Reason() || report.Revision != record.Revision() ||
			report.RunningBoot != relation || report.PreparationBoot != preparationRelation ||
			report.ExpectedImageBinding != check.binding || report.ReviewRequired != check.reviewRequired {
			t.Fatalf("ordinary update-trial review lost the fallback evidence: %+v, %v", report, err)
		}
		for _, value := range []string{candidate, fallback, record.data.InitialBootID, record.data.BootID, record.data.FallbackBootID} {
			if value != "" && strings.Contains(string(output), value) {
				t.Fatal("ordinary update-trial review exposed a retained identity")
			}
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(before) || reviewStat(t, path) != metadata {
		t.Fatal("ordinary update-trial review changed the retained journal", err)
	}
	t.Logf("Ordinary RC0 review preserved the retained fallback and reported %s with the expected image binding.", relation)
}

func openTrialDirectory(t *testing.T, path string) (*os.File, *Journal) {
	t.Helper()
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(directory)
	if err != nil {
		directory.Close()
		t.Fatal(err)
	}
	return directory, journal
}
