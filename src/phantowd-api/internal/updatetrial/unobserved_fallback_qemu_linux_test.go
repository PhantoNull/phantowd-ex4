//go:build linux && qemu

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const unobservedTrialDirectory = mediaMount + "/unobserved-candidate-trial"

func unobservedTrialBinding(binding Binding) Binding {
	binding.TrialID = strings.Repeat("6", 32)
	return binding
}

// Review a schema 4 probe on tmpfs before creating either retained trial.
func verifyFallbackTrialReader(t *testing.T, binding Binding) {
	t.Helper()
	if !fixtureReviewCLIEnabled(t) {
		return
	}
	path, err := os.MkdirTemp("/run", "phantowd-fallback-reader-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(path); err != nil {
			t.Error(err)
		}
	})
	directory, journal := openTrialDirectory(t, path)
	defer directory.Close()
	pending, storeErr := journal.BeginFromRunningBoot(binding, time.Minute)
	if err := errors.Join(storeErr, journal.Close()); err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(path, currentName)
	before, err := os.ReadFile(entry)
	if err != nil {
		t.Fatal(err)
	}
	metadata := reviewStat(t, entry)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	output, err := runFixtureReviewCLI(ctx, directory, binding.CandidateSHA256, binding.FallbackSHA256)
	if err != nil {
		t.Fatal("fallback review command cannot read the preparation journal before trial staging", err)
	}
	want := ReviewReport{
		SchemaVersion: 1, State: "current-record", Revision: pending.Revision(), Phase: BootPending,
		RunningBoot: "not-recorded", PreparationBoot: "same-boot", ExpectedImageBinding: "matched",
		CandidateBootObservation: "not-recorded",
	}
	var report ReviewReport
	if err := json.Unmarshal(output, &report); err != nil || report != want {
		t.Fatalf("fallback review command cannot read the preparation journal before trial staging: state=%q, %v", report.State, err)
	}
	after, err := os.ReadFile(entry)
	if err != nil || !bytes.Equal(before, after) || reviewStat(t, entry) != metadata {
		t.Fatal("fallback review command changed its preparation probe", err)
	}
	t.Log("Unobserved candidate: fallback reader verified the preparation format before trial staging.")
}

func persistUnobservedTrial(t *testing.T, binding Binding, boot BootObservation) {
	t.Helper()
	directory, journal := openTrialDirectory(t, unobservedTrialDirectory)
	defer directory.Close()
	defer journal.Close()
	binding = unobservedTrialBinding(binding)
	pending, err := journal.BeginFromRunningBoot(binding, time.Nanosecond)
	if err != nil || pending.data.InitialBootID != boot.BootID || pending.data.BootID != "" || pending.Phase() != BootPending {
		t.Fatalf("could not persist the preparation boot: %+v, %v", pending, err)
	}
	if _, err := journal.ObserveBoot(pending.Revision(), binding.TrialID, binding.CandidateSHA256); !errors.Is(err, ErrTransition) {
		t.Fatalf("preparation kernel was accepted as the candidate: %v", err)
	}
	if retained, err := journal.Load(); err != nil || retained != pending {
		t.Fatalf("refusal changed the pending trial: %+v, %v", retained, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := InspectRunningBoot(t.Context(), directory)
	if err != nil || report.PreparationBoot != "same-boot" || report.RunningBoot != "not-recorded" ||
		report.RuntimeStatus() != StatusAwaitingConfirmation {
		t.Fatalf("unexpected preparation boot review: %+v, %v", report, err)
	}
	t.Log("Unobserved candidate: review distinguished the running preparation boot from an unrecorded candidate.")
	t.Log("Unobserved candidate: persisted the preparation boot before reset.")
}

func confirmUnobservedFallback(t *testing.T, binding Binding) {
	t.Helper()
	_, running := syntheticRunningBoot(t, "reopen")
	directory, journal := openTrialDirectory(t, unobservedTrialDirectory)
	defer directory.Close()
	defer journal.Close()
	binding = unobservedTrialBinding(binding)
	pending, err := journal.Load()
	if err != nil || pending.Phase() != BootPending || pending.data.Binding != binding ||
		pending.data.InitialBootID == running.BootID || pending.data.BootID != "" {
		t.Fatalf("reset lost the pending trial or the preparation boot: %+v, %v", pending, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	report, err := InspectReviewWithOptions(t.Context(), directory, ReviewOptions{
		CompareCurrentBoot: true, ExpectedCandidateSHA256: binding.CandidateSHA256,
		ExpectedFallbackSHA256: binding.FallbackSHA256,
	})
	if err != nil || report.Phase != BootPending || report.Reason != "" || report.HealthDeadlineStatus != "expired" ||
		report.PreparationBoot != "different-boot" || report.RunningBoot != "not-recorded" ||
		report.ExpectedImageBinding != "matched" || report.RuntimeStatus() != StatusCandidateBootUnrecorded {
		t.Fatalf("second kernel did not show the overdue unobserved trial: %+v, %v", report, err)
	}
	journal, err = OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if retained, err := journal.Load(); err != nil || retained != pending {
		t.Fatalf("deadline inspection changed the pending trial: %+v, %v", retained, err)
	}
	review, err := journal.MarkUnobservedAfterDeadline(pending.Revision())
	if err != nil || review.Reason() != Interrupted || review.data.BootID != "" {
		t.Fatalf("interruption did not retain the unobserved candidate: %+v, %v", review, err)
	}
	t.Log("Unobserved candidate: the later kernel recorded deadline review without a candidate boot.")
	stale := readyHealth(pending.data.InitialBootID, running.At)
	if _, err := journal.ConfirmFallback(review.Revision(), binding.TrialID, running.ImageSHA256, stale, time.Second); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("fallback accepted health from the preparation boot: %v", err)
	}
	fresh := readyHealth(running.BootID, running.At)
	confirmed, err := journal.ConfirmFallback(review.Revision(), binding.TrialID, running.ImageSHA256, fresh, time.Second)
	if err != nil || confirmed.Phase() != FallbackConfirmed || confirmed.reviewedCandidate() != review ||
		confirmed.data.FallbackBootID != running.BootID {
		t.Fatalf("fallback did not retain the review and the new boot: %+v, %v", confirmed, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	verifyRunningFallbackCLI(t, directory, confirmed, unobservedTrialDirectory, "same-boot")
	t.Log("Unobserved candidate: fallback confirmed on a distinct boot after rejecting stale health.")
}

func inspectUnobservedFallback(t *testing.T, binding Binding, running BootObservation) {
	t.Helper()
	directory, err := os.Open(unobservedTrialDirectory)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	path := unobservedTrialDirectory + "/" + currentName
	metadata := reviewStat(t, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	record, err := Decode(before)
	if err != nil || record.Phase() != FallbackConfirmed || record.Revision() != 3 || record.Reason() != Interrupted ||
		record.data.Binding != unobservedTrialBinding(binding) || record.data.FallbackBootID == running.BootID ||
		record.data.BootID != "" {
		t.Fatalf("read-only boot lost the confirmation or fabricated a candidate boot: %+v, %v", record, err)
	}
	report, err := InspectRunningBoot(t.Context(), directory)
	if err != nil || report.Phase != FallbackConfirmed || report.Reason != Interrupted ||
		report.RunningBoot != "different-boot" || report.PreparationBoot != "different-boot" || !report.ReviewRequired {
		t.Fatalf("historic fallback confirmation did not request review: %+v, %v", report, err)
	}
	verifyRunningFallbackCLI(t, directory, record, unobservedTrialDirectory, "different-boot")
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) || reviewStat(t, path) != metadata {
		t.Fatal("read-only review changed the retained confirmation", err)
	}
	t.Log("Unobserved candidate: read-only reboot preserved the fallback confirmation and required review.")
}
