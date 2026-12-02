//go:build linux && qemu

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

const unobservedTrialDirectory = mediaMount + "/unobserved-candidate-trial"

func unobservedTrialBinding(binding Binding) Binding {
	binding.TrialID = strings.Repeat("6", 32)
	return binding
}

func persistUnobservedTrial(t *testing.T, binding Binding, boot BootObservation) {
	t.Helper()
	directory, journal := openTrialDirectory(t, unobservedTrialDirectory)
	defer directory.Close()
	defer journal.Close()
	binding = unobservedTrialBinding(binding)
	pending, err := journal.BeginFromRunningBoot(binding, boot.At+30*time.Second)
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
	review, err := journal.MarkInterrupted(pending.Revision())
	if err != nil || review.Reason() != Interrupted || review.data.BootID != "" {
		t.Fatalf("interruption did not retain the unobserved candidate: %+v, %v", review, err)
	}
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
