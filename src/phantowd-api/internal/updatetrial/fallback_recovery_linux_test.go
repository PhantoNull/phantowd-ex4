// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

func TestRetainUnpublishedFallbackKeepsCandidateReview(t *testing.T) {
	const stageName, markerName = "approved-attempt.stage", "approved-attempt.intent"
	for _, state := range []struct {
		name          string
		intent, moved bool
	}{
		{name: "incomplete stage"},
		{name: "synced intent", intent: true},
		{name: "stage already retained", intent: true, moved: true},
	} {
		t.Run(state.name, func(t *testing.T) {
			path, directory := testDirectory(t)
			evidencePath, evidence := testDirectory(t)
			initial, _, _ := newFixture(t)
			binding := initial.data.Binding
			pending, err := newPending(binding, initialBootSchema, time.Minute, strings.Repeat("a", 32))
			if err != nil {
				t.Fatal(err)
			}
			review, err := pending.MarkInterrupted()
			if err != nil {
				t.Fatal(err)
			}
			boot := BootObservation{TrialID: binding.TrialID, ImageSHA256: binding.FallbackSHA256,
				BootID: strings.Repeat("b", 32), At: 2 * time.Second}
			approved, err := review.ConfirmFallback(boot, readyHealth(boot.BootID, boot.At), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			reviewBytes, err := json.Marshal(review)
			if err != nil {
				t.Fatal(err)
			}
			stageBytes, err := json.Marshal(approved)
			if err != nil {
				t.Fatal(err)
			}
			if !state.intent {
				stageBytes = stageBytes[:16]
			}
			currentPath := filepath.Join(path, currentName)
			stagePath, savedStage := filepath.Join(path, pendingName), filepath.Join(evidencePath, stageName)
			intentPath, savedIntent := filepath.Join(path, intentName), filepath.Join(evidencePath, markerName)
			if state.moved {
				stagePath = savedStage
			}
			originalCurrent := writeTrialEvidence(t, currentPath, reviewBytes)
			originalStage := writeTrialEvidence(t, stagePath, stageBytes)
			var originalIntent os.FileInfo
			if state.intent {
				originalIntent = writeTrialEvidence(t, intentPath, nil)
			}
			wrongBinding := binding
			wrongBinding.FallbackSHA256 = strings.Repeat("f", 64)
			retain := func(receipt Record, selected Binding) error {
				return RetainUnpublishedFallback(t.Context(), directory, evidence, receipt, selected, stageName, markerName)
			}
			if err := retain(approved, wrongBinding); !errors.Is(err, ErrTransition) {
				t.Fatalf("retained evidence under another release binding: %v", err)
			}
			if err := retain(review, binding); !errors.Is(err, ErrTransition) {
				t.Fatalf("accepted a candidate review as a fallback approval: %v", err)
			}
			wrongReview := approved
			wrongReview.data.Reason = BootMismatch
			if err := retain(wrongReview, binding); !errors.Is(err, revisionstore.ErrReview) {
				t.Fatalf("retained evidence without the exact approved current record: %v", err)
			}
			for range 2 {
				if err := retain(approved, binding); err != nil {
					t.Fatal(err)
				}
				checkTrialEvidence(t, currentPath, originalCurrent, reviewBytes)
				checkTrialEvidence(t, savedStage, originalStage, stageBytes)
				if state.intent {
					checkTrialEvidence(t, savedIntent, originalIntent, nil)
				} else if _, err := os.Lstat(savedIntent); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("recovery fabricated a retained intent: %v", err)
				}
			}
			journal, err := OpenJournal(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			if current, err := journal.Load(); err != nil || current != review {
				t.Fatalf("recovery advanced the original candidate review: %+v %v", current, err)
			}
			setFixtureJournalBoot(journal, &boot)
			stale := readyHealth(boot.BootID, boot.At)
			boot.At += 2 * time.Second
			confirm := func(health Health) (Record, error) {
				return journal.ConfirmFallback(review.Revision(), binding.TrialID, binding.FallbackSHA256, health, time.Second)
			}
			if _, err := confirm(stale); !errors.Is(err, ErrHealthPending) {
				t.Fatalf("recovery reused readiness from the interrupted attempt: %v", err)
			}
			fresh, err := confirm(readyHealth(boot.BootID, boot.At))
			if err != nil || fresh.Phase() != FallbackConfirmed || fresh.reviewedCandidate() != review || fresh.data.FallbackConfirmedAt != boot.At {
				t.Fatalf("fresh confirmation did not preserve the candidate review: %+v %v", fresh, err)
			}
			checkTrialEvidence(t, savedStage, originalStage, stageBytes)
		})
	}
}

func TestRestoreUnconfirmedFallbackReviewRequiresIntentAndFreshNextAttempt(t *testing.T) {
	path, directory := testDirectory(t)
	evidencePath, evidence := testDirectory(t)
	initial, boot, _ := newFixture(t)
	initial, err := NewPendingWithHealthDeadline(initial.Binding(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := initial.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	review, err := observed.MarkInterrupted()
	if err != nil {
		t.Fatal(err)
	}
	binding := review.Binding()
	boot.ImageSHA256 = binding.FallbackSHA256
	boot.BootID = strings.Repeat("d", 32)
	approved, err := review.ConfirmFallback(boot, readyHealth(boot.BootID, boot.At), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	approvedBytes, err := json.Marshal(approved)
	if err != nil {
		t.Fatal(err)
	}
	currentPath := filepath.Join(path, currentName)
	current := writeTrialEvidence(t, currentPath, approvedBytes)
	restore := func() error {
		return RestoreUnconfirmedFallbackReview(t.Context(), directory, evidence, approved, binding, "recovery-")
	}
	if err := restore(); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("restoration accepted a completed fallback: %v", err)
	}
	checkTrialEvidence(t, currentPath, current, approvedBytes)
	writeTrialEvidence(t, filepath.Join(path, intentName), nil)
	boot.BootID = strings.Repeat("e", 32)
	readBoot := func() (string, time.Duration, error) { return boot.BootID, boot.At, nil }
	if err := reconcilePublishedFallback(t.Context(), directory, approved, binding, binding.FallbackSHA256,
		readyHealth(boot.BootID, boot.At), time.Second, readBoot); !errors.Is(err, ErrTransition) {
		t.Fatalf("another boot could reconcile the old confirmation: %v", err)
	}
	checkTrialEvidence(t, currentPath, current, approvedBytes)

	firstStage := []byte("previous interrupted restoration")
	firstPath := filepath.Join(evidencePath, "recovery-1")
	first := writeTrialEvidence(t, firstPath, firstStage)
	secondStage := []byte("incomplete restoration")
	second := writeTrialEvidence(t, filepath.Join(path, pendingName), secondStage)
	for range 2 {
		if err := restore(); err != nil {
			t.Fatal(err)
		}
		checkTrialEvidence(t, firstPath, first, firstStage)
		checkTrialEvidence(t, filepath.Join(evidencePath, "recovery-2"), second, secondStage)
	}
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if retained, err := journal.Load(); err != nil || retained != review {
		t.Fatalf("restoration lost the exact candidate review: %+v %v", retained, err)
	}
	setFixtureJournalBoot(journal, &boot)
	stale := readyHealth(approved.data.FallbackBootID, approved.data.FallbackConfirmedAt)
	if _, err := journal.ConfirmFallback(review.Revision(), binding.TrialID, binding.FallbackSHA256, stale, time.Second); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("the fresh attempt accepted retained readiness: %v", err)
	}
	fresh, err := journal.ConfirmFallback(review.Revision(), binding.TrialID, binding.FallbackSHA256,
		readyHealth(boot.BootID, boot.At), time.Second)
	if err != nil || fresh == approved || fresh.reviewedCandidate() != review {
		t.Fatalf("fresh confirmation lost the candidate review or reused the old approval: %+v %v", fresh, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := restore(); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("the old approval could restore over a newer completed fallback: %v", err)
	}
}

func writeTrialEvidence(t *testing.T, path string, contents []byte) os.FileInfo {
	t.Helper()
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func checkTrialEvidence(t *testing.T, path string, original os.FileInfo, contents []byte) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil || !os.SameFile(info, original) || info.Mode() != original.Mode() {
		t.Fatalf("retained evidence inode or mode changed: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != string(contents) {
		t.Fatalf("retained evidence bytes changed: %v", err)
	}
}
