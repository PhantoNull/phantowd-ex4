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
