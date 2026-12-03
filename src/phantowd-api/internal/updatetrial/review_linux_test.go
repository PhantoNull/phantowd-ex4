// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

func TestInspectReviewClassifiesWithoutChangingEvidence(t *testing.T) {
	initial, _, _ := newFixture(t)
	interrupted, err := initial.MarkInterrupted()
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(interrupted)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  ReviewReport
	}{
		{"empty", nil, ReviewReport{SchemaVersion: 1, State: "empty-directory"}},
		{"terminal record", map[string]string{currentName: string(record)},
			ReviewReport{SchemaVersion: 1, State: "current-record", ReviewRequired: true, Revision: 2, Phase: ReviewRequired, Reason: Interrupted}},
		{"partial stage", map[string]string{currentName: string(record), pendingName: `{"format":`},
			ReviewReport{SchemaVersion: 1, State: "pending-evidence", ReviewRequired: true}},
		{"intent only", map[string]string{currentName: string(record), intentName: ""},
			ReviewReport{SchemaVersion: 1, State: "publication-intent", ReviewRequired: true}},
		{"intent and stage", map[string]string{currentName: string(record), intentName: "", pendingName: "partial"},
			ReviewReport{SchemaVersion: 1, State: "publication-intent", ReviewRequired: true}},
		{"lone intent", map[string]string{intentName: ""}, ReviewReport{SchemaVersion: 1, State: "publication-intent", ReviewRequired: true}},
		{"invalid record", map[string]string{currentName: "bad"}, ReviewReport{SchemaVersion: 1, State: "invalid-record", ReviewRequired: true}},
		{"unfamiliar evidence", map[string]string{"unfamiliar": "keep", intentName: ""},
			ReviewReport{SchemaVersion: 1, State: "unrecognized-entries", ReviewRequired: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, directory := testDirectory(t)
			stats := map[string]unix.Stat_t{}
			for name, data := range tc.files {
				filename := filepath.Join(path, name)
				if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
				stats[filename] = reviewStat(t, filename)
			}
			stats[path] = reviewStat(t, path)
			report, err := InspectReview(context.Background(), directory)
			if err != nil || report != tc.want {
				t.Fatalf("observed %+v, want %+v: %v", report, tc.want, err)
			}
			for name, before := range stats {
				if reviewStat(t, name) != before {
					t.Fatalf("observation changed %s metadata", filepath.Base(name))
				}
			}
		})
	}
}

func TestInspectReviewRefusesBusyAndUnsafeDirectory(t *testing.T) {
	path, directory := testDirectory(t)
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	if report, err := InspectReview(context.Background(), directory); !errors.Is(err, revisionstore.ErrBusy) || report != (ReviewReport{}) {
		t.Fatalf("live writer allowed an observation: %+v %v", report, err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("unavailable", filepath.Join(path, intentName)); err != nil {
		t.Fatal(err)
	}
	if report, err := InspectReview(context.Background(), directory); !errors.Is(err, revisionstore.ErrUnsafe) || report != (ReviewReport{}) {
		t.Fatalf("unsafe intent accepted: %+v %v", report, err)
	}
}

func reviewStat(t *testing.T, path string) unix.Stat_t {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestRuntimeTrialStatusRequiresCurrentBootForConfirmation(t *testing.T) {
	for _, trial := range []struct {
		report ReviewReport
		want   RuntimeStatus
	}{
		{ReviewReport{State: "empty-directory"}, StatusNoTrial},
		{ReviewReport{State: "publication-intent", ReviewRequired: true}, StatusPublicationInterrupted},
		{ReviewReport{State: "pending-evidence", ReviewRequired: true}, StatusReviewRequired},
		{ReviewReport{State: "current-record", Phase: BootPending, CandidateBootObservation: "not-recorded"}, StatusAwaitingConfirmation},
		{ReviewReport{State: "current-record", Phase: BootObserved, ReviewRequired: true}, StatusReviewRequired},
		{ReviewReport{State: "current-record", Phase: ReviewRequired, Reason: HealthDeadlineExpired, ReviewRequired: true}, StatusCandidateConfirmationExpired},
		{ReviewReport{State: "current-record", Phase: HealthConfirmed, RunningBoot: "same-boot"}, StatusCandidateConfirmed},
		{ReviewReport{State: "current-record", Phase: FallbackConfirmed, RunningBoot: "same-boot", CandidateBootObservation: "not-recorded"}, StatusFallbackConfirmed},
		{ReviewReport{State: "current-record", Phase: FallbackConfirmed, RunningBoot: "different-boot", ReviewRequired: true}, StatusFallbackConfirmationHistorical},
		{ReviewReport{State: "current-record", Phase: FallbackConfirmed, RunningBoot: "unavailable", ReviewRequired: true}, StatusReviewRequired},
		{ReviewReport{State: "current-record", Phase: FallbackConfirmed, RunningBoot: "different-boot", ExpectedImageBinding: "mismatched", ReviewRequired: true}, StatusReviewRequired},
		{ReviewReport{State: "current-record", Phase: HealthConfirmed}, StatusUnavailable},
	} {
		if got := trial.report.RuntimeStatus(); got != trial.want || got.Label() == "" {
			t.Errorf("unexpected projection for %+v: %s (%d), want %s", trial.report, got.Label(), got, trial.want.Label())
		}
	}
}

func TestInspectReviewBootRelation(t *testing.T) {
	pending, boot, health := newFixture(t)
	observed, err := pending.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	boot.At = health.Management.At
	confirmed, err := observed.ConfirmHealth(boot, health, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	other := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	deadlined, err := NewPendingWithHealthDeadline(pending.data.Binding, boot.At+time.Second)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := deadlined.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	interrupted, err := candidate.MarkInterrupted()
	if err != nil {
		t.Fatal(err)
	}
	fallbackBoot := BootObservation{
		TrialID: boot.TrialID, ImageSHA256: pending.data.FallbackSHA256, BootID: other, At: 2 * time.Second,
	}
	fallback, err := interrupted.ConfirmFallback(fallbackBoot, readyHealth(other, fallbackBoot.At), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, running, relation string
		input                   Record
		wantReview              bool
	}{
		{"pending", boot.BootID, "not-recorded", pending, false},
		{"same", boot.BootID, "same-boot", observed, false},
		{"different", other, "different-boot", observed, true},
		{"unavailable", "", "unavailable", observed, true},
		{"confirmed candidate same boot", boot.BootID, "same-boot", confirmed, false},
		{"confirmed candidate after restart", other, "different-boot", confirmed, true},
		{"confirmed candidate boot unavailable", "", "unavailable", confirmed, true},
		{"confirmed fallback same boot", other, "same-boot", fallback, false},
		{"confirmed fallback after restart", strings.Repeat("b", 32), "different-boot", fallback, true},
		{"confirmed fallback boot unavailable", "", "unavailable", fallback, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, directory := testDirectory(t)
			entry := filepath.Join(path, currentName)
			data, err := json.Marshal(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(entry, data, 0600); err != nil {
				t.Fatal(err)
			}
			before := reviewStat(t, entry)
			report, err := inspectReview(context.Background(), directory,
				func() (string, time.Duration) { return tc.running, boot.At }, ReviewOptions{})
			if err != nil || report.RunningBoot != tc.relation || report.PreparationBoot != "" || report.ReviewRequired != tc.wantReview ||
				report.Revision != tc.input.Revision() || report.Phase != tc.input.Phase() || report.Reason != tc.input.Reason() {
				t.Fatalf("unexpected running boot observation: %+v, %v", report, err)
			}
			if reviewStat(t, entry) != before {
				t.Fatal("boot comparison changed the retained record metadata")
			}
			offline, err := InspectReview(context.Background(), directory)
			if err != nil || offline.RunningBoot != "" || offline.ReviewRequired || offline.Phase != tc.input.Phase() {
				t.Fatalf("offline review lost the historical record: %+v, %v", offline, err)
			}
		})
	}
}

func TestInspectDeadlineWithoutChangingTheJournal(t *testing.T) {
	legacy, boot, _ := newFixture(t)
	deadline := 6 * time.Second
	initial, err := NewPendingWithHealthDeadline(legacy.data.Binding, deadline)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := initial.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	path, directory := testDirectory(t)
	entry := filepath.Join(path, currentName)
	encoded, err := json.Marshal(observed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(entry, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	before := reviewStat(t, entry)
	for _, sample := range []struct {
		bootID, status string
		elapsed        time.Duration
		runtime        RuntimeStatus
	}{
		{boot.BootID, "open", deadline - time.Nanosecond, StatusAwaitingConfirmation},
		{boot.BootID, "expired", deadline, StatusCandidateConfirmationExpired},
		{boot.BootID, "unavailable", boot.At - time.Nanosecond, StatusReviewRequired},
		{strings.Repeat("a", 32), "unavailable", deadline, StatusReviewRequired},
	} {
		report, err := inspectReview(context.Background(), directory,
			func() (string, time.Duration) { return sample.bootID, sample.elapsed }, ReviewOptions{})
		if err != nil || report.Phase != BootObserved || report.Reason != "" ||
			report.HealthDeadlineStatus != sample.status || report.ReviewRequired != (sample.status != "open") ||
			report.RuntimeStatus() != sample.runtime {
			t.Fatalf("unexpected deadline observation: %+v, %v", report, err)
		}
	}
	offline, err := InspectReview(context.Background(), directory)
	if err != nil || offline.HealthDeadlineStatus != "" || offline.ReviewRequired || reviewStat(t, entry) != before {
		t.Fatalf("offline deadline diagnostic changed evidence: %+v, %v", offline, err)
	}
}

func TestInspectReviewExpectedImages(t *testing.T) {
	legacy, boot, _ := newFixture(t)
	pending, err := NewPendingWithHealthDeadline(legacy.data.Binding, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := pending.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	candidate, fallback := observed.data.CandidateSHA256, observed.data.FallbackSHA256
	for _, tc := range []struct {
		name, candidate, fallback, binding string
		intent, reviewRequired             bool
	}{
		{"matched", candidate, fallback, "matched", false, false},
		{"swapped", fallback, candidate, "mismatched", false, true},
		{"wrong fallback", candidate, strings.Repeat("a", 64), "mismatched", false, true},
		{"interrupted publication", candidate, fallback, "unavailable", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, directory := testDirectory(t)
			entry := filepath.Join(path, currentName)
			data, err := json.Marshal(observed)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(entry, data, 0600); err != nil {
				t.Fatal(err)
			}
			if tc.intent {
				if err := os.WriteFile(filepath.Join(path, intentName), nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := reviewStat(t, entry)
			options := ReviewOptions{ExpectedCandidateSHA256: tc.candidate, ExpectedFallbackSHA256: tc.fallback}
			report, err := inspectReview(context.Background(), directory,
				func() (string, time.Duration) { return boot.BootID, boot.At }, options)
			if err != nil || report.ExpectedImageBinding != tc.binding || report.ReviewRequired != tc.reviewRequired {
				t.Fatalf("unexpected image comparison: %+v, %v", report, err)
			}
			if !tc.intent && (report.Phase != BootObserved || report.HealthDeadlineStatus != "open" || report.Reason != "") {
				t.Fatalf("image comparison changed the reported boot phase or deadline: %+v", report)
			}
			if tc.intent && (report.State != "publication-intent" || report.Revision != 0) {
				t.Fatalf("image comparison bypassed a retained intent: %+v", report)
			}
			encoded, err := json.Marshal(report)
			if err != nil || strings.Contains(string(encoded), candidate) || strings.Contains(string(encoded), fallback) ||
				reviewStat(t, entry) != before {
				t.Fatal("image comparison exposed or altered retained evidence", err)
			}
		})
	}
	for _, options := range []ReviewOptions{
		{ExpectedCandidateSHA256: candidate},
		{ExpectedFallbackSHA256: fallback},
		{ExpectedCandidateSHA256: candidate, ExpectedFallbackSHA256: candidate},
		{ExpectedCandidateSHA256: strings.Repeat("A", 64), ExpectedFallbackSHA256: fallback},
	} {
		if report, err := InspectReviewWithOptions(context.Background(), nil, options); !errors.Is(err, ErrInvalid) || report != (ReviewReport{}) {
			t.Fatalf("invalid expected images reached journal observation: %+v, %v", report, err)
		}
	}
}

func TestInspectReviewExpectedImagesWithoutJournal(t *testing.T) {
	_, directory := testDirectory(t)
	options := ReviewOptions{
		CompareCurrentBoot:      true,
		ExpectedCandidateSHA256: strings.Repeat("b", 64),
		ExpectedFallbackSHA256:  strings.Repeat("c", 64),
	}
	report, err := InspectReviewWithOptions(context.Background(), directory, options)
	if err != nil || report.State != "empty-directory" || !report.ReviewRequired ||
		report.ExpectedImageBinding != "unavailable" || report.RunningBoot != "not-recorded" ||
		report.RuntimeStatus() != StatusReviewRequired {
		t.Fatalf("missing journal did not require review for the expected pair: %+v, %v", report, err)
	}
}

func TestInspectReviewReportsUnrecordedCandidateWithoutChangingState(t *testing.T) {
	legacy, boot, _ := newFixture(t)
	initialID := strings.Repeat("a", 32)
	pending, err := newPending(legacy.data.Binding, initialBootSchema, 10*time.Second, initialID)
	if err != nil {
		t.Fatal(err)
	}
	review, err := pending.MarkInterrupted()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	path, directory := testDirectory(t)
	recordPath := filepath.Join(path, currentName)
	if err := os.WriteFile(recordPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	before := reviewStat(t, recordPath)
	report, err := InspectReview(t.Context(), directory)
	if err != nil || !report.ReviewRequired || report.Reason != Interrupted ||
		report.PreparationBoot != "" || report.CandidateBootObservation != "not-recorded" ||
		report.RuntimeStatus() != StatusCandidateBootUnrecorded {
		t.Fatalf("unrecorded candidate was not reported: %+v, %v", report, err)
	}
	for _, check := range []struct{ running, relation string }{
		{initialID, "same-boot"}, {boot.BootID, "different-boot"}, {"", "unavailable"},
	} {
		live, err := inspectReview(t.Context(), directory,
			func() (string, time.Duration) { return check.running, boot.At }, ReviewOptions{})
		if err != nil || live.PreparationBoot != check.relation || live.RunningBoot != "not-recorded" ||
			live.RuntimeStatus() != StatusCandidateBootUnrecorded {
			t.Fatalf("unexpected preparation boot comparison: %+v, %v", live, err)
		}
	}
	mismatched, err := InspectReviewWithOptions(t.Context(), directory, ReviewOptions{
		ExpectedCandidateSHA256: legacy.data.FallbackSHA256,
		ExpectedFallbackSHA256:  legacy.data.CandidateSHA256,
	})
	if err != nil || mismatched.ExpectedImageBinding != "mismatched" || mismatched.RuntimeStatus() != StatusReviewRequired {
		t.Fatalf("unrecorded candidate masked a binding mismatch: %+v, %v", mismatched, err)
	}
	diagnostic, err := json.Marshal(report)
	if err != nil || strings.Contains(string(diagnostic), initialID) ||
		strings.Contains(string(diagnostic), legacy.data.CandidateSHA256) ||
		strings.Contains(string(diagnostic), legacy.data.FallbackSHA256) {
		t.Fatal("trial review carried a private identity", err)
	}
	if reviewStat(t, recordPath) != before {
		t.Fatal("trial review changed journal metadata")
	}
	boot.ImageSHA256 = legacy.data.FallbackSHA256
	mismatch, err := pending.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(mismatch)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recordPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	before = reviewStat(t, recordPath)
	report, err = InspectReview(t.Context(), directory)
	if err != nil || !report.ReviewRequired || report.Reason != BootMismatch ||
		report.CandidateBootObservation != "not-recorded" || report.RuntimeStatus() != StatusReviewRequired {
		t.Fatalf("unrecorded candidate masked the recorded boot mismatch: %+v, %v", report, err)
	}
	if reviewStat(t, recordPath) != before {
		t.Fatal("trial review changed mismatch metadata")
	}
}

func TestInspectReviewOfAnOverdueFirstBootObservation(t *testing.T) {
	legacy, boot, _ := newFixture(t)
	initialID := strings.Repeat("a", 32)
	deadline := 10 * time.Second
	pending, err := newPending(legacy.data.Binding, initialBootSchema, deadline, initialID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	path, directory := testDirectory(t)
	recordPath := filepath.Join(path, currentName)
	if err := os.WriteFile(recordPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	before := reviewStat(t, recordPath)
	for _, check := range []struct {
		name, boot, deadlineStatus string
		elapsed                    time.Duration
		status                     RuntimeStatus
	}{
		{"original boot", initialID, "", deadline + time.Second, StatusAwaitingConfirmation},
		{"new boot", boot.BootID, "open", deadline - time.Nanosecond, StatusAwaitingConfirmation},
		{"new boot at deadline", boot.BootID, "expired", deadline, StatusCandidateBootUnrecorded},
		{"missing clock", boot.BootID, "unavailable", -1, StatusReviewRequired},
		{"missing running boot", "", "unavailable", -1, StatusReviewRequired},
	} {
		t.Run(check.name, func(t *testing.T) {
			report, err := inspectReview(t.Context(), directory,
				func() (string, time.Duration) { return check.boot, check.elapsed }, ReviewOptions{})
			if err != nil || report.Phase != BootPending || report.Reason != "" || report.RunningBoot != "not-recorded" ||
				report.Revision != pending.Revision() || report.HealthDeadlineStatus != check.deadlineStatus ||
				report.RuntimeStatus() != check.status {
				t.Fatalf("unexpected unobserved deadline review: %+v, %v", report, err)
			}
		})
	}
	mismatched, err := inspectReview(t.Context(), directory,
		func() (string, time.Duration) { return boot.BootID, deadline },
		ReviewOptions{ExpectedCandidateSHA256: legacy.data.FallbackSHA256, ExpectedFallbackSHA256: legacy.data.CandidateSHA256})
	if err != nil || mismatched.ExpectedImageBinding != "mismatched" || mismatched.RuntimeStatus() != StatusReviewRequired {
		t.Fatalf("deadline hid the independent image mismatch: %+v, %v", mismatched, err)
	}
	offline, err := InspectReview(t.Context(), directory)
	if err != nil || offline.HealthDeadlineStatus != "" || offline.ReviewRequired || reviewStat(t, recordPath) != before {
		t.Fatalf("inspection changed the pending record: %+v, %v", offline, err)
	}
}
