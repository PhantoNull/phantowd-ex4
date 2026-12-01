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
	for _, tc := range []struct {
		name, running, relation string
		input                   Record
		wantReview              bool
	}{
		{"pending", boot.BootID, "not-recorded", pending, false},
		{"same", boot.BootID, "same-boot", observed, false},
		{"different", other, "different-boot", observed, true},
		{"unavailable", "", "unavailable", observed, true},
		{"historically-confirmed", other, "different-boot", confirmed, false},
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
				func() (string, time.Duration) { return tc.running, boot.At })
			if err != nil || report.RunningBoot != tc.relation || report.ReviewRequired != tc.wantReview ||
				report.Revision != tc.input.Revision() || report.Phase != tc.input.Phase() || report.Reason != tc.input.Reason() {
				t.Fatalf("unexpected running boot observation: %+v, %v", report, err)
			}
			if reviewStat(t, entry) != before {
				t.Fatal("boot comparison changed the retained record metadata")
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
	}{
		{boot.BootID, "open", deadline - time.Nanosecond},
		{boot.BootID, "expired", deadline},
		{boot.BootID, "unavailable", boot.At - time.Nanosecond},
		{strings.Repeat("a", 32), "unavailable", deadline},
	} {
		report, err := inspectReview(context.Background(), directory,
			func() (string, time.Duration) { return sample.bootID, sample.elapsed })
		if err != nil || report.Phase != BootObserved || report.Reason != "" ||
			report.HealthDeadlineStatus != sample.status || report.ReviewRequired != (sample.status != "open") {
			t.Fatalf("unexpected deadline observation: %+v, %v", report, err)
		}
	}
	offline, err := InspectReview(context.Background(), directory)
	if err != nil || offline.HealthDeadlineStatus != "" || offline.ReviewRequired || reviewStat(t, entry) != before {
		t.Fatalf("offline deadline diagnostic changed evidence: %+v, %v", offline, err)
	}
}
