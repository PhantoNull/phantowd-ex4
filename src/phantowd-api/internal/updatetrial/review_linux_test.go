// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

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
