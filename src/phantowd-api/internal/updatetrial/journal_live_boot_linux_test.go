// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
)

func TestJournalRefusesReplayedHealthFromDifferentKernelBoot(t *testing.T) {
	_, directory := testDirectory(t)
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	initial, boot, health := newFixture(t)
	id, err := bootidentity.Read()
	if err != nil || strings.ReplaceAll(id, "-", "") == boot.BootID {
		t.Fatal("fixture must represent a separate boot", err)
	}
	observed, err := initial.ObserveBoot(boot)
	if err != nil {
		t.Fatal("could not seed prior observation", err)
	}
	if err := journal.Begin(initial); err != nil {
		t.Fatal(err)
	}
	// Set up an on-disk observation from a prior boot. Only the fixture
	// accesses the backing store directly.
	if err := journal.store.Commit(initial.Revision(), observed); err != nil {
		t.Fatal(err)
	}
	got, err := journal.ConfirmHealth(observed.Revision(), boot.TrialID, boot.ImageSHA256, health, time.Second)
	want := observed.review(BootMismatch)
	if err != nil || got != want {
		t.Fatalf("journal failed to retain prior boot in review: %+v, %v", got, err)
	}
	stored, err := journal.Load()
	if err != nil || stored != want {
		t.Fatalf("prior-boot review was not preserved: %+v, %v", stored, err)
	}
}

func TestJournalRequiresCurrentKernelEvidence(t *testing.T) {
	for _, name := range []string{"current kernel", "clock unavailable"} {
		t.Run(name, func(t *testing.T) {
			_, directory := testDirectory(t)
			journal, err := OpenJournal(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			initial, boot, _ := newFixture(t)
			if err := journal.Begin(initial); err != nil {
				t.Fatal(err)
			}
			observed, err := journal.ObserveBoot(initial.Revision(), boot.TrialID, boot.ImageSHA256)
			if err != nil || observed.Phase() != BootObserved {
				t.Fatalf("actual running kernel was not recorded: %+v, %v", observed, err)
			}
			id, elapsed, err := bootidentity.ReadWithElapsed()
			if err != nil || strings.ReplaceAll(id, "-", "") != observed.data.BootID || elapsed < observed.data.ObservedAt {
				t.Fatalf("journal did not record the current kernel clock: %v", err)
			}
			health := readyHealth(strings.ReplaceAll(id, "-", ""), elapsed)
			if name == "clock unavailable" {
				journal.readBoot = func() (string, time.Duration, error) {
					return "", 0, errors.New("synthetic clock read failure")
				}
				_, err := journal.ConfirmHealth(observed.Revision(), boot.TrialID, boot.ImageSHA256, health, time.Minute)
				if !errors.Is(err, ErrBootEvidenceUnavailable) {
					t.Fatalf("health accepted without kernel clock: %v", err)
				}
				if got, err := journal.Load(); err != nil || got != observed {
					t.Fatalf("missing clock changed the journal: %+v, %v", got, err)
				}
				if got, err := journal.MarkInterrupted(observed.Revision()); err != nil || got != observed.review(Interrupted) {
					t.Fatalf("missing clock blocked interruption review: %+v, %v", got, err)
				}
				return
			}
			mixed := health
			mixed.Storage.BootID = boot.BootID
			if _, err := journal.ConfirmHealth(observed.Revision(), boot.TrialID, boot.ImageSHA256, mixed, time.Minute); !errors.Is(err, ErrHealthPending) {
				t.Fatalf("storage evidence from a different boot was accepted: %v", err)
			}
			if got, err := journal.Load(); err != nil || got != observed {
				t.Fatalf("mixed health changed the journal: %+v, %v", got, err)
			}
			confirmed, err := journal.ConfirmHealth(observed.Revision(), boot.TrialID, boot.ImageSHA256, health, time.Minute)
			if err != nil || confirmed.Phase() != HealthConfirmed {
				t.Fatalf("fresh health from the current kernel was refused: %+v, %v", confirmed, err)
			}
		})
	}
}
