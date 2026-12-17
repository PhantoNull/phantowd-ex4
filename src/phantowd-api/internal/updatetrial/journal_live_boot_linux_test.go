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

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

func TestFallbackConfirmationRechecksBootAndHealthBeforeRetiringIntent(t *testing.T) {
	const maximumAge = time.Second
	fallbackID := strings.Repeat("b", 32)
	fallbackElapsed := 2 * time.Second
	for _, check := range []struct {
		name string
		id   string
		at   time.Duration
		err  error
		want error
	}{
		{name: "last fresh sample", id: fallbackID, at: fallbackElapsed + maximumAge},
		{name: "expired readiness", id: fallbackID, at: fallbackElapsed + maximumAge + time.Nanosecond, want: ErrHealthPending},
		{name: "different boot", id: strings.Repeat("c", 32), at: fallbackElapsed, want: ErrTransition},
		{name: "clock moved backward", id: fallbackID, at: fallbackElapsed - time.Nanosecond, want: ErrTransition},
		{name: "unavailable clock", err: errors.New("synthetic clock read failure"), want: ErrBootEvidenceUnavailable},
	} {
		t.Run(check.name, func(t *testing.T) {
			path, directory := testDirectory(t)
			journal, err := OpenJournal(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			initial, _, _ := newFixture(t)
			binding := initial.data.Binding
			journal.readBoot = func() (string, time.Duration, error) { return strings.Repeat("a", 32), 0, nil }
			pending, err := journal.BeginFromRunningBoot(binding, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			review, err := journal.MarkInterrupted(pending.Revision())
			if err != nil {
				t.Fatal(err)
			}

			reads := 0
			intentPath, currentPath := filepath.Join(path, intentName), filepath.Join(path, currentName)
			journal.readBoot = func() (string, time.Duration, error) {
				reads++
				if reads == 1 {
					return fallbackID, fallbackElapsed, nil
				}
				return check.id, check.at, check.err
			}
			got, err := journal.ConfirmFallback(review.Revision(), binding.TrialID, binding.FallbackSHA256,
				readyHealth(fallbackID, fallbackElapsed), maximumAge)
			if !errors.Is(err, check.want) || reads != 2 {
				t.Fatalf("fallback used stale publication evidence: reads=%d phase=%v err=%v", reads, got.Phase(), err)
			}
			current, err := journal.Load()
			if check.want == nil {
				if err != nil || current != got || current.Phase() != FallbackConfirmed || current.reviewedCandidate() != review {
					t.Fatalf("fresh confirmation did not preserve the candidate review: %+v %v", current, err)
				}
				return
			}
			if !errors.Is(err, revisionstore.ErrReview) {
				t.Fatalf("late refusal exposed a confirmation: %+v %v", current, err)
			}
			if info, err := os.Stat(intentPath); err != nil || !info.Mode().IsRegular() || info.Size() != 0 {
				t.Fatalf("late refusal lost its publication intent: %v", err)
			}
			data, err := os.ReadFile(currentPath)
			if err != nil {
				t.Fatal(err)
			}
			attempt, err := Decode(data)
			if err != nil || attempt.Phase() != FallbackConfirmed || attempt.reviewedCandidate() != review ||
				attempt.data.FallbackBootID != fallbackID || attempt.data.FallbackConfirmedAt != fallbackElapsed {
				t.Fatalf("late refusal lost the attempted confirmation or prior review: %+v %v", attempt, err)
			}
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			if reopened, err := OpenJournal(directory); !errors.Is(err, revisionstore.ErrReview) {
				if err == nil {
					reopened.Close()
				}
				t.Fatalf("reopen lost the publication review: %v", err)
			}
		})
	}
}

func TestFallbackRecoveryChecksBootAndHealthBeforeRetiringIntent(t *testing.T) {
	path, directory := testDirectory(t)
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
	health := readyHealth(boot.BootID, boot.At)
	approved, err := review.ConfirmFallback(boot, health, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(approved)
	if err != nil {
		t.Fatal(err)
	}
	currentPath, intentPath := filepath.Join(path, currentName), filepath.Join(path, intentName)
	if err := os.WriteFile(currentPath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(intentPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	originalIntent, err := os.Stat(intentPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		name string
		id   string
		at   time.Duration
		want error
	}{
		{"expired readiness", boot.BootID, boot.At + time.Second + time.Nanosecond, ErrHealthPending},
		{"different boot", strings.Repeat("c", 32), boot.At, ErrTransition},
		{"elapsed clock moved backward", boot.BootID, boot.At - time.Nanosecond, ErrTransition},
	} {
		t.Run(check.name, func(t *testing.T) {
			reads := 0
			readBoot := func() (string, time.Duration, error) {
				reads++
				if reads == 1 {
					return boot.BootID, boot.At, nil
				}
				return check.id, check.at, nil
			}
			err := reconcilePublishedFallback(t.Context(), directory, approved, binding, boot.ImageSHA256,
				health, time.Second, readBoot)
			if !errors.Is(err, check.want) || reads != 2 {
				t.Fatalf("recovery retired intent without current evidence: reads=%d err=%v", reads, err)
			}
			intent, err := os.Stat(intentPath)
			if err != nil || !os.SameFile(originalIntent, intent) {
				t.Fatalf("refused recovery changed the intent: %v", err)
			}
			current, err := os.ReadFile(currentPath)
			if err != nil || string(current) != string(encoded) {
				t.Fatalf("refused recovery changed the approved record: %v", err)
			}
		})
	}
	readBoot := func() (string, time.Duration, error) { return boot.BootID, boot.At, nil }
	if err := reconcilePublishedFallback(t.Context(), directory, approved, binding, boot.ImageSHA256, health, time.Second, readBoot); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(intentPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fresh recovery did not retire the intent: %v", err)
	}
}

func TestFirstCandidateObservationIsCurrentWhenPublished(t *testing.T) {
	for _, tc := range []struct {
		name   string
		late   time.Duration
		bootID string
		err    error
		reason ReviewReason
	}{
		{name: "deadline", late: time.Second, reason: HealthDeadlineExpired},
		{name: "new boot", bootID: strings.Repeat("d", 32), reason: BootMismatch},
		{name: "clock regression", late: -time.Nanosecond, reason: Interrupted},
		{name: "unavailable clock", err: errors.New("boot evidence unavailable"), reason: Interrupted},
		{name: "still in time", late: time.Second - time.Nanosecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, directory := testDirectory(t)
			journal, err := OpenJournal(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			initial, boot, _ := newFixture(t)
			preparationID := strings.Repeat("e", 32)
			journal.readBoot = func() (string, time.Duration, error) { return preparationID, 0, nil }
			pending, err := journal.BeginFromRunningBoot(initial.data.Binding, boot.At+time.Second)
			if err != nil {
				t.Fatal(err)
			}
			reads := 0
			journal.readBoot = func() (string, time.Duration, error) {
				reads++
				if reads == 1 {
					return boot.BootID, boot.At, nil
				}
				if _, err := os.Stat(filepath.Join(path, intentName)); err != nil {
					t.Fatalf("last check ran without a publication intent: %v", err)
				}
				if tc.bootID != "" {
					return tc.bootID, 0, nil
				}
				return boot.BootID, boot.At + tc.late, tc.err
			}
			got, err := journal.ObserveBoot(pending.Revision(), boot.TrialID, boot.ImageSHA256)
			if err != nil || reads != 2 || got.Revision() != pending.Revision()+1 || got.Reason() != tc.reason {
				t.Fatalf("unexpected first observation: reads=%d phase=%s reason=%s err=%v", reads, got.Phase(), got.Reason(), err)
			}
			wantPhase := BootObserved
			wantBootID, wantObservedAt := boot.BootID, boot.At
			if tc.reason != "" {
				wantPhase = ReviewRequired
				wantBootID, wantObservedAt = "", 0
				if tc.reason == HealthDeadlineExpired {
					wantBootID, wantObservedAt = boot.BootID, boot.At+tc.late
				}
			}
			if got.Phase() != wantPhase || got.data.BootID != wantBootID || got.data.ObservedAt != wantObservedAt {
				t.Fatalf("unexpected stored observation: %+v", got.data)
			}
			if err := journal.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := OpenJournal(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			if retained, err := reopened.Load(); err != nil || retained != got {
				t.Fatalf("result was not retained: %+v, %v", retained, err)
			}
			if wantPhase == ReviewRequired {
				fallback := BootObservation{BootID: strings.Repeat("f", 32), At: time.Second}
				setFixtureJournalBoot(reopened, &fallback)
				confirmed, err := reopened.ConfirmFallback(got.Revision(), boot.TrialID, pending.data.FallbackSHA256,
					readyHealth(fallback.BootID, fallback.At), time.Second)
				if err != nil || confirmed.Phase() != FallbackConfirmed || confirmed.reviewedCandidate() != got {
					t.Fatalf("fallback could not preserve review: %+v, %v", confirmed, err)
				}
			}
		})
	}
}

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

func TestCandidateConfirmationRechecksDeadlineBeforePublishing(t *testing.T) {
	for _, check := range []struct {
		name string
		id   string
		at   time.Duration
		want ReviewReason
	}{
		{"deadline at publication", strings.Repeat("4", 32), 10 * time.Second, HealthDeadlineExpired},
		{"readiness expired", strings.Repeat("4", 32), 9*time.Second + 2*time.Millisecond, Interrupted},
		{"boot changed", strings.Repeat("5", 32), 9 * time.Second, BootMismatch},
		{"readiness still current", strings.Repeat("4", 32), 9 * time.Second, ""},
	} {
		t.Run(check.name, func(t *testing.T) {
			_, directory := testDirectory(t)
			journal, err := OpenJournal(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			initial, boot, _ := newFixture(t)
			initial, err = NewPendingWithHealthDeadline(initial.data.Binding, 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.Begin(initial); err != nil {
				t.Fatal(err)
			}
			setFixtureJournalBoot(journal, &boot)
			observed, err := journal.ObserveBoot(initial.Revision(), boot.TrialID, boot.ImageSHA256)
			if err != nil {
				t.Fatal(err)
			}
			boot.At = 9 * time.Second
			health := readyHealth(boot.BootID, boot.At)
			reads := 0
			journal.readBoot = func() (string, time.Duration, error) {
				reads++
				if reads == 1 {
					return boot.BootID, boot.At, nil
				}
				return check.id, check.at, nil
			}
			wantPhase := ReviewRequired
			if check.want == "" {
				wantPhase = HealthConfirmed
			}
			result, err := journal.ConfirmHealth(observed.Revision(), boot.TrialID, boot.ImageSHA256, health, time.Millisecond)
			if err != nil || result.Phase() != wantPhase || result.Reason() != check.want || reads != 2 {
				t.Fatalf("publication used outdated candidate evidence: reads=%d phase=%v reason=%v err=%v",
					reads, result.Phase(), result.Reason(), err)
			}
			loaded, err := journal.Load()
			if err != nil || loaded != result || loaded.Revision() != observed.Revision()+1 ||
				loaded.data.BootID != observed.data.BootID || loaded.data.Binding != observed.data.Binding {
				t.Fatalf("confirmation did not leave the original binding and a stable result: %+v %v", loaded, err)
			}
			if wantPhase == ReviewRequired {
				fallback := BootObservation{TrialID: boot.TrialID, ImageSHA256: initial.data.FallbackSHA256,
					BootID: strings.Repeat("6", 32), At: 2 * time.Second}
				setFixtureJournalBoot(journal, &fallback)
				recovered, err := journal.ConfirmFallback(result.Revision(), fallback.TrialID, fallback.ImageSHA256,
					readyHealth(fallback.BootID, fallback.At), time.Second)
				if err != nil || recovered.Phase() != FallbackConfirmed || recovered.reviewedCandidate() != result {
					t.Fatalf("late candidate review blocked fallback confirmation: %+v %v", recovered, err)
				}
			}
		})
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

func TestJournalRecoversWhenCandidateWasNeverObserved(t *testing.T) {
	_, directory := testDirectory(t)
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	legacy, _, _ := newFixture(t)
	binding := legacy.data.Binding
	initialID := strings.Repeat("a", 32)
	fallbackID := strings.Repeat("b", 32)
	liveID := initialID
	journal.readBoot = func() (string, time.Duration, error) {
		return liveID, 2 * time.Second, nil
	}
	prepared, err := newPending(binding, initialBootSchema, 10*time.Second, fallbackID)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Begin(prepared); !errors.Is(err, ErrInvalid) {
		t.Fatalf("caller supplied the initial boot for a new journal: %v", err)
	}
	initial, err := journal.BeginFromRunningBoot(binding, 10*time.Second)
	if err != nil || initial.Phase() != BootPending || initial.data.InitialBootID != initialID {
		t.Fatalf("cannot retain the initial boot: %+v, %v", initial, err)
	}
	if _, err := journal.ObserveBoot(initial.Revision(), binding.TrialID, binding.CandidateSHA256); !errors.Is(err, ErrTransition) {
		t.Fatalf("preparation boot counted as the candidate: %v", err)
	}
	review, err := journal.MarkInterrupted(initial.Revision())
	if err != nil || review.Reason() != Interrupted || review.data.BootID != "" {
		t.Fatalf("review fabricated a candidate boot: %+v, %v", review, err)
	}
	confirm := func(image string, health Health) (Record, error) {
		return journal.ConfirmFallback(review.Revision(), binding.TrialID, image, health, time.Second)
	}
	originalHealth := readyHealth(initialID, 2*time.Second)
	if _, err := confirm(binding.FallbackSHA256, originalHealth); !errors.Is(err, ErrTransition) {
		t.Fatalf("preparation boot was accepted as the returned fallback: %v", err)
	}
	liveID = fallbackID
	if _, err := confirm(binding.FallbackSHA256, originalHealth); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("original boot health was accepted on fallback: %v", err)
	}
	fallbackHealth := readyHealth(fallbackID, 2*time.Second)
	if _, err := confirm(binding.CandidateSHA256, fallbackHealth); !errors.Is(err, ErrTransition) {
		t.Fatalf("wrong image was accepted on fallback: %v", err)
	}
	failed := fallbackHealth
	failed.Cooling.Status = Failed
	if _, err := confirm(binding.FallbackSHA256, failed); !errors.Is(err, ErrFallbackUnhealthy) {
		t.Fatalf("failed cooling was accepted on fallback: %v", err)
	}
	if retained, err := journal.Load(); err != nil || retained != review {
		t.Fatalf("refused confirmation rewrote candidate review: %+v, %v", retained, err)
	}
	confirmed, err := confirm(binding.FallbackSHA256, fallbackHealth)
	if err != nil || confirmed.Phase() != FallbackConfirmed || confirmed.reviewedCandidate() != review ||
		confirmed.data.FallbackBootID != fallbackID || confirmed.data.InitialBootID != initialID {
		t.Fatalf("fallback confirmation lost the original review: %+v, %v", confirmed, err)
	}
	if retained, err := journal.Load(); err != nil || retained != confirmed {
		t.Fatalf("fallback was not persisted: %+v, %v", retained, err)
	}
}

func TestJournalRecordsMissedFirstObservationAfterDeadline(t *testing.T) {
	_, directory := testDirectory(t)
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	legacy, _, _ := newFixture(t)
	initialID := strings.Repeat("a", 32)
	laterID := strings.Repeat("b", 32)
	deadline := 10 * time.Second
	readID, elapsed := initialID, deadline+time.Second
	journal.readBoot = func() (string, time.Duration, error) { return readID, elapsed, nil }
	pending, err := journal.BeginFromRunningBoot(legacy.data.Binding, deadline)
	if err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		name string
		id   string
		at   time.Duration
		want error
	}{
		{"preparation still running", initialID, deadline + time.Second, ErrTransition},
		{"later boot before deadline", laterID, deadline - time.Nanosecond, ErrHealthPending},
		{"running boot missing", "", deadline, ErrBootEvidenceUnavailable},
		{"elapsed clock missing", laterID, -1, ErrBootEvidenceUnavailable},
	} {
		t.Run(check.name, func(t *testing.T) {
			readID, elapsed = check.id, check.at
			if got, err := journal.MarkUnobservedAfterDeadline(pending.Revision()); !errors.Is(err, check.want) || got != (Record{}) {
				t.Fatalf("missed-observation review got %+v, %v, want %v", got, err, check.want)
			}
			if got, err := journal.Load(); err != nil || got != pending {
				t.Fatalf("deadline refusal changed the pending record: %+v, %v", got, err)
			}
		})
	}
	readID, elapsed = laterID, deadline
	want := pending.review(Interrupted)
	if got, err := journal.MarkUnobservedAfterDeadline(pending.Revision()); err != nil || got != want {
		t.Fatalf("deadline did not retain the unobserved interruption: %+v, %v", got, err)
	}
	if got, err := journal.Load(); err != nil || got != want || got.data.BootID != "" {
		t.Fatalf("deadline fabricated a boot observation: %+v, %v", got, err)
	}
	if _, err := journal.MarkUnobservedAfterDeadline(want.Revision()); !errors.Is(err, ErrTransition) {
		t.Fatalf("terminal review advanced again: %v", err)
	}
}
