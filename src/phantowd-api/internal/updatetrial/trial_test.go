// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func newFixture(t *testing.T) (Record, BootObservation, Health) {
	t.Helper()
	binding := Binding{strings.Repeat("1", 32), strings.Repeat("2", 64), strings.Repeat("3", 64)}
	record, err := NewPending(binding)
	if err != nil {
		t.Fatal(err)
	}
	boot := BootObservation{binding.TrialID, binding.CandidateSHA256, strings.Repeat("4", 32), 4 * time.Second}
	return record, boot, readyHealth(boot.BootID, 5*time.Second)
}

func readyHealth(bootID string, at time.Duration) Health {
	check := HealthObservation{Status: Ready, BootID: bootID, At: at}
	return Health{Management: check, Storage: check, Identity: check, Cooling: check}
}

func TestTrialRequiresTheObservedBootAndCompleteFreshHealth(t *testing.T) {
	pending, boot, health := newFixture(t)
	if _, err := pending.ConfirmHealth(boot, health, time.Second); !errors.Is(err, ErrTransition) {
		t.Fatalf("pending trial bypassed boot observation: %v", err)
	}
	observed, err := pending.ObserveBoot(boot)
	if err != nil || observed.Phase() != BootObserved || ValidateTransition(pending, observed) != nil {
		t.Fatalf("observe boot: %v, phase %v", err, observed.Phase())
	}
	boot.At = 6 * time.Second
	for name, edit := range map[string]func(*Health){
		"management": func(h *Health) { h.Management.Status = Unknown },
		"storage":    func(h *Health) { h.Storage.Status = Unknown },
		"identity":   func(h *Health) { h.Identity.Status = Unknown },
		"cooling":    func(h *Health) { h.Cooling.Status = Unknown },
		"expired":    func(h *Health) { h.Management.At-- },
		"future":     func(h *Health) { h.Storage.At = boot.At + 1 },
		"other boot": func(h *Health) { h.Identity.BootID = strings.Repeat("a", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			incompatible := health
			edit(&incompatible)
			next, err := observed.ConfirmHealth(boot, incompatible, time.Second)
			if next != (Record{}) || !errors.Is(err, ErrHealthPending) {
				t.Fatalf("incomplete evidence produced phase %s, err %v", next.Phase(), err)
			}
		})
	}
	before := health
	before.Cooling.At = 3 * time.Second
	if _, err := observed.ConfirmHealth(boot, before, time.Hour); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("accepted health from before the boot observation: %v", err)
	}
	health.Management.At = boot.At
	confirmed, err := observed.ConfirmHealth(boot, health, time.Second)
	if err != nil || confirmed.Phase() != HealthConfirmed || confirmed.Revision() != 3 ||
		ValidateTransition(observed, confirmed) != nil || ValidateTransition(pending, confirmed) == nil {
		t.Fatalf("confirmation or transition validation failed: %v, %+v", err, confirmed)
	}
	if _, err := confirmed.MarkInterrupted(); !errors.Is(err, ErrTransition) {
		t.Fatalf("terminal record changed: %v", err)
	}
}

func TestTrialPreservesTerminalReview(t *testing.T) {
	pending, boot, health := newFixture(t)
	wrongImage := boot
	wrongImage.ImageSHA256 = pending.data.FallbackSHA256
	review, err := pending.ObserveBoot(wrongImage)
	if err != nil || review.Phase() != ReviewRequired || review.Reason() != BootMismatch ||
		ValidateTransition(pending, review) != nil {
		t.Fatalf("fallback image was promoted: %v, %+v", err, review)
	}
	if _, err := review.ObserveBoot(boot); !errors.Is(err, ErrTransition) {
		t.Fatalf("review record admitted a retry: %v", err)
	}
	observed, err := pending.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	boot.At = 6 * time.Second
	health.Cooling.Status = Failed
	staleFailure := health
	staleFailure.Cooling.At--
	if _, err := observed.ConfirmHealth(boot, staleFailure, time.Second); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("stale cooling failure changed the phase: %v", err)
	}
	health.Storage.BootID = strings.Repeat("a", 32)
	failed, err := observed.ConfirmHealth(boot, health, time.Second)
	if err != nil || failed.Reason() != HealthFailed || ValidateTransition(observed, failed) != nil {
		t.Fatalf("failed cooling was not retained: %v, %+v", err, failed)
	}
	interrupt, err := observed.MarkInterrupted()
	if err != nil || interrupt.Reason() != Interrupted || ValidateTransition(observed, interrupt) != nil {
		t.Fatalf("interruption was not retained: %v, %+v", err, interrupt)
	}
	edited := interrupt
	edited.data.FallbackSHA256 = strings.Repeat("b", 64)
	if ValidateTransition(observed, edited) == nil {
		t.Fatal("transition accepted a different fallback")
	}
	edited = interrupt
	edited.data.ObservedAt++
	if ValidateTransition(observed, edited) == nil {
		t.Fatal("transition changed the observation timestamp")
	}
}

func TestDecodeRejectsIncompleteOrAmbiguousRecords(t *testing.T) {
	pending, _, _ := newFixture(t)
	encoded, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if roundTrip, err := Decode(encoded); err != nil || roundTrip != pending {
		t.Fatalf("valid record failed round trip: %v", err)
	}
	for name, invalid := range map[string][]byte{
		"truncated":       encoded[:len(encoded)-1],
		"oversized":       append(bytes.Repeat([]byte(" "), MaxRecordBytes), encoded...),
		"duplicate":       bytes.Replace(encoded, []byte(`"revision":1`), []byte(`"revision":1,"revision":1`), 1),
		"case alias":      bytes.Replace(encoded, []byte(`"trial_id"`), []byte(`"Trial_ID"`), 1),
		"null":            bytes.Replace(encoded, []byte(`"boot_id":""`), []byte(`"boot_id":null`), 1),
		"wrong phase":     bytes.Replace(encoded, []byte(BootPending), []byte(HealthConfirmed), 1),
		"unknown field":   append(append([]byte{}, encoded[:len(encoded)-1]...), []byte(`,"write_path":"/dev/unknown"}`)...),
		"trailing record": append(append([]byte{}, encoded...), encoded...),
	} {
		t.Run(name, func(t *testing.T) {
			if value, err := Decode(invalid); value != (Record{}) || !errors.Is(err, ErrInvalid) {
				t.Fatalf("invalid record produced phase %s, got err %v", value.Phase(), err)
			}
		})
	}
}

func TestDeadlineClosesTheSameCandidateBoot(t *testing.T) {
	legacy, boot, _ := newFixture(t)
	deadline := 6 * time.Second
	pending, err := NewPendingWithHealthDeadline(legacy.data.Binding, deadline)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := pending.ObserveBoot(boot)
	if err != nil || observed.Phase() != BootObserved {
		t.Fatal("early boot did not enter observation", err)
	}
	for _, sample := range []struct {
		name string
		at   time.Duration
		want Phase
	}{
		{"last admissible sample", deadline - time.Nanosecond, HealthConfirmed},
		{"exact deadline", deadline, ReviewRequired},
		{"after deadline", deadline + time.Second, ReviewRequired},
	} {
		t.Run(sample.name, func(t *testing.T) {
			candidate := boot
			candidate.At = sample.at
			next, err := observed.ConfirmHealth(candidate, readyHealth(candidate.BootID, candidate.At), time.Second)
			if err != nil || next.Phase() != sample.want || ValidateTransition(observed, next) != nil {
				t.Fatalf("unexpected deadline outcome: %+v, %v", next, err)
			}
			if sample.want == ReviewRequired && next.Reason() != HealthDeadlineExpired {
				t.Fatal(next.Reason())
			}
		})
	}
	boot.At = deadline
	withoutHealth, err := observed.ConfirmHealth(boot, Health{}, time.Second)
	if err != nil || withoutHealth.Reason() != HealthDeadlineExpired || withoutHealth.data.BootID != boot.BootID {
		t.Fatalf("timeout without samples was not retained: %+v, %v", withoutHealth, err)
	}
	late, err := pending.ObserveBoot(boot)
	if err != nil || late.Reason() != HealthDeadlineExpired || late.data.BootID != boot.BootID ||
		late.data.ObservedAt != deadline || ValidateTransition(pending, late) != nil {
		t.Fatalf("late first observation did not retain the candidate boot: %+v, %v", late, err)
	}
	boot.BootID = strings.Repeat("a", 32)
	different, err := observed.ConfirmHealth(boot, Health{}, time.Second)
	if err != nil || different.Reason() != BootMismatch {
		t.Fatalf("another boot was mistaken for a timeout: %+v, %v", different, err)
	}
}

func TestDeadlineRecordKeepsItsSchemaAndDeadline(t *testing.T) {
	legacy, boot, _ := newFixture(t)
	pending, err := NewPendingWithHealthDeadline(legacy.data.Binding, 6*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(pending)
	if err != nil {
		t.Fatal(err)
	}
	if roundTrip, err := Decode(encoded); err != nil || roundTrip != pending {
		t.Fatalf("deadline record round trip: %+v, %v", roundTrip, err)
	}
	for _, invalid := range [][2]string{
		{`"schema_version":2`, `"schema_version":1`},
		{`,"health_deadline_ns":6000000000`, ""},
		{`"health_deadline_ns":6000000000`, `"health_deadline_ns":0`},
		{`"health_deadline_ns":6000000000`, `"health_deadline_ns":null`},
		{`"health_deadline_ns":6000000000`, `"health_deadline_ns":6000000000,"health_deadline_ns":7000000000`},
	} {
		if _, err := Decode(bytes.Replace(encoded, []byte(invalid[0]), []byte(invalid[1]), 1)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("deadline record accepted %q: %v", invalid[1], err)
		}
	}
	observed, err := pending.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	changed := observed
	changed.data.HealthDeadline++
	if ValidateTransition(pending, changed) == nil || ValidateTransition(legacy, observed) == nil {
		t.Fatal("record accepted a changed deadline or schema")
	}
	if _, err := NewPendingWithHealthDeadline(legacy.data.Binding, 0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("accepted missing explicit deadline: %v", err)
	}
}

func TestFallbackConfirmationPreservesCandidateReview(t *testing.T) {
	legacy, candidate, _ := newFixture(t)
	initial, err := NewPendingWithHealthDeadline(legacy.data.Binding, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := initial.ObserveBoot(candidate)
	if err != nil {
		t.Fatal(err)
	}
	review, err := observed.MarkInterrupted()
	if err != nil {
		t.Fatal(err)
	}
	fallback := BootObservation{TrialID: candidate.TrialID, ImageSHA256: initial.data.FallbackSHA256,
		BootID: strings.Repeat("a", 32), At: 2 * time.Second}
	health := readyHealth(fallback.BootID, fallback.At)
	withoutBoot, err := initial.MarkInterrupted()
	if err != nil {
		t.Fatal(err)
	}
	legacyObserved, err := legacy.ObserveBoot(candidate)
	if err != nil {
		t.Fatal(err)
	}
	legacyReview, err := legacyObserved.MarkInterrupted()
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []Record{legacy, initial, observed, withoutBoot, legacyReview} {
		if _, err := phase.ConfirmFallback(fallback, health, time.Second); !errors.Is(err, ErrTransition) {
			t.Fatalf("phase %s admitted fallback confirmation: %v", phase.Phase(), err)
		}
	}
	for name, mutate := range map[string]func(*BootObservation){
		"same candidate boot": func(b *BootObservation) { b.BootID = candidate.BootID },
		"candidate image":     func(b *BootObservation) { b.ImageSHA256 = candidate.ImageSHA256 },
		"different trial":     func(b *BootObservation) { b.TrialID = strings.Repeat("b", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := fallback
			mutate(&wrong)
			if _, err := review.ConfirmFallback(wrong, readyHealth(wrong.BootID, wrong.At), time.Second); !errors.Is(err, ErrTransition) {
				t.Fatalf("wrong fallback identity was admitted: %v", err)
			}
		})
	}
	stale := health
	stale.Storage.At = 0
	if _, err := review.ConfirmFallback(fallback, stale, time.Second); !errors.Is(err, ErrHealthPending) {
		t.Fatalf("stale fallback health was admitted: %v", err)
	}
	failed := health
	failed.Cooling.Status = Failed
	if _, err := review.ConfirmFallback(fallback, failed, time.Second); !errors.Is(err, ErrFallbackUnhealthy) {
		t.Fatalf("failed fallback health was admitted: %v", err)
	}
	confirmed, err := review.ConfirmFallback(fallback, health, time.Second)
	if err != nil || confirmed.Phase() != FallbackConfirmed || confirmed.Revision() != review.Revision()+1 ||
		confirmed.Reason() != Interrupted || confirmed.data.BootID != candidate.BootID ||
		confirmed.data.FallbackBootID != fallback.BootID || confirmed.data.FallbackConfirmedAt != fallback.At ||
		ValidateTransition(review, confirmed) != nil || ValidateTransition(observed, confirmed) == nil {
		t.Fatalf("invalid fallback confirmation: %+v, %v", confirmed, err)
	}
	encoded, err := json.Marshal(confirmed)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := Decode(encoded); err != nil || decoded != confirmed {
		t.Fatalf("fallback confirmation did not round trip: %+v, %v", decoded, err)
	}
	for _, invalid := range [][2]string{
		{`"schema_version":3`, `"schema_version":2`},
		{`,"fallback_confirmed_at_ns":2000000000`, ""},
		{`"fallback_confirmed_at_ns":2000000000`, `"fallback_confirmed_at_ns":null`},
		{fallback.BootID, candidate.BootID},
	} {
		if _, err := Decode(bytes.Replace(encoded, []byte(invalid[0]), []byte(invalid[1]), 1)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid fallback record was accepted: %v", err)
		}
	}
	changed := confirmed
	changed.data.Reason = BootMismatch
	if ValidateTransition(review, changed) == nil {
		t.Fatal("fallback confirmation rewrote the original review reason")
	}
	if _, err := confirmed.ConfirmFallback(fallback, health, time.Second); !errors.Is(err, ErrTransition) {
		t.Fatalf("terminal recovery admitted another confirmation: %v", err)
	}
}

func TestInitialBootBindingPreservesNormalCandidateConfirmation(t *testing.T) {
	legacy, candidate, _ := newFixture(t)
	initialID := strings.Repeat("a", 32)
	pending, err := newPending(legacy.data.Binding, initialBootSchema, 10*time.Second, initialID)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := pending.ObserveBoot(candidate)
	if err != nil || observed.Phase() != BootObserved || ValidateTransition(pending, observed) != nil {
		t.Fatalf("new candidate boot refused: %+v, %v", observed, err)
	}
	changed := observed
	changed.data.InitialBootID = strings.Repeat("b", 32)
	if ValidateTransition(pending, changed) == nil {
		t.Fatal("candidate observation replaced the preparation boot")
	}
	candidate.At += time.Second
	confirmed, err := observed.ConfirmHealth(candidate, readyHealth(candidate.BootID, candidate.At), time.Second)
	if err != nil || confirmed.Phase() != HealthConfirmed || confirmed.data.InitialBootID != initialID ||
		ValidateTransition(observed, confirmed) != nil {
		t.Fatalf("candidate health did not preserve the preparation boot: %+v, %v", confirmed, err)
	}
	encoded, err := json.Marshal(confirmed)
	if err != nil {
		t.Fatal(err)
	}
	if decoded, err := Decode(encoded); err != nil || decoded != confirmed {
		t.Fatalf("confirmed candidate failed to round trip: %+v, %v", decoded, err)
	}
}
