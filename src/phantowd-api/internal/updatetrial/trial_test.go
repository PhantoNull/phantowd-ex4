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
