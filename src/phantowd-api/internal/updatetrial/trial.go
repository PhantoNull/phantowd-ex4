// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package updatetrial records the logical outcome of a candidate boot trial.
// It operates on observations supplied by a separately trusted owner.
package updatetrial

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/configjson"
)

const (
	format         = "phantowd-update-trial"
	MaxRecordBytes = 1024
)

var (
	ErrInvalid       = errors.New("invalid update trial record or evidence")
	ErrTransition    = errors.New("update trial transition refused")
	ErrHealthPending = errors.New("update trial health remains unconfirmed")
)

type Phase string

const (
	BootPending     Phase = "boot-pending"
	BootObserved    Phase = "boot-observed"
	HealthConfirmed Phase = "health-confirmed"
	ReviewRequired  Phase = "review-required"
)

type ReviewReason string

const (
	BootMismatch          ReviewReason = "boot-mismatch"
	HealthFailed          ReviewReason = "health-failed"
	Interrupted           ReviewReason = "interrupted"
	HealthDeadlineExpired ReviewReason = "health-deadline-expired"
)

type Binding struct {
	TrialID         string `json:"trial_id"`
	CandidateSHA256 string `json:"candidate_sha256"`
	FallbackSHA256  string `json:"fallback_sha256"`
}

type document struct {
	Format        string `json:"format"`
	SchemaVersion int    `json:"schema_version"`
	Revision      uint64 `json:"revision"`
	Binding
	Phase          Phase         `json:"phase"`
	BootID         string        `json:"boot_id"`
	ObservedAt     time.Duration `json:"observed_at_ns"`
	Reason         ReviewReason  `json:"reason"`
	HealthDeadline time.Duration `json:"health_deadline_ns,omitempty"`
}

// Record carries one trial and preserves the initial candidate and fallback
// identities throughout its lifetime. Its zero value is invalid.
type Record struct{ data document }

type BootObservation struct {
	TrialID     string
	ImageSHA256 string
	BootID      string
	// At uses the monotonic elapsed clock of this boot.
	At time.Duration
}

type Readiness uint8

const (
	Unknown Readiness = iota
	Ready
	Failed
)

// HealthObservation records when one required check was observed, using the
// elapsed clock of its identified boot. The zero value means unavailable.
type HealthObservation struct {
	Status Readiness
	BootID string
	At     time.Duration
}

// Health records independent checks from the candidate boot.
type Health struct {
	Management, Storage, Identity, Cooling HealthObservation
}

// NewPending prepares the initial logical record for an already staged trial.
// Its binding is an input from the caller, with no verification performed here.
func NewPending(binding Binding) (Record, error) {
	return newPending(binding, 1, 0)
}

// NewPendingWithHealthDeadline binds the latest admissible confirmation to
// the candidate kernel's elapsed boot clock. The exact deadline is excluded.
// The owner supplies a qualified positive interval before staging the trial.
func NewPendingWithHealthDeadline(binding Binding, deadline time.Duration) (Record, error) {
	return newPending(binding, 2, deadline)
}

func newPending(binding Binding, schema int, deadline time.Duration) (Record, error) {
	r := Record{document{Format: format, SchemaVersion: schema, Revision: 1, Binding: binding,
		Phase: BootPending, HealthDeadline: deadline}}
	if err := r.Validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}

func (r Record) Phase() Phase         { return r.data.Phase }
func (r Record) Revision() uint64     { return r.data.Revision }
func (r Record) Reason() ReviewReason { return r.data.Reason }

func (r Record) ObserveBoot(observation BootObservation) (Record, error) {
	if r.Validate() != nil || !observation.valid() {
		return Record{}, ErrInvalid
	}
	if r.Phase() != BootPending {
		return Record{}, ErrTransition
	}
	if !r.matches(observation) {
		return r.review(BootMismatch), nil
	}
	r.data.BootID = observation.BootID
	r.data.ObservedAt = observation.At
	if r.deadlineReached(observation.At) {
		return r.review(HealthDeadlineExpired), nil
	}
	r.data.Revision++
	r.data.Phase = BootObserved
	return r, nil
}

// ConfirmHealth requires a fresh report tied to the exact boot that was
// recorded. An incomplete report leaves the existing record unconfirmed.
func (r Record) ConfirmHealth(observation BootObservation, health Health, maximumAge time.Duration) (Record, error) {
	if r.Validate() != nil || !observation.valid() || maximumAge <= 0 {
		return Record{}, ErrInvalid
	}
	if r.Phase() != BootObserved {
		return Record{}, ErrTransition
	}
	if !r.matches(observation) || r.data.BootID != observation.BootID {
		return r.review(BootMismatch), nil
	}
	if r.deadlineReached(observation.At) {
		return r.review(HealthDeadlineExpired), nil
	}
	checks := [...]HealthObservation{health.Management, health.Storage, health.Identity, health.Cooling}
	pending, failed := false, false
	for _, check := range checks {
		if check.Status > Failed {
			return Record{}, ErrInvalid
		}
		if check.Status == Unknown || check.BootID != observation.BootID ||
			check.At < r.data.ObservedAt || check.At > observation.At ||
			observation.At-check.At > maximumAge {
			pending = true
			continue
		}
		failed = failed || check.Status == Failed
	}
	if failed {
		return r.review(HealthFailed), nil
	}
	if pending {
		return Record{}, ErrHealthPending
	}
	r.data.Revision++
	r.data.Phase = HealthConfirmed
	return r, nil
}

// MarkInterrupted records an observed interruption without choosing a boot path.
func (r Record) MarkInterrupted() (Record, error) {
	if r.Validate() != nil {
		return Record{}, ErrInvalid
	}
	if r.Phase() != BootPending && r.Phase() != BootObserved {
		return Record{}, ErrTransition
	}
	return r.review(Interrupted), nil
}

func (r Record) matches(b BootObservation) bool {
	return r.data.TrialID == b.TrialID && r.data.CandidateSHA256 == b.ImageSHA256
}

func (r Record) deadlineReached(at time.Duration) bool {
	return r.data.HealthDeadline > 0 && at >= r.data.HealthDeadline
}

func (b BootObservation) valid() bool {
	return nonzeroHex(b.TrialID, 32) && nonzeroHex(b.ImageSHA256, 64) && nonzeroHex(b.BootID, 32) && b.At >= 0
}

func (r Record) review(reason ReviewReason) Record {
	r.data.Revision++
	r.data.Phase = ReviewRequired
	r.data.Reason = reason
	return r
}

func nonzeroHex(value string, length int) bool {
	return len(value) == length && strings.Trim(value, "0123456789abcdef") == "" &&
		strings.Trim(value, "0") != ""
}

func (r Record) Validate() error {
	d := r.data
	validSchema := d.SchemaVersion == 1 && d.HealthDeadline == 0 || d.SchemaVersion == 2 && d.HealthDeadline > 0
	if d.Format != format || !validSchema ||
		!nonzeroHex(d.TrialID, 32) || !nonzeroHex(d.CandidateSHA256, 64) || !nonzeroHex(d.FallbackSHA256, 64) ||
		d.CandidateSHA256 == d.FallbackSHA256 {
		return ErrInvalid
	}
	hasBoot := nonzeroHex(d.BootID, 32) && d.ObservedAt >= 0
	observedInTime := hasBoot && !r.deadlineReached(d.ObservedAt)
	switch d.Phase {
	case BootPending:
		if d.Revision == 1 && d.BootID == "" && d.ObservedAt == 0 && d.Reason == "" {
			return nil
		}
	case BootObserved, HealthConfirmed:
		want := uint64(2)
		if d.Phase == HealthConfirmed {
			want = 3
		}
		if d.Revision == want && observedInTime && d.Reason == "" {
			return nil
		}
	case ReviewRequired:
		priorObservation := d.Revision == 3 && observedInTime
		switch d.Reason {
		case BootMismatch, Interrupted:
			if d.Revision == 2 && d.BootID == "" && d.ObservedAt == 0 || priorObservation {
				return nil
			}
		case HealthFailed:
			if priorObservation {
				return nil
			}
		case HealthDeadlineExpired:
			lateFirstObservation := d.Revision == 2 && hasBoot && r.deadlineReached(d.ObservedAt)
			if d.SchemaVersion == 2 && (priorObservation || lateFirstObservation) {
				return nil
			}
		}
	}
	return ErrInvalid
}

// ValidateTransition protects an existing record from rebinds, skips and
// changes after confirmation or review.
func ValidateTransition(current, next Record) error {
	if current.Validate() != nil || next.Validate() != nil {
		return ErrInvalid
	}
	if current.data.Binding != next.data.Binding || current.data.SchemaVersion != next.data.SchemaVersion ||
		current.data.HealthDeadline != next.data.HealthDeadline || next.Revision() != current.Revision()+1 {
		return ErrTransition
	}
	switch current.Phase() {
	case BootPending:
		if next.Phase() == BootObserved || next.Phase() == ReviewRequired {
			return nil
		}
	case BootObserved:
		if current.data.BootID == next.data.BootID &&
			current.data.ObservedAt == next.data.ObservedAt &&
			(next.Phase() == HealthConfirmed || next.Phase() == ReviewRequired) {
			return nil
		}
	}
	return ErrTransition
}

func (r Record) MarshalJSON() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(r.data)
}

func Decode(data []byte) (Record, error) {
	fields := []string{"format", "schema_version", "revision", "trial_id", "candidate_sha256", "fallback_sha256",
		"phase", "boot_id", "observed_at_ns", "reason"}
	schema := 1
	if _, err := configjson.DecodeEnvelope(data, MaxRecordBytes, 2, fields...); err != nil {
		schema = 2
		if _, err := configjson.DecodeEnvelope(data, MaxRecordBytes, 2, append(fields, "health_deadline_ns")...); err != nil {
			return Record{}, ErrInvalid
		}
	}
	var r Record
	if json.Unmarshal(data, &r.data) != nil || r.data.SchemaVersion != schema || r.Validate() != nil {
		return Record{}, ErrInvalid
	}
	return r, nil
}
