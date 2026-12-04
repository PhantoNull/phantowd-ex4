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
	ErrInvalid           = errors.New("invalid update trial record or evidence")
	ErrTransition        = errors.New("update trial transition refused")
	ErrHealthPending     = errors.New("update trial health remains unconfirmed")
	ErrFallbackUnhealthy = errors.New("update trial fallback health failed")
)

const initialBootSchema = 4

type Phase string

const (
	BootPending       Phase = "boot-pending"
	BootObserved      Phase = "boot-observed"
	HealthConfirmed   Phase = "health-confirmed"
	ReviewRequired    Phase = "review-required"
	FallbackConfirmed Phase = "fallback-confirmed"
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
	Phase               Phase         `json:"phase"`
	InitialBootID       string        `json:"initial_boot_id,omitempty"`
	BootID              string        `json:"boot_id"`
	ObservedAt          time.Duration `json:"observed_at_ns"`
	Reason              ReviewReason  `json:"reason"`
	HealthDeadline      time.Duration `json:"health_deadline_ns,omitempty"`
	FallbackBootID      string        `json:"fallback_boot_id,omitempty"`
	FallbackConfirmedAt time.Duration `json:"fallback_confirmed_at_ns,omitempty"`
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

// Health records independent checks from the observed trial boot.
type Health struct {
	Management, Storage, Identity, Cooling HealthObservation
}

// NewPending prepares the initial logical record for an already staged trial.
// Its binding is an input from the caller, with no verification performed here.
func NewPending(binding Binding) (Record, error) {
	return newPending(binding, 1, 0, "")
}

// NewPendingWithHealthDeadline binds the latest admissible confirmation to
// the candidate kernel's elapsed boot clock. The exact deadline is excluded.
// The owner supplies a qualified positive interval before staging the trial.
func NewPendingWithHealthDeadline(binding Binding, deadline time.Duration) (Record, error) {
	return newPending(binding, 2, deadline, "")
}

func newPending(binding Binding, schema int, deadline time.Duration, initialBootID string) (Record, error) {
	r := Record{document{Format: format, SchemaVersion: schema, Revision: 1, Binding: binding,
		Phase: BootPending, HealthDeadline: deadline, InitialBootID: initialBootID}}
	if err := r.Validate(); err != nil {
		return Record{}, err
	}
	return r, nil
}

func (r Record) Phase() Phase         { return r.data.Phase }
func (r Record) Revision() uint64     { return r.data.Revision }
func (r Record) Reason() ReviewReason { return r.data.Reason }
func (r Record) Binding() Binding     { return r.data.Binding }

func (r Record) ObserveBoot(observation BootObservation) (Record, error) {
	if r.Validate() != nil || !observation.valid() {
		return Record{}, ErrInvalid
	}
	if r.Phase() != BootPending || observation.BootID == r.data.InitialBootID {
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
	pending, failed, err := evaluateHealth(observation, health, r.data.ObservedAt, maximumAge)
	if err != nil {
		return Record{}, err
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

// ConfirmFallback records recovery evidence for the exact fallback and a
// distinct running boot after review. A recorded preparation boot allows
// confirmation when the candidate never reached the journal.
func (r Record) ConfirmFallback(observation BootObservation, health Health, maximumAge time.Duration) (Record, error) {
	if r.Validate() != nil || !observation.valid() || observation.At == 0 || maximumAge <= 0 {
		return Record{}, ErrInvalid
	}
	if r.Phase() != ReviewRequired || r.data.TrialID != observation.TrialID ||
		r.data.FallbackSHA256 != observation.ImageSHA256 || r.data.BootID == observation.BootID ||
		r.data.InitialBootID == observation.BootID {
		return Record{}, ErrTransition
	}
	if r.data.SchemaVersion != initialBootSchema && (r.data.SchemaVersion != 2 || r.data.BootID == "") {
		return Record{}, ErrTransition
	}
	if err := validateFallbackHealth(observation, health, 0, maximumAge); err != nil {
		return Record{}, err
	}
	r.data.Revision++
	if r.data.SchemaVersion == 2 {
		r.data.SchemaVersion = 3
	}
	r.data.Phase = FallbackConfirmed
	r.data.FallbackBootID = observation.BootID
	r.data.FallbackConfirmedAt = observation.At
	return r, nil
}

func validateFallbackHealth(boot BootObservation, health Health, earliest, maximumAge time.Duration) error {
	pending, failed, err := evaluateHealth(boot, health, earliest, maximumAge)
	if err != nil {
		return err
	}
	if failed {
		return ErrFallbackUnhealthy
	}
	if pending {
		return ErrHealthPending
	}
	return nil
}

func evaluateHealth(boot BootObservation, health Health, earliest, maximumAge time.Duration) (pending, failed bool, err error) {
	checks := [...]HealthObservation{health.Management, health.Storage, health.Identity, health.Cooling}
	for _, check := range checks {
		if check.Status > Failed {
			return false, false, ErrInvalid
		}
		if check.Status == Unknown || check.BootID != boot.BootID || check.At < earliest ||
			check.At > boot.At || boot.At-check.At > maximumAge {
			pending = true
			continue
		}
		failed = failed || check.Status == Failed
	}
	return pending, failed, nil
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

// A preparation boot can stay up while awaiting a reboot. Only the clock
// of a subsequent boot is relevant before the first candidate observation.
func (r Record) unobservedDeadline(runningBoot string, elapsed time.Duration) string {
	if r.Phase() != BootPending || r.data.InitialBootID == "" || r.data.InitialBootID == runningBoot {
		return ""
	}
	if !nonzeroHex(runningBoot, 32) || elapsed < 0 {
		return "unavailable"
	}
	if r.deadlineReached(elapsed) {
		return "expired"
	}
	return "open"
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
	validSchema := d.SchemaVersion == 1 && d.HealthDeadline == 0 ||
		d.SchemaVersion == 2 && d.HealthDeadline > 0 || d.SchemaVersion == 3 && d.Phase == FallbackConfirmed
	if d.SchemaVersion == initialBootSchema {
		validSchema = d.HealthDeadline > 0 && nonzeroHex(d.InitialBootID, 32) && d.InitialBootID != d.BootID
	} else if d.InitialBootID != "" {
		return ErrInvalid
	}
	if d.Phase != FallbackConfirmed && (d.FallbackBootID != "" || d.FallbackConfirmedAt != 0) {
		return ErrInvalid
	}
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
			if d.HealthDeadline > 0 && (priorObservation || lateFirstObservation) {
				return nil
			}
		}
	case FallbackConfirmed:
		if (d.SchemaVersion == 3 && hasBoot || d.SchemaVersion == initialBootSchema) &&
			nonzeroHex(d.FallbackBootID, 32) && d.FallbackBootID != d.BootID &&
			d.FallbackBootID != d.InitialBootID && d.FallbackConfirmedAt > 0 &&
			(d.Revision == 3 || d.Revision == 4) {
			return r.reviewedCandidate().Validate()
		}
	}
	return ErrInvalid
}

// reviewedCandidate projects a fallback confirmation back to the exact
// review evidence that must precede it in the journal.
func (r Record) reviewedCandidate() Record {
	if r.data.SchemaVersion == 3 {
		r.data.SchemaVersion = 2
	}
	r.data.Revision--
	r.data.Phase = ReviewRequired
	r.data.FallbackBootID = ""
	r.data.FallbackConfirmedAt = 0
	return r
}

// ValidateTransition protects an existing record from rebinds, skips and
// changes after confirmation. A reviewed candidate can retain a separate
// fallback confirmation while preserving its original disposition.
func ValidateTransition(current, next Record) error {
	if current.Validate() != nil || next.Validate() != nil {
		return ErrInvalid
	}
	if next.Phase() == FallbackConfirmed && current == next.reviewedCandidate() {
		return nil
	}
	if current.data.Binding != next.data.Binding || current.data.SchemaVersion != next.data.SchemaVersion ||
		current.data.HealthDeadline != next.data.HealthDeadline || current.data.InitialBootID != next.data.InitialBootID ||
		next.Revision() != current.Revision()+1 {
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
	var r Record
	if len(data) > MaxRecordBytes || json.Unmarshal(data, &r.data) != nil {
		return Record{}, ErrInvalid
	}
	fields := []string{"format", "schema_version", "revision", "trial_id", "candidate_sha256", "fallback_sha256",
		"phase", "boot_id", "observed_at_ns", "reason"}
	switch r.data.SchemaVersion {
	case 1:
	case 2:
		fields = append(fields, "health_deadline_ns")
	case 3:
		fields = append(fields, "health_deadline_ns", "fallback_boot_id", "fallback_confirmed_at_ns")
	case initialBootSchema:
		fields = append(fields, "health_deadline_ns", "initial_boot_id")
		if r.Phase() == FallbackConfirmed {
			fields = append(fields, "fallback_boot_id", "fallback_confirmed_at_ns")
		}
	default:
		return Record{}, ErrInvalid
	}
	if _, err := configjson.DecodeEnvelope(data, MaxRecordBytes, 2, fields...); err != nil || r.Validate() != nil {
		return Record{}, ErrInvalid
	}
	return r, nil
}
