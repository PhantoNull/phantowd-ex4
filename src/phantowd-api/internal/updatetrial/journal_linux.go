// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

const (
	currentName = "trial.json"
	pendingName = "trial.pending"
	intentName  = "trial.intent"
)

var ErrBootEvidenceUnavailable = errors.New("update trial running boot evidence is unavailable")

// Journal holds the lifetime lock on a dedicated update trial directory.
// Any entry besides the current record requires review before reuse.
type Journal struct {
	store    *revisionstore.Store[Record]
	readBoot func() (string, time.Duration, error)
}

// OpenJournal retains its own descriptor to a trusted, separately
// provisioned directory. The caller must qualify the medium and ensure
// that every writer uses the same lock. No trial is created on open.
func OpenJournal(directory *os.File) (*Journal, error) {
	store, err := revisionstore.OpenDirectoryWithCodec(directory, journalCodec())
	if err != nil {
		return nil, err
	}
	return &Journal{store: store, readBoot: bootidentity.ReadWithElapsed}, nil
}

func journalCodec() revisionstore.Codec[Record] {
	return revisionstore.Codec[Record]{
		CurrentName: currentName,
		PendingName: pendingName,
		IntentName:  intentName,
		MaxBytes:    MaxRecordBytes,
		Decode: func(reader io.Reader) (Record, error) {
			data, err := io.ReadAll(io.LimitReader(reader, MaxRecordBytes+1))
			if err != nil {
				return Record{}, err
			}
			return Decode(data)
		},
		Validate:           Record.Validate,
		Revision:           Record.Revision,
		ValidateTransition: ValidateTransition,
		RefusePending:      true,
		RefuseExtraEntries: true,
	}
}

func (j *Journal) Load() (Record, error) { return j.store.Load() }

// Begin publishes the initial trial in a pristine directory. The owner
// independently verifies the staged candidate and fallback.
func (j *Journal) Begin(initial Record) error {
	if initial.data.SchemaVersion == initialBootSchema {
		return ErrInvalid
	}
	return j.store.CommitPristine(initial)
}

// BeginFromRunningBoot records the preparation boot in a pristine journal.
// The caller supplies the independently verified candidate and fallback.
// A later observation must come from a different kernel boot.
func (j *Journal) BeginFromRunningBoot(binding Binding, deadline time.Duration) (Record, error) {
	id, _, err := j.readBoot()
	if err != nil {
		return Record{}, ErrBootEvidenceUnavailable
	}
	record, err := newPending(binding, initialBootSchema, deadline, strings.ReplaceAll(id, "-", ""))
	if err != nil {
		return Record{}, err
	}
	if err := j.store.CommitPristine(record); err != nil {
		return Record{}, err
	}
	return record, nil
}

// ObserveBoot records the running kernel boot for an independently verified
// trial and candidate image, or review if their binding differs.
func (j *Journal) ObserveBoot(expected uint64, trialID, imageSHA256 string) (Record, error) {
	return j.advance(expected, func(current Record) (Record, error) {
		boot, err := j.observeRunningBoot(trialID, imageSHA256)
		if err != nil {
			return Record{}, err
		}
		return current.ObserveBoot(boot)
	})
}

// ConfirmHealth compares the supplied evidence with the current kernel boot
// and elapsed time before attempting the journal commit. The owner verifies
// the image identity and establishes the individual readiness observations.
func (j *Journal) ConfirmHealth(expected uint64, trialID, imageSHA256 string, health Health, maximumAge time.Duration) (Record, error) {
	return j.advance(expected, func(current Record) (Record, error) {
		boot, err := j.observeRunningBoot(trialID, imageSHA256)
		if err != nil {
			return Record{}, err
		}
		return current.ConfirmHealth(boot, health, maximumAge)
	})
}

// ConfirmFallback checks a separately verified fallback image against the
// retained review and records evidence from the running fallback kernel.
func (j *Journal) ConfirmFallback(expected uint64, trialID, imageSHA256 string, health Health, maximumAge time.Duration) (Record, error) {
	return j.advance(expected, func(current Record) (Record, error) {
		boot, err := j.observeRunningBoot(trialID, imageSHA256)
		if err != nil {
			return Record{}, err
		}
		return current.ConfirmFallback(boot, health, maximumAge)
	})
}

// MarkInterrupted retains the current binding for review without selecting a
// boot path. It can record interruption even when boot evidence is missing.
func (j *Journal) MarkInterrupted(expected uint64) (Record, error) {
	return j.advance(expected, Record.MarkInterrupted)
}

// MarkUnobservedAfterDeadline records an interruption after a distinct
// running boot has reached the deadline without recording the candidate.
// The running boot identity alone establishes neither image identity.
func (j *Journal) MarkUnobservedAfterDeadline(expected uint64) (Record, error) {
	return j.advance(expected, func(current Record) (Record, error) {
		if current.Phase() != BootPending || current.data.InitialBootID == "" {
			return Record{}, ErrTransition
		}
		id, elapsed, err := j.readBoot()
		if err != nil {
			return Record{}, ErrBootEvidenceUnavailable
		}
		switch current.unobservedDeadline(strings.ReplaceAll(id, "-", ""), elapsed) {
		case "expired":
			return current.MarkInterrupted()
		case "open":
			return Record{}, ErrHealthPending
		case "unavailable":
			return Record{}, ErrBootEvidenceUnavailable
		default:
			return Record{}, ErrTransition
		}
	})
}

func (j *Journal) observeRunningBoot(trialID, imageSHA256 string) (BootObservation, error) {
	id, elapsed, err := j.readBoot()
	if err != nil {
		return BootObservation{}, ErrBootEvidenceUnavailable
	}
	return BootObservation{TrialID: trialID, ImageSHA256: imageSHA256, BootID: strings.ReplaceAll(id, "-", ""), At: elapsed}, nil
}

func (j *Journal) advance(expected uint64, decide func(Record) (Record, error)) (Record, error) {
	if expected == 0 {
		return Record{}, ErrTransition
	}
	current, err := j.Load()
	if err != nil {
		return Record{}, err
	}
	if expected != current.Revision() {
		return Record{}, revisionstore.ErrConflict
	}
	next, err := decide(current)
	if err != nil {
		return Record{}, err
	}
	if err := j.store.Commit(expected, next); err != nil {
		return Record{}, err
	}
	return next, nil
}

func (j *Journal) Close() error { return j.store.Close() }
