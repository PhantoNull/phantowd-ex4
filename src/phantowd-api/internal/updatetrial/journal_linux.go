// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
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

// ConfirmHealth checks the current kernel boot and elapsed time before
// preparing a confirmation and again before making it visible to readers.
// The owner verifies the image identity and establishes readiness evidence.
func (j *Journal) ConfirmHealth(expected uint64, trialID, imageSHA256 string, health Health, maximumAge time.Duration) (Record, error) {
	var current Record
	var boot BootObservation
	var review *Record
	result, err := j.advanceWithCommit(expected, func(retained Record) (Record, error) {
		current = retained
		var err error
		boot, err = j.observeRunningBoot(trialID, imageSHA256)
		if err != nil {
			return Record{}, err
		}
		return current.ConfirmHealth(boot, health, maximumAge)
	}, func(revision uint64, next Record) error {
		if next.Phase() != HealthConfirmed {
			return j.store.Commit(revision, next)
		}
		return j.store.CommitWithPublicationDecision(revision, next, func() (*Record, error) {
			review = j.candidatePublicationReview(current, boot, health, maximumAge)
			return review, nil
		})
	})
	if err == nil && review != nil {
		return *review, nil
	}
	return result, err
}

func (j *Journal) candidatePublicationReview(current Record, boot BootObservation, health Health, maximumAge time.Duration) *Record {
	latest, err := j.observeRunningBoot(boot.TrialID, boot.ImageSHA256)
	if err == nil && (latest.BootID != boot.BootID || latest.At >= boot.At) {
		checked, err := current.ConfirmHealth(latest, health, maximumAge)
		if err == nil {
			if checked.Phase() == HealthConfirmed {
				return nil
			}
			return &checked
		}
	}
	// Missing or stale evidence cannot confirm a candidate that was already
	// staged behind a durable intent. Leave a stable outcome for fallback.
	review := current.review(Interrupted)
	return &review
}

// ConfirmFallback checks a separately verified fallback image against the
// retained review and records evidence from the running fallback kernel.
func (j *Journal) ConfirmFallback(expected uint64, trialID, imageSHA256 string, health Health, maximumAge time.Duration) (Record, error) {
	return j.confirmFallback(context.Background(), expected, trialID, imageSHA256, health, maximumAge, nil)
}

// ConfirmFallbackWithReceipt gives the owner the exact approved replacement to
// retain durably outside the journal before the journal publishes it. A receipt
// records approval only. Publication may still be interrupted or refused.
func (j *Journal) ConfirmFallbackWithReceipt(ctx context.Context, expected uint64, trialID, imageSHA256 string,
	health Health, maximumAge time.Duration, retain func(Record) error) (Record, error) {
	if ctx == nil || retain == nil {
		return Record{}, ErrInvalid
	}
	return j.confirmFallback(ctx, expected, trialID, imageSHA256, health, maximumAge, retain)
}

func (j *Journal) confirmFallback(ctx context.Context, expected uint64, trialID, imageSHA256 string, health Health, maximumAge time.Duration,
	retain func(Record) error) (Record, error) {
	var boot BootObservation
	var checkPublication func() error
	if retain != nil {
		checkPublication = func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			currentBoot, err := j.observeRunningBoot(trialID, imageSHA256)
			if err != nil {
				return err
			}
			if currentBoot.BootID != boot.BootID || currentBoot.At < boot.At {
				return ErrTransition
			}
			if err := validateFallbackHealth(currentBoot, health, 0, maximumAge); err != nil {
				return err
			}
			boot = currentBoot
			return ctx.Err()
		}
	}
	return j.advanceWithPublicationCheck(expected, func(current Record) (Record, error) {
		var err error
		boot, err = j.observeRunningBoot(trialID, imageSHA256)
		if err != nil {
			return Record{}, err
		}
		next, err := current.ConfirmFallback(boot, health, maximumAge)
		if err != nil || retain == nil {
			return next, err
		}
		if err := ctx.Err(); err != nil {
			return Record{}, err
		}
		if err := retain(next); err != nil {
			return Record{}, err
		}
		return next, checkPublication()
	}, checkPublication)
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
	return observeRunningBoot(j.readBoot, trialID, imageSHA256)
}

func observeRunningBoot(readBoot func() (string, time.Duration, error), trialID, imageSHA256 string) (BootObservation, error) {
	id, elapsed, err := readBoot()
	if err != nil {
		return BootObservation{}, ErrBootEvidenceUnavailable
	}
	return BootObservation{TrialID: trialID, ImageSHA256: imageSHA256, BootID: strings.ReplaceAll(id, "-", ""), At: elapsed}, nil
}

func (j *Journal) advance(expected uint64, decide func(Record) (Record, error)) (Record, error) {
	return j.advanceWithCommit(expected, decide, j.store.Commit)
}

func (j *Journal) advanceWithPublicationCheck(expected uint64, decide func(Record) (Record, error), check func() error) (Record, error) {
	if check == nil {
		return j.advance(expected, decide)
	}
	return j.advanceWithCommit(expected, decide, func(revision uint64, next Record) error {
		return j.store.CommitWithPublicationCheck(revision, next, check)
	})
}

func (j *Journal) advanceWithCommit(expected uint64, decide func(Record) (Record, error),
	commit func(uint64, Record) error) (Record, error) {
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
	if err := commit(expected, next); err != nil {
		return Record{}, err
	}
	return next, nil
}

func (j *Journal) Close() error { return j.store.Close() }
