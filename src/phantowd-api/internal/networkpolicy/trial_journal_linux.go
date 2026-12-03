// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

type TrialJournal struct{ store *revisionstore.Store[Trial] }

// OpenTrialJournal requires a private directory dedicated to a single trial.
// Any entry alongside the current record requires owner review.
func OpenTrialJournal(directory *os.File) (*TrialJournal, error) {
	store, err := revisionstore.OpenDirectoryWithCodec(directory, revisionstore.Codec[Trial]{
		CurrentName:        "network-trial.json",
		PendingName:        "network-trial.pending",
		IntentName:         "network-trial.intent",
		MaxBytes:           maxTrialBytes,
		Decode:             decodeTrial,
		Validate:           Trial.validate,
		Revision:           Trial.Revision,
		ValidateTransition: validateTrialTransition,
		RefusePending:      true,
		RefuseExtraEntries: true,
	})
	if err != nil {
		return nil, err
	}
	return &TrialJournal{store}, nil
}

func (j *TrialJournal) Load() (Trial, error) { return j.store.Load() }

func (j *TrialJournal) Begin(trial Trial) error { return j.store.CommitPristine(trial) }

func (j *TrialJournal) Advance(expected uint64, next Trial) error {
	if expected == 0 {
		return ErrTrial
	}
	return j.store.Commit(expected, next)
}

func (j *TrialJournal) Close() error { return j.store.Close() }

// ReadTrialClock reads the local Linux boot identity and elapsed boot time,
// including suspension. Wall-clock adjustments cannot extend a trial.
func ReadTrialClock() (TrialClock, error) {
	id, elapsed, err := bootidentity.ReadWithElapsed()
	if err != nil {
		return TrialClock{}, ErrTrial
	}
	now := TrialClock{BootID: id, Elapsed: elapsed}
	if !now.valid() {
		return TrialClock{}, ErrTrial
	}
	return now, nil
}
