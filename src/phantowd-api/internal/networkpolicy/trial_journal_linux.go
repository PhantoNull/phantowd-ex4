// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

type TrialJournal struct{ store *revisionstore.Store[Trial] }

const (
	TrialCurrentName = "network-trial.json"
	TrialMaxBytes    = maxTrialBytes
)

// OpenTrialJournal requires a private directory dedicated to a single trial.
// Any entry alongside the current record requires owner review.
func OpenTrialJournal(directory *os.File) (*TrialJournal, error) {
	store, err := revisionstore.OpenDirectoryWithCodec(directory, trialCodec())
	if err != nil {
		return nil, err
	}
	return &TrialJournal{store}, nil
}

func trialCodec() revisionstore.Codec[Trial] {
	return revisionstore.Codec[Trial]{
		CurrentName:        TrialCurrentName,
		PendingName:        "network-trial.pending",
		IntentName:         "network-trial.intent",
		MaxBytes:           maxTrialBytes,
		Decode:             decodeTrial,
		Validate:           Trial.validate,
		Revision:           Trial.Revision,
		ValidateTransition: validateTrialTransition,
		RefusePending:      true,
		RefuseExtraEntries: true,
	}
}

func ReviewTrialPublication(ctx context.Context, directory *os.File) (revisionstore.PublicationReview, error) {
	return revisionstore.ReviewPublication(ctx, directory, trialCodec())
}

// ConfirmTrialPublication reconciles an already named current record.
// A confirmed record under an active intent lacks a completed deadline
// check. Keep its original policy and leave network application to startup.
func ConfirmTrialPublication(ctx context.Context, directory *os.File, approved []byte) error {
	trial, err := decodeApprovedTrial(approved)
	if err != nil {
		return err
	}
	if trial.Phase() == TrialConfirmed {
		original := trial
		original.doc.Phase = TrialUsePrevious
		return revisionstore.RecoverPublishedIntent(ctx, directory, trialCodec(), trial, original)
	}
	return revisionstore.ReconcilePublishedIntent(ctx, directory, trialCodec(), trial)
}

// RetainTrialStage moves unpublished evidence out of the journal while
// keeping its approved current decision. It does not interpret stage bytes.
func RetainTrialStage(ctx context.Context, directory, parent *os.File, approved []byte) error {
	trial, err := decodeApprovedTrial(approved)
	if err != nil {
		return err
	}
	revision := strconv.FormatUint(trial.Revision(), 10)
	stage := ".network-trial-retained-" + revision
	if trial.Phase() == TrialConfirmed {
		return revisionstore.RetainStageForPublicationReview(ctx, directory, parent, trialCodec(), trial, stage)
	}
	return revisionstore.RetainUnpublishedStage(ctx, directory, parent, trialCodec(), trial, stage,
		".network-trial-retained-intent-"+revision)
}

func decodeApprovedTrial(approved []byte) (Trial, error) {
	trial, err := decodeTrial(bytes.NewReader(approved))
	if err != nil || trial.doc.PortMAC == "" {
		return Trial{}, ErrTrial
	}
	if _, err := trial.additiveIPv4Alias(); err != nil {
		return Trial{}, err
	}
	canonical, err := json.Marshal(trial)
	if err != nil || !bytes.Equal(canonical, approved) {
		return Trial{}, ErrTrial
	}
	return trial, nil
}

func (j *TrialJournal) Load() (Trial, error) { return j.store.Load() }

func (j *TrialJournal) Begin(trial Trial) error { return j.store.CommitPristine(trial) }

func (j *TrialJournal) Advance(expected uint64, next Trial) error {
	if expected == 0 {
		return ErrTrial
	}
	return j.store.Commit(expected, next)
}

func (j *TrialJournal) publishIPv4Confirmation(trial Trial, digest [32]byte, readClock func() (TrialClock, error)) (Trial, error) {
	now, err := readClock()
	if err != nil {
		return Trial{}, err
	}
	confirmed, err := trial.Confirm(now, digest)
	if err != nil {
		return Trial{}, err
	}
	selected := confirmed
	err = j.store.CommitWithPublicationDecision(trial.Revision(), confirmed, func() (*Trial, error) {
		latest, err := readClock()
		if err != nil {
			return nil, err
		}
		if latest.BootID == now.BootID && latest.Elapsed < now.Elapsed {
			return nil, revisionstore.ErrReview
		}
		recovery, err := trial.CheckRecovery(latest)
		if err != nil || recovery.Phase() != TrialUsePrevious {
			return nil, err
		}
		// The confirmation may have been renamed, but the publication
		// intent protects it until the checked outcome is durable.
		selected = recovery
		return &recovery, nil
	})
	if err != nil {
		return Trial{}, fmt.Errorf("record IPv4 trial confirmation: %w", err)
	}
	if selected.Phase() == TrialUsePrevious {
		return selected, ErrTrial
	}
	return selected, nil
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
