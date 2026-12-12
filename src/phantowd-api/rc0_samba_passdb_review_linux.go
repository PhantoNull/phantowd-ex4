// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/fileserviceplan"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/runtimebundle"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbexec"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
)

type rc0SambaPassdbReview struct {
	SchemaVersion int    `json:"schema_version"`
	Journal       uint64 `json:"journal_revision"`
	Observation   string `json:"observation"`
}

func writeInheritedRC0SambaPassdbReview(ctx context.Context, id string, revision uint64, output io.Writer) error {
	var report rc0SambaPassdbReview
	if err := withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		report, err = observeRC0SambaPassdb(ctx, root, id, revision)
		return err
	}); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

func observeRC0SambaPassdb(ctx context.Context, root *os.File, id string, revision uint64) (_ rc0SambaPassdbReview, result error) {
	stopped := func(ctx context.Context) bool { return ctx.Err() == nil && rc0BootServiceAbsent() }
	initial, err := inspectRC0SambaJournal(root, id)
	if !stopped(ctx) || err != nil || initial.StagePresent || initial.Phase != smbprovision.ReviewRequired || initial.Revision != revision {
		return rc0SambaPassdbReview{}, errRC0Review
	}
	state, err := openRC0SambaState(root)
	if state == nil || err != nil {
		return rc0SambaPassdbReview{}, errors.Join(errRC0Review, err)
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	owner, err := identityowner.OpenProvisionedForSambaReview(root, noRC0AllocationInventory)
	if err != nil {
		return rc0SambaPassdbReview{}, err
	}
	defer func() { result = errors.Join(result, owner.Close()) }()
	lookup, journal, err := fileserviceplan.SambaReviewLookupFromOwner(ctx, owner, id, revision)
	if err != nil {
		return rc0SambaPassdbReview{}, err
	}
	configuration, err := runtimebundle.StageSambaEnrollmentConfiguration(ctx, lookup)
	if configuration != nil {
		defer func() { result = errors.Join(result, configuration.Close()) }()
	}
	if err != nil {
		return rc0SambaPassdbReview{}, err
	}
	backend, err := smbexec.NewStoppedEnrollmentBackend(ctx, configuration, state.roles[0], state.roles[1], stopped)
	if backend != nil {
		defer func() { result = errors.Join(result, backend.Close()) }()
	}
	if err != nil {
		return rc0SambaPassdbReview{}, err
	}
	current, retained, err := fileserviceplan.SambaReviewLookupFromOwner(ctx, owner, id, revision)
	if err != nil || lookup.Fingerprint() != current.Fingerprint() || journal != retained ||
		state.check(root, rc0SambaStateRole) != nil || !stopped(ctx) {
		return rc0SambaPassdbReview{}, errRC0Review
	}
	observed, err := backend.Observe(ctx, journal.Account)
	if err != nil {
		return rc0SambaPassdbReview{}, errRC0Review
	}
	current, retained, err = fileserviceplan.SambaReviewLookupFromOwner(ctx, owner, id, revision)
	final, readErr := inspectRC0SambaJournal(root, id)
	if err != nil || readErr != nil || final != initial || lookup.Fingerprint() != current.Fingerprint() ||
		journal != retained || state.check(root, rc0SambaStateRole) != nil || !stopped(ctx) {
		return rc0SambaPassdbReview{}, errRC0Review
	}
	return rc0SambaPassdbObservation(journal, observed)
}

func rc0SambaPassdbObservation(journal smbprovision.Journal, observed smbprovision.Observation) (rc0SambaPassdbReview, error) {
	if journal.Phase != smbprovision.ReviewRequired || journal.ValidateObservation(observed) != nil ||
		(observed.Present && journal.SID == "") {
		return rc0SambaPassdbReview{}, errRC0Review
	}
	status := "absent"
	if observed.Present {
		status = "enabled"
		if observed.Disabled {
			status = "disabled"
		}
	}
	return rc0SambaPassdbReview{SchemaVersion: 1, Journal: journal.Revision, Observation: status}, nil
}
