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
	if err := withRC0ReviewedSamba(ctx, id, revision, func(_ *identityowner.Owner, backend *smbexec.EnrollmentBackend,
		journal smbprovision.Journal, recheck func() error) error {
		observed, err := backend.Observe(ctx, journal.Account)
		if err != nil {
			return errRC0Review
		}
		if err := recheck(); err != nil {
			return err
		}
		report, err = rc0SambaPassdbObservation(journal, observed)
		return err
	}); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

func resetInheritedRC0SambaReviewPassword(ctx context.Context, id string, revision uint64, secret []byte) error {
	return withRC0ReviewedSamba(ctx, id, revision, func(owner *identityowner.Owner, backend *smbexec.EnrollmentBackend,
		journal smbprovision.Journal, _ func() error) error {
		return owner.ResetReviewedSambaPassword(ctx, journal, secret, backend)
	})
}

func resetInheritedRC0SambaReviewPasswordFromConsole(ctx context.Context, id string, revision uint64) error {
	return withRC0ReviewedSamba(ctx, id, revision, func(owner *identityowner.Owner, backend *smbexec.EnrollmentBackend,
		journal smbprovision.Journal, recheck func() error) error {
		observed, err := backend.Observe(ctx, journal.Account)
		if err != nil {
			return errRC0Review
		}
		report, err := rc0SambaPassdbObservation(journal, observed)
		if err != nil || report.Observation != "disabled" {
			return errRC0Review
		}
		secret, err := readRC0ConsoleSambaPassword(ctx)
		defer clear(secret)
		if err != nil {
			return err
		}
		if err := recheck(); err != nil {
			return err
		}
		return owner.ResetReviewedSambaPassword(ctx, journal, secret, backend)
	})
}

func disableInheritedRC0SambaReviewAccount(ctx context.Context, id string, revision uint64) error {
	return withRC0ReviewedSamba(ctx, id, revision, func(owner *identityowner.Owner, backend *smbexec.EnrollmentBackend,
		journal smbprovision.Journal, _ func() error) error {
		return owner.DisableReviewedSambaAccount(ctx, journal, backend)
	})
}

func withRC0ReviewedSamba(ctx context.Context, id string, revision uint64,
	action func(*identityowner.Owner, *smbexec.EnrollmentBackend, smbprovision.Journal, func() error) error) error {
	return withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		return withRC0ReviewedSambaState(ctx, root, id, revision, action)
	})
}

func withRC0ReviewedSambaState(ctx context.Context, root *os.File, id string, revision uint64,
	action func(*identityowner.Owner, *smbexec.EnrollmentBackend, smbprovision.Journal, func() error) error) (result error) {
	initial, err := inspectRC0SambaJournal(root, id)
	if err != nil || initial.StagePresent || initial.Phase != smbprovision.ReviewRequired || initial.Revision != revision {
		return errRC0Review
	}
	state, err := openRC0SambaState(root)
	if state == nil || err != nil {
		return errors.Join(errRC0Review, err)
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	stopped := func(ctx context.Context) bool {
		return ctx.Err() == nil && rc0BootServiceAbsent() && state.check(root, rc0SambaStateRole) == nil
	}
	owner, err := identityowner.OpenProvisionedForSambaReview(root, noRC0AllocationInventory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, owner.Close()) }()
	lookup, journal, err := fileserviceplan.SambaReviewLookupFromOwner(ctx, owner, id, revision)
	if err != nil {
		return err
	}
	configuration, err := runtimebundle.StageSambaEnrollmentConfiguration(ctx, lookup)
	if configuration != nil {
		defer func() { result = errors.Join(result, configuration.Close()) }()
	}
	if err != nil {
		return err
	}
	backend, err := smbexec.NewStoppedEnrollmentBackend(ctx, configuration, state.roles[0], state.roles[1], stopped)
	if backend != nil {
		defer func() { result = errors.Join(result, backend.Close()) }()
	}
	if err != nil {
		return err
	}
	recheck := func() error {
		current, retained, err := fileserviceplan.SambaReviewLookupFromOwner(ctx, owner, id, revision)
		final, readErr := inspectRC0SambaJournal(root, id)
		if err != nil || readErr != nil || final != initial || lookup.Fingerprint() != current.Fingerprint() ||
			journal != retained || !stopped(ctx) {
			return errRC0Review
		}
		return nil
	}
	if err := recheck(); err != nil {
		return err
	}
	return action(owner, backend, journal, recheck)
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
