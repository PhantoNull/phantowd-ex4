// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

func confirmInheritedRC0NASPublication(ctx context.Context, installation string) error {
	return withInheritedRC0NASPublication(ctx, installation, func(policy, _ *os.File, approved []byte, _ unix.Stat_t) error {
		return naspolicystore.ConfirmPublished(ctx, policy, installation, approved)
	})
}

func retainInheritedRC0NASStage(ctx context.Context, installation string, attempt uint64) error {
	return withInheritedRC0NASPublication(ctx, installation, func(policy, root *os.File, approved []byte, proof unix.Stat_t) error {
		return revisionstore.RetainUnpublishedNASPolicyAtAttempt(ctx, policy, root, installation, approved, proof, attempt)
	})
}

func retainInheritedRC0NASReceiptStage(ctx context.Context, installation string) error {
	return withInheritedRC0NASPublication(ctx, installation, func(policy, root *os.File, approved []byte, proof unix.Stat_t) error {
		return revisionstore.RetainNASReceiptStage(ctx, policy, root, installation, approved, proof)
	})
}

func retainInheritedRC0NASBaseStage(ctx context.Context, installation string) error {
	return withInheritedRC0NASPublication(ctx, installation, func(policy, root *os.File, approved []byte, proof unix.Stat_t) error {
		return revisionstore.RetainNASBaseStage(ctx, policy, root, installation, approved, proof)
	})
}

func withInheritedRC0NASPublication(ctx context.Context, installation string,
	operation func(policy, root *os.File, approved []byte, proof unix.Stat_t) error) error {
	if installation == "" {
		return errRC0Review
	}
	return withWithdrawnRC0Boot(ctx, func() (result error) {
		state, err := takeStartupFile(3, unix.S_IFDIR)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, state.Close()) }()
		approved, proofInfo, err := readRC0PolicyGrant(4)
		if err != nil {
			return err
		}
		root, err := lockRC0StateRoot(state)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		if _, err := observeRC0PrivateStateDirectory(root); err != nil {
			return err
		}
		const role = "nas-policy"
		policy, err := openRC0Role(root, role, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, policy.Close()) }()
		original, err := observeRC0PrivateStateDirectory(policy)
		if err != nil || !sameRC0PrivateStateRole(root, role, original) || !independentRC0PolicyProof(policy, proofInfo) {
			return errRC0Review
		}
		if err := operation(policy, root, approved, proofInfo); err != nil {
			return err
		}
		if !sameRC0PrivateStateRole(root, role, original) {
			return errRC0Review
		}
		return nil
	})
}

type rc0NASPublicationReview struct {
	SchemaVersion   int    `json:"schema_version"`
	State           string `json:"state"`
	CurrentRevision uint64 `json:"current_revision,omitempty"`
	BasePresent     bool   `json:"base_present"`
	StagePresent    bool   `json:"stage_present"`
}

// The caller keeps the supervisor stopped and holds the original state lock.
func reviewRC0NASState(ctx context.Context, root *os.File, installation, confirmedSHA256 string) (_ revisionstore.NASEvidenceObservation, _ bool, result error) {
	const role = "nas-policy"
	policy, err := openRC0Role(root, role, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return revisionstore.NASEvidenceObservation{}, false, err
	}
	defer func() { result = errors.Join(result, policy.Close()) }()
	original, err := observeRC0PrivateStateDirectory(policy)
	if err != nil || !sameRC0PrivateStateRole(root, role, original) {
		return revisionstore.NASEvidenceObservation{}, false, errRC0Review
	}
	var observed revisionstore.NASEvidenceObservation
	var matched bool
	if confirmedSHA256 == "" {
		observed, err = naspolicystore.ReviewPublication(ctx, policy, installation)
	} else {
		observed, matched, err = naspolicystore.ReviewPublicationAgainst(ctx, policy, installation, confirmedSHA256)
	}
	if err != nil || !sameRC0PrivateStateRole(root, role, original) {
		return revisionstore.NASEvidenceObservation{}, false, errRC0Review
	}
	return observed, matched, nil
}

func reviewStoppedRC0NASPolicy(ctx context.Context, root *os.File, plan rc0BootPlan) string {
	observed, matched, err := reviewRC0NASState(ctx, root, plan.Installation, plan.PolicySHA256)
	if err != nil || observed.CurrentRevision == 0 {
		return "nas-policy-state-unconfirmed"
	}
	complete := observed.Kind == naspolicyevidence.NoRecordedOperation && observed.Roles == 2 ||
		observed.Kind == naspolicyevidence.MatchingLocalRecords && observed.Roles == 5
	if !complete || observed.Pending {
		return "nas-policy-publication-unconfirmed"
	}
	if !matched {
		return "nas-policy-confirmation-unavailable"
	}
	return ""
}

func writeInheritedRC0NASPublicationReview(ctx context.Context, installation string, output io.Writer) error {
	report := rc0NASPublicationReview{SchemaVersion: 1}
	if installation == "" {
		return errRC0Review
	}
	if err := withWithdrawnRC0Boot(ctx, func() (result error) {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		if _, err := observeRC0PrivateStateDirectory(root); err != nil {
			return err
		}
		observed, _, err := reviewRC0NASState(ctx, root, installation, "")
		if err != nil {
			return err
		}
		report.CurrentRevision = observed.CurrentRevision
		report.BasePresent = observed.BasePresent
		report.StagePresent = observed.Pending
		switch observed.Kind {
		case naspolicyevidence.InvalidPolicy:
			report.State = "invalid-policy"
		case naspolicyevidence.NoRecordedOperation:
			report.State = "no-recorded-operation"
		case naspolicyevidence.UnconfirmedBase:
			report.State = "unconfirmed-base"
		case naspolicyevidence.UnconfirmedBaseWithPreviousReceipt:
			report.State = "unconfirmed-base-with-previous-receipt"
		case naspolicyevidence.UnconfirmedPublication:
			report.State = "unconfirmed-publication"
		case naspolicyevidence.MatchingLocalRecords:
			report.State = "matching-local-records"
		case naspolicyevidence.Inconsistent:
			report.State = "inconsistent"
		default:
			return errRC0Review
		}
		return nil
	}); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}
