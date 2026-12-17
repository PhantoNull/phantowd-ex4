// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package iscsicredentials

import (
	"bytes"
	"context"
	"io"
	"maps"
	"math"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

// ReviewOfflineRotation observes publication evidence without opening a writer
// or returning credential values. The caller retains the stopped-state fence.
func ReviewOfflineRotation(ctx context.Context, directory *os.File) (revisionstore.PublicationReview, error) {
	report, err := revisionstore.ReviewPublication(ctx, directory, codec())
	return report, mapError(err)
}

// RotateOffline replaces values for the same complete, confirmed reference
// set. The launcher must fence new starts and verify teardown of the old
// target before calling it. The store also excludes concurrent owners,
// active claims and unpublished evidence.
func (o *Owner) RotateOffline(ctx context.Context, policy *naspolicystore.Lease, expected uint64, input io.Reader) error {
	if o == nil || o.self != o || o.store == nil {
		return ErrInvalid
	}
	next, confirmed, err := readRotationInput(ctx, policy, expected, input)
	if err != nil {
		return err
	}
	nextValues := credentialValues(next)
	current, err := o.store.Snapshot(ctx)
	if err != nil {
		return mapError(err)
	}
	currentValues := credentialValues(current)
	if count, err := matchPolicyCredentials(confirmed, currentValues); err != nil || count != len(currentValues) {
		return ErrReview
	}
	if err := policy.Verify(ctx); err != nil {
		return ErrReview
	}
	if current.Revision == next.Revision && maps.Equal(currentValues, nextValues) {
		// A retry after a lost reply confirms exact committed values. Opening
		// the directory already re-established its durability boundary.
		return o.Verify(ctx)
	}
	if current.Revision != expected || maps.Equal(currentValues, nextValues) {
		return ErrInvalid
	}
	if err := o.store.Commit(ctx, expected, next); err != nil {
		return mapError(err)
	}
	if err := policy.Verify(ctx); err != nil {
		return ErrReview
	}
	return o.Verify(ctx)
}

// CompleteOfflineRotation re-establishes the durable boundary after a known
// replacement already reached the current filename. Its offline caller must
// retain the same state and service exclusion as for RotateOffline.
func CompleteOfflineRotation(ctx context.Context, directory *os.File, policy *naspolicystore.Lease, expected uint64, input io.Reader) error {
	next, _, err := readRotationInput(ctx, policy, expected, input)
	if err != nil {
		return err
	}
	if err := policy.Verify(ctx); err != nil {
		return ErrReview
	}
	if err := revisionstore.ReconcilePublishedIntentWithCheck(ctx, directory, codec(), next, func() error {
		return policy.Verify(ctx)
	}); err != nil {
		return mapError(err)
	}
	return mapError(policy.Verify(ctx))
}

// PublishOfflineRotationStage resumes only the approved replacement under the
// existing publication intent. A separate confirmation retires the intent.
func PublishOfflineRotationStage(ctx context.Context, directory *os.File, policy *naspolicystore.Lease, expected uint64,
	baseBytes, nextBytes []byte, baseProof, nextProof unix.Stat_t) error {
	next, confirmed, err := readRotationInput(ctx, policy, expected, bytes.NewReader(nextBytes))
	if err != nil {
		return err
	}
	base, err := readCredentialInput(bytes.NewReader(baseBytes))
	if err != nil || base.Revision != expected {
		return ErrInvalid
	}
	if count, err := matchPolicyCredentials(confirmed, credentialValues(base)); err != nil || count != len(base.Entries) {
		return ErrInvalid
	}
	rotationCodec := codec()
	rotationCodec.ValidateTransition = func(base, next document) error {
		// Both documents already match the exact same confirmed references.
		if maps.Equal(credentialValues(base), credentialValues(next)) {
			return ErrInvalid
		}
		return nil
	}
	if err := policy.Verify(ctx); err != nil {
		return ErrReview
	}
	if err := revisionstore.ResumeUnpublishedIntent(ctx, directory, rotationCodec, base, next, baseProof, nextProof); err != nil {
		return mapError(err)
	}
	return mapError(policy.Verify(ctx))
}

func readRotationInput(ctx context.Context, policy *naspolicystore.Lease, expected uint64, input io.Reader) (document, naspolicy.Config, error) {
	if ctx == nil || ctx.Err() != nil || policy == nil || input == nil || expected == 0 || expected == math.MaxUint64 ||
		os.Getuid() != 0 || os.Geteuid() != 0 {
		return document{}, naspolicy.Config{}, ErrInvalid
	}
	next, err := readCredentialInput(input)
	if err != nil || next.Revision != expected+1 || len(next.Entries) == 0 {
		return document{}, naspolicy.Config{}, ErrInvalid
	}
	confirmed, err := policy.Snapshot(ctx)
	if err != nil {
		return document{}, naspolicy.Config{}, ErrReview
	}
	if count, err := matchPolicyCredentials(confirmed, credentialValues(next)); err != nil || count != len(next.Entries) {
		return document{}, naspolicy.Config{}, ErrInvalid
	}
	return next, confirmed, nil
}
