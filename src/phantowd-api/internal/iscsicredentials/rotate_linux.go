// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package iscsicredentials

import (
	"context"
	"io"
	"maps"
	"math"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
)

// RotateOffline replaces values for the same complete, confirmed reference
// set. The launcher must fence new starts and verify teardown of the old
// target before calling it. The store also excludes concurrent owners,
// active claims and unpublished evidence.
func (o *Owner) RotateOffline(ctx context.Context, policy *naspolicystore.Lease, expected uint64, input io.Reader) error {
	if o == nil || o.self != o || o.store == nil || ctx == nil || ctx.Err() != nil ||
		policy == nil || input == nil || expected == 0 || expected == math.MaxUint64 ||
		os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrInvalid
	}
	next, err := readCredentialInput(input)
	if err != nil || next.Revision != expected+1 || len(next.Entries) == 0 {
		return ErrInvalid
	}
	confirmed, err := policy.Snapshot(ctx)
	if err != nil {
		return ErrReview
	}
	nextValues := credentialValues(next)
	if count, err := matchPolicyCredentials(confirmed, nextValues); err != nil || count != len(nextValues) {
		return ErrInvalid
	}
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
