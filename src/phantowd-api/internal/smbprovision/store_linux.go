// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Linux durable state machine and interruption recovery implementation.
package smbprovision

import (
	"bytes"
	"context"
	"errors"
	"math"
	"sync"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
)

// Backend is trusted root-side code. Implementations use a fixed Samba config,
// bounded commands, stdin-only secrets and redacted observations. A caller must
// serialize all Unix, registry, passdb and journal writers around every method.
type Backend interface {
	Observe(context.Context, serviceaccounts.Account) (Observation, error)
	CreateDisabled(context.Context, serviceaccounts.Account) error
	SetPasswordDisabled(context.Context, serviceaccounts.Account, []byte) error
	Enable(context.Context, serviceaccounts.Account) error
	Disable(context.Context, serviceaccounts.Account) error
}

// SessionRevocationBackend is implemented by profiles that can decline
// revocation before the journal or passdb changes.
type SessionRevocationBackend interface {
	CanRevokeSMBSessions() bool
}

// OfflineDisableBackend requires separately retained service exclusion and
// applies only while no Samba lifetime can admit a session.
type OfflineDisableBackend interface {
	CanDisableOffline(context.Context) bool
	DisableOffline(context.Context, serviceaccounts.Account) error
}

// Store owns one account's Samba credential journal in a caller-provisioned
// private directory. It never persists supplied secrets.
// Never copy a Store.
type Store struct {
	mu      sync.Mutex
	engine  *revisionstore.Store[Journal]
	backend Backend
}

// Open binds one trusted in-process backend for the lifetime of the journal
// handle. A nil backend permits recovery and inspection only; native mutations
// require a backend fixed when this Store is opened.
func Open(directory string, backend Backend) (*Store, error) {
	e, err := revisionstore.OpenWithCodec(directory, revisionstore.Codec[Journal]{
		CurrentName: "smb-operation.json", PendingName: ".smb-operation.pending",
		MaxBytes: MaxBytes, Decode: Decode, Validate: Journal.Validate,
		Revision: func(j Journal) uint64 { return j.Revision },
	})
	if err != nil {
		return nil, err
	}
	return &Store{engine: e, backend: backend}, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return nil
	}
	err := s.engine.Close()
	s.engine = nil
	return err
}

func (s *Store) Load() (Journal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return Journal{}, revisionstore.ErrClosed
	}
	return s.engine.Load()
}

// RecoverInterrupted converts a durable native-command intent to review. It
// never observes Samba or executes a command: once the caller reopens the
// owner, the prior command's outcome is uncertain and must not be replayed.
func (s *Store) RecoverInterrupted() (Journal, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return Journal{}, revisionstore.ErrClosed
	}
	j, err := s.engine.Load()
	if err != nil {
		return Journal{}, err
	}
	if j.Phase != CreateIntent && j.Phase != PasswordIntent && j.Phase != EnableIntent && j.Phase != DisableIntent {
		return j, nil
	}
	next := j
	next.Revision++
	next.Phase = ReviewRequired
	if err := s.engine.Commit(j.Revision, next); err != nil {
		return Journal{}, err
	}
	return next, nil
}

// ObserveReview performs one redacted, read-only Samba observation only for an
// already quarantined journal. It never recovers or changes durable state.
// The caller must serialize it with all other identity and Samba writers.
func (s *Store) ObserveReview(ctx context.Context) (Observation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return Observation{}, revisionstore.ErrClosed
	}
	if ctx == nil || ctx.Err() != nil {
		return Observation{}, ErrObservation
	}
	j, err := s.engine.Load()
	if err != nil {
		return Observation{}, ErrObservation
	}
	if j.Phase != ReviewRequired {
		return Observation{}, ErrConflict
	}
	if s.backend == nil {
		return Observation{}, ErrObservation
	}
	observed, err := s.backend.Observe(ctx, j.Account)
	if ctx.Err() != nil || err != nil || observed.validateFor(j.Account, false) != nil {
		return Observation{}, ErrObservation
	}
	return observed, nil
}

// Begin binds a fresh journal to an existing owner-created Unix identity and
// refuses any pre-existing passdb entry. The parent identity authority must
// already have confirmed Unix creation and hold its global all-writer lock.
func (s *Store) Begin(ctx context.Context, nativeRevision uint64, account serviceaccounts.Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	if ctx == nil || s.backend == nil || nativeRevision == 0 || !validAccount(account) {
		return ErrInvalid
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	observed, err := s.backend.Observe(ctx, account)
	if err != nil {
		return ErrObservation
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if observed.validateFor(account, false) != nil {
		return ErrObservation
	}
	if observed.Present {
		return ErrReview
	}
	j := Journal{Format: Format, SchemaVersion: 1, Revision: 1,
		NativeRevision: nativeRevision, Account: account, Phase: Reserved}
	if j.Validate() != nil {
		return ErrInvalid
	}
	return s.engine.Commit(0, j)
}

func validAccount(account serviceaccounts.Account) bool {
	r, err := serviceaccounts.New(account.UID, account.UID)
	r.Accounts = []serviceaccounts.Account{account}
	return err == nil && r.Validate() == nil && account.State == serviceaccounts.Disabled
}

// Step creates at most the passdb entry. Durable intent precedes the native
// command; resumed intent is ambiguous and moves to review, never replay.
func (s *Store) Step(ctx context.Context, expected uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	if ctx == nil {
		return ErrInvalid
	}
	j, err := s.engine.Load()
	if err != nil {
		return err
	}
	if expected != j.Revision {
		return ErrConflict
	}
	if j.Phase == ReviewRequired {
		return ErrReview
	}
	if j.Phase == CreateIntent || j.Phase == PasswordIntent || j.Phase == EnableIntent || j.Phase == DisableIntent {
		return s.review(j)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.backend == nil {
		return ErrInvalid
	}
	observed, err := s.backend.Observe(ctx, j.Account)
	if err != nil {
		return ErrObservation
	}
	switch j.Phase {
	case Reserved:
		if observed.validateFor(j.Account, false) != nil || observed.Present {
			return s.review(j)
		}
		intent := j
		intent.Revision++
		intent.Phase = CreateIntent
		if err := s.engine.Commit(j.Revision, intent); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return s.review(intent)
		}
		if s.backend.CreateDisabled(ctx, j.Account) != nil || ctx.Err() != nil {
			return s.review(intent)
		}
		after, err := s.backend.Observe(ctx, j.Account)
		if err != nil || after.validateFor(j.Account, true) != nil || !after.Present {
			return s.review(intent)
		}
		confirmed := intent
		confirmed.Revision++
		confirmed.Phase = DisabledNoPassword
		confirmed.SID = after.SID
		return s.engine.Commit(intent.Revision, confirmed)
	case DisabledNoPassword:
		if observed.validateFor(j.Account, true) != nil || !observed.Present || observed.SID != j.SID {
			return s.review(j)
		}
		return ErrPending
	case CredentialSetDisabled:
		if observed.validateFor(j.Account, true) != nil || !observed.Present || observed.SID != j.SID {
			return s.review(j)
		}
		return nil
	default:
		return ErrInvalid
	}
}

// Enable is a separate explicit, revision-checked operation. It accepts only a
// confirmed credential-set-disabled account, commits intent before calling the
// trusted backend, and records Enabled only after the same SID is observed
// present and enabled. Ambiguous outcomes are quarantined and never replayed.
func (s *Store) Enable(ctx context.Context, expected uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	if ctx == nil {
		return ErrInvalid
	}
	j, err := s.engine.Load()
	if err != nil {
		return err
	}
	if expected != j.Revision {
		return ErrConflict
	}
	if j.Phase == ReviewRequired {
		return ErrReview
	}
	if j.Phase == EnableIntent {
		return s.review(j)
	}
	if j.Phase != CredentialSetDisabled && j.Phase != Disabled {
		return ErrConflict
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.backend == nil {
		return ErrInvalid
	}
	observed, err := s.backend.Observe(ctx, j.Account)
	if err != nil {
		return ErrObservation
	}
	if observed.validateFor(j.Account, false) != nil || !observed.Present ||
		observed.SID != j.SID || !observed.Disabled {
		return s.review(j)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	intent := j
	intent.Revision++
	intent.Phase = EnableIntent
	if err := s.engine.Commit(j.Revision, intent); err != nil {
		return err
	}
	if ctx.Err() != nil || s.backend.Enable(ctx, j.Account) != nil || ctx.Err() != nil {
		return s.review(intent)
	}
	after, err := s.backend.Observe(ctx, j.Account)
	if err != nil || after.validateFor(j.Account, false) != nil || !after.Present ||
		after.SID != j.SID || after.Disabled {
		return s.review(intent)
	}
	confirmed := intent
	confirmed.Revision++
	confirmed.Phase = Enabled
	return s.engine.Commit(intent.Revision, confirmed)
}

// Disable durably disables one confirmed enabled account without changing its
// credential. The trusted backend must also revoke that account's existing
// SMB sessions and verify their absence before returning; any uncertainty is
// recorded as review-required without replay. A separate Enable action may
// restore access for new connections.
func (s *Store) Disable(ctx context.Context, expected uint64) error {
	return s.disable(ctx, expected, false)
}

func (s *Store) DisableOffline(ctx context.Context, expected uint64) error {
	return s.disable(ctx, expected, true)
}

func (s *Store) disable(ctx context.Context, expected uint64, offline bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	if ctx == nil {
		return ErrInvalid
	}
	j, err := s.engine.Load()
	if err != nil {
		return err
	}
	if expected != j.Revision {
		return ErrConflict
	}
	if j.Phase == ReviewRequired {
		return ErrReview
	}
	if j.Phase == DisableIntent {
		return s.review(j)
	}
	if j.Phase != Enabled {
		return ErrConflict
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.backend == nil {
		return ErrInvalid
	}
	disable := s.backend.Disable
	if offline {
		backend, ok := s.backend.(OfflineDisableBackend)
		if !ok || !backend.CanDisableOffline(ctx) {
			return ErrInvalid
		}
		disable = backend.DisableOffline
	} else if backend, ok := s.backend.(SessionRevocationBackend); ok && !backend.CanRevokeSMBSessions() {
		return ErrInvalid
	}
	observed, err := s.backend.Observe(ctx, j.Account)
	if err != nil {
		return ErrObservation
	}
	if observed.validateFor(j.Account, false) != nil || !observed.Present ||
		observed.SID != j.SID || observed.Disabled {
		return s.review(j)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	intent := j
	intent.Revision++
	intent.Phase = DisableIntent
	if err := s.engine.Commit(j.Revision, intent); err != nil {
		return err
	}
	if ctx.Err() != nil || disable(ctx, j.Account) != nil || ctx.Err() != nil {
		return s.review(intent)
	}
	after, err := s.backend.Observe(ctx, j.Account)
	if err != nil || after.validateFor(j.Account, true) != nil || !after.Present ||
		after.SID != j.SID || !after.Disabled {
		return s.review(intent)
	}
	confirmed := intent
	confirmed.Revision++
	confirmed.Phase = Disabled
	return s.engine.Commit(intent.Revision, confirmed)
}

// SetPasswordDisabled applies one bounded secret from memory only. It first
// commits intent, then calls a stdin-only backend, verifies the same SID remains
// disabled, and records confirmation without persisting the password. Any
// command error, cancellation after intent or uncertain observation is review.
func (s *Store) SetPasswordDisabled(ctx context.Context, expected uint64, secret []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	if ctx == nil || !ValidPassword(secret) {
		return ErrInvalid
	}
	j, err := s.engine.Load()
	if err != nil {
		return err
	}
	if expected != j.Revision {
		return ErrConflict
	}
	if j.Phase == ReviewRequired {
		return ErrReview
	}
	if j.Phase == CreateIntent || j.Phase == PasswordIntent || j.Phase == EnableIntent || j.Phase == DisableIntent {
		return s.review(j)
	}
	if j.Phase != DisabledNoPassword && j.Phase != CredentialSetDisabled && j.Phase != Disabled {
		return ErrConflict
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if s.backend == nil {
		return ErrInvalid
	}
	observed, err := s.backend.Observe(ctx, j.Account)
	if err != nil {
		return ErrObservation
	}
	if observed.validateFor(j.Account, true) != nil || !observed.Present || observed.SID != j.SID {
		return s.review(j)
	}
	return s.setPasswordWithIntent(ctx, j, secret, s.backend, func() bool { return ctx.Err() == nil })
}

// DisableReviewedAccount explicitly blocks authentication for the same
// retained entry without treating its credential as recovered.
func (s *Store) DisableReviewedAccount(ctx context.Context, expected Journal, backend Backend) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	stopped, ok := backend.(OfflineDisableBackend)
	if ctx == nil || !ok {
		return ErrInvalid
	}
	ready := func() bool { return ctx.Err() == nil && stopped.CanDisableOffline(ctx) }
	if !ready() {
		return ErrInvalid
	}
	j, err := s.engine.Load()
	if err != nil {
		return err
	}
	if j != expected || j.Phase != ReviewRequired {
		return ErrConflict
	}
	observed, err := backend.Observe(ctx, j.Account)
	if err != nil || !observed.Present || observed.SID != j.SID ||
		observed.validateFor(j.Account, false) != nil || !ready() {
		return ErrReview
	}
	if observed.Disabled {
		return nil
	}
	if j.Revision > math.MaxUint64-2 {
		return ErrConflict
	}
	// Advance the retained review before dispatch. Across an interruption the
	// journal still refuses service admission and a stale request cannot repeat
	// the command. Neither revision claims a known or restored credential.
	checkpoint := j
	checkpoint.Revision++
	if err := s.engine.Commit(j.Revision, checkpoint); err != nil {
		return err
	}
	if !ready() || stopped.DisableOffline(ctx, j.Account) != nil || !ready() {
		return ErrReview
	}
	after, err := backend.Observe(ctx, j.Account)
	if err != nil || !after.Present || after.SID != j.SID ||
		after.validateFor(j.Account, true) != nil || !ready() {
		return ErrReview
	}
	confirmed := checkpoint
	confirmed.Revision++
	return s.engine.Commit(checkpoint.Revision, confirmed)
}

// ResetReviewedPassword applies a new, explicitly supplied password to the
// same already-disabled account under retained stopped-service authority.
// It uses the ordinary password intent and leaves successful accounts disabled.
func (s *Store) ResetReviewedPassword(ctx context.Context, expected Journal, secret []byte, backend Backend) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	stopped, ok := backend.(OfflineDisableBackend)
	if ctx == nil || !ValidPassword(secret) || !ok {
		return ErrInvalid
	}
	ready := func() bool { return ctx.Err() == nil && stopped.CanDisableOffline(ctx) }
	if !ready() {
		return ErrInvalid
	}
	j, err := s.engine.Load()
	if err != nil {
		return err
	}
	if j != expected || j.Phase != ReviewRequired || j.Revision > math.MaxUint64-2 {
		return ErrConflict
	}
	observed, err := backend.Observe(ctx, j.Account)
	if err != nil || observed.validateFor(j.Account, true) != nil ||
		!observed.Present || observed.SID != j.SID || !ready() {
		return ErrReview
	}
	if j.Revision%2 == 0 {
		// Record only a new review revision before the even password intent.
		// Losing power here leaves the account quarantined and calls no worker.
		checkpoint := j
		checkpoint.Revision++
		if err := s.engine.Commit(j.Revision, checkpoint); err != nil {
			return err
		}
		j = checkpoint
	}
	return s.setPasswordWithIntent(ctx, j, secret, backend, ready)
}

func (s *Store) setPasswordWithIntent(ctx context.Context, j Journal, secret []byte, backend Backend, ready func() bool) error {
	if !ready() {
		return ErrReview
	}
	intent := j
	intent.Revision++
	intent.Phase = PasswordIntent
	if err := s.engine.Commit(j.Revision, intent); err != nil {
		return err
	}
	copyOfSecret := bytes.Clone(secret)
	defer clear(copyOfSecret)
	if !ready() || backend.SetPasswordDisabled(ctx, j.Account, copyOfSecret) != nil || !ready() {
		return s.review(intent)
	}
	after, err := backend.Observe(ctx, j.Account)
	if err != nil || !ready() || after.validateFor(j.Account, true) != nil || !after.Present || after.SID != j.SID {
		return s.review(intent)
	}
	confirmed := intent
	confirmed.Revision++
	confirmed.Phase = CredentialSetDisabled
	return s.engine.Commit(intent.Revision, confirmed)
}

func (s *Store) review(j Journal) error {
	next := j
	next.Revision++
	next.Phase = ReviewRequired
	return errors.Join(ErrReview, s.engine.Commit(j.Revision, next))
}
