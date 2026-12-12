//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package identityowner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/unixidentity"
)

const nativeLookupFormat = "phantowd-native-lookup-evidence-v1"

// ErrSambaJournalReview identifies an unresolved Samba operation after fresh
// native identity verification. It carries no authority to open a service.
var ErrSambaJournalReview = fmt.Errorf("Samba journal requires review: %w", ErrReview)

// NativeLookupSnapshot is private process-local lookup evidence, including
// confirmed disabled identities before Samba enrollment. It asserts neither
// passdb absence nor credential readiness, grants, storage or service authority.
// Samba contains only existing stable journals, never a live passdb observation.
// Fingerprint is a point-in-time change detector, not a retained identity lease.
type NativeLookupSnapshot struct {
	Registry    serviceaccounts.Registry
	Native      []identityprovision.Journal
	Samba       []smbprovision.Journal
	UIDs        []uint32
	GIDs        []uint32
	Names       []string
	Fingerprint [32]byte
}

// NativeLookupSnapshot reads known journals without recovery and freshly checks
// all native identities under the Owner mutation lock. It requires no Samba
// backend and performs no credential observation or mutation. It is not exposed
// over the Owner socket, HTTP or product startup.
func (o *Owner) NativeLookupSnapshot(ctx context.Context) (NativeLookupSnapshot, error) {
	var result NativeLookupSnapshot
	err := o.WithNativeLookupSnapshot(ctx, func(snapshot NativeLookupSnapshot) error {
		result = snapshot
		return nil
	})
	if err != nil {
		return NativeLookupSnapshot{}, err
	}
	return result, nil
}

// WithNativeLookupSnapshot keeps the Owner lock through bounded in-process
// derivation only. inspect must not re-enter the Owner, perform I/O, wait for
// processes or activate services. Staging/retention needs a separate constructor.
func (o *Owner) WithNativeLookupSnapshot(ctx context.Context, inspect func(NativeLookupSnapshot) error) error {
	return o.withNativeLookupSnapshot(ctx, false, inspect)
}

// WithSambaReviewLookupSnapshot permits a retained review journal when
// deriving lookup data for a stopped credential observation.
func (o *Owner) WithSambaReviewLookupSnapshot(ctx context.Context, inspect func(NativeLookupSnapshot) error) error {
	return o.withNativeLookupSnapshot(ctx, true, inspect)
}

func (o *Owner) withNativeLookupSnapshot(ctx context.Context, review bool, inspect func(NativeLookupSnapshot) error) error {
	if inspect == nil {
		return ErrUnavailable
	}
	if err := o.enter(ctx); err != nil {
		return err
	}
	defer o.mu.Unlock()
	snapshot, err := o.lookupSnapshotLocked(ctx, review)
	if err != nil {
		return err
	}
	if err := inspect(snapshot); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ErrUnavailable
	}
	return nil
}

func (o *Owner) nativeLookupSnapshotLocked(ctx context.Context) (NativeLookupSnapshot, error) {
	return o.lookupSnapshotLocked(ctx, false)
}

func (o *Owner) lookupSnapshotLocked(ctx context.Context, review bool) (NativeLookupSnapshot, error) {
	registry, native, samba, reserved, err := o.nativeEvidenceLocked(ctx, review)
	if err != nil {
		return NativeLookupSnapshot{}, err
	}
	snapshot := NativeLookupSnapshot{Registry: registry, Native: native, Samba: samba,
		UIDs: reserved.UIDs, GIDs: reserved.GIDs, Names: reserved.Names}
	format := nativeLookupFormat
	if review {
		format = "phantowd-stopped-samba-review-lookup-v1"
	}
	snapshot.Fingerprint, err = fingerprintNativeLookup(snapshot, format)
	if err != nil || ctx.Err() != nil {
		return NativeLookupSnapshot{}, ErrUnavailable
	}
	return snapshot, nil
}

func fingerprintNativeLookup(snapshot NativeLookupSnapshot, format string) ([32]byte, error) {
	encoded, err := json.Marshal(struct {
		Format   string
		Registry serviceaccounts.Registry
		Native   []identityprovision.Journal
		Samba    []smbprovision.Journal
		UIDs     []uint32
		GIDs     []uint32
		Names    []string
	}{format, snapshot.Registry, snapshot.Native, snapshot.Samba, snapshot.UIDs, snapshot.GIDs, snapshot.Names})
	if err != nil {
		return [32]byte{}, ErrUnavailable
	}
	digest := sha256.Sum256(encoded)
	clear(encoded)
	return digest, nil
}

// nativeEvidenceLocked is shared with the stronger file-service observation.
// Keep the complete known-journal and current Unix checks identical; the native
// lookup must not use ordinary snapshot's SMB recovery path as a shortcut.
func (o *Owner) nativeEvidenceLocked(ctx context.Context, review bool) (serviceaccounts.Registry, []identityprovision.Journal, []smbprovision.Journal, serviceaccounts.Reservations, error) {
	if review != o.deps.reviewOnly {
		return serviceaccounts.Registry{}, nil, nil, serviceaccounts.Reservations{}, ErrReview
	}
	registry, native, samba, err := o.scanSnapshot(loadedSnapshot)
	var sambaReview bool
	if err == nil {
		seen := make(map[string]bool, len(samba))
		for _, journal := range samba {
			if journal.Validate() != nil || seen[journal.Account.ID] {
				err = ErrUnavailable
				break
			}
			seen[journal.Account.ID] = true
			switch journal.Phase {
			case smbprovision.CreateIntent, smbprovision.PasswordIntent, smbprovision.EnableIntent, smbprovision.DisableIntent:
				if review {
					return serviceaccounts.Registry{}, nil, nil, serviceaccounts.Reservations{}, ErrReview
				}
				sambaReview = true
			case smbprovision.ReviewRequired:
				sambaReview = true
			}
		}
	}
	var reserved serviceaccounts.Reservations
	if err == nil {
		reserved, err = o.observeConfirmedNativeLocked(ctx, registry, native)
	}
	if err == nil && sambaReview && !review {
		err = ErrSambaJournalReview
	}
	if err != nil {
		return serviceaccounts.Registry{}, nil, nil, serviceaccounts.Reservations{}, err
	}
	return registry, native, samba, reserved, nil
}

func (o *Owner) observeConfirmedNativeLocked(ctx context.Context, registry serviceaccounts.Registry, native []identityprovision.Journal) (serviceaccounts.Reservations, error) {
	if ctx.Err() != nil {
		return serviceaccounts.Reservations{}, ErrUnavailable
	}
	local, err := o.deps.observe(ctx)
	if err != nil {
		return serviceaccounts.Reservations{}, ErrUnavailable
	}
	reserved, err := local.Reservations()
	if err != nil || reserved.UIDs == nil || reserved.GIDs == nil || reserved.Names == nil ||
		len(reserved.UIDs) > 65536 || len(reserved.GIDs) > 65536 || len(reserved.Names) > 65536 ||
		len(native) != len(registry.Accounts) {
		return serviceaccounts.Reservations{}, ErrUnavailable
	}
	for i, account := range registry.Accounts {
		journal := native[i]
		if ctx.Err() != nil {
			return serviceaccounts.Reservations{}, ErrUnavailable
		}
		if journal.Validate() != nil || journal.Phase != identityprovision.UnixConfirmed || !sameAccountIdentity(journal.Account, account) {
			if journal.Phase == identityprovision.ReviewRequired {
				return serviceaccounts.Reservations{}, ErrReview
			}
			return serviceaccounts.Reservations{}, ErrPending
		}
		status, err := local.Assess(account)
		if err != nil {
			return serviceaccounts.Reservations{}, ErrUnavailable
		}
		if status != unixidentity.Observed {
			return serviceaccounts.Reservations{}, ErrReview
		}
	}
	if ctx.Err() != nil {
		return serviceaccounts.Reservations{}, ErrUnavailable
	}
	return reserved, nil
}

func (NativeLookupSnapshot) MarshalJSON() ([]byte, error) {
	return nil, errors.New("internal native lookup evidence is not serializable")
}

func (*NativeLookupSnapshot) UnmarshalJSON([]byte) error {
	return errors.New("internal native lookup evidence cannot be deserialized")
}
