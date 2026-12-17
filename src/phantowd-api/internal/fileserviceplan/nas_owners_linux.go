//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package fileserviceplan

import (
	"context"
	"errors"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/fileservice"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/mountowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/nfsconfig"
)

// BuildFromLeasedNASOwners derives DATA from the caller's original retained
// NAS policy/identity claims and mounted roster. No config/backend can be
// substituted by an operation. The policy mutex is not held during the existing
// storage -> identity locked derivation; the SAME policy lease is checked again
// afterwards. These bracketed samples are not an atomic three-owner admission.
//
// This helper acquires/releases no lease, opens/recovers no writer and activates
// nothing. The caller must retain and revalidate its authorities through its own
// transaction and verified teardown. ActiveRevision remains a trusted caller's
// assertion; neither it nor a returned Plan proves an applied service revision.
func BuildFromLeasedNASOwners(ctx context.Context, policy *naspolicystore.Lease, activeRevision uint64, identity *identityowner.FileServiceLease, storage *mountowner.MountedVolumeSet) (Plan, error) {
	if ctx == nil || policy == nil || identity == nil || storage == nil {
		return Plan{}, ErrNotReady
	}
	if err := ctx.Err(); err != nil {
		return Plan{}, errors.Join(ErrNotReady, err)
	}
	document, err := policy.Snapshot(ctx)
	if err != nil {
		return Plan{}, errors.Join(ErrNotReady, err)
	}
	if document.Validate() != nil {
		return Plan{}, ErrNotReady
	}
	plan, err := BuildFromRetainedOwners(ctx, document.FileServices, activeRevision, identity, storage)
	if err != nil {
		return Plan{}, errors.Join(ErrNotReady, err)
	}
	if err := policy.Verify(ctx); err != nil {
		return Plan{}, errors.Join(ErrNotReady, err)
	}
	if err := ctx.Err(); err != nil {
		return Plan{}, errors.Join(ErrNotReady, err)
	}
	return plan, nil
}

// BuildNFSFromLeasedNASOwners derives only the NFS request when startup has
// no SMB grant. The full saved revision is checked before and after the
// storage and native identity observations. Only NFS paths require volume
// admission, and the original mounted roster still supplies the fingerprint.
func BuildNFSFromLeasedNASOwners(ctx context.Context, policy *naspolicystore.Lease, activeRevision uint64,
	identity *identityowner.FileServiceLease, storage *mountowner.MountedVolumeSet) (NFSv3Candidate, error) {
	if ctx == nil || policy == nil || identity == nil || storage == nil {
		return NFSv3Candidate{}, ErrNotReady
	}
	document, err := policy.Snapshot(ctx)
	if err != nil {
		return NFSv3Candidate{}, errors.Join(ErrNotReady, err)
	}
	if document.Validate() != nil {
		return NFSv3Candidate{}, ErrInvalidPolicy
	}
	config := document.FileServices
	preview, err := nfsconfig.Build(config.NFS, config.Shares)
	if err != nil || preview.RequiresKerberos {
		return NFSv3Candidate{}, errors.Join(ErrNotReady, err)
	}
	var candidate NFSv3Candidate
	err = storage.WithEvidence(func(evidence mountowner.MountedVolumeSetEvidence) error {
		snapshot, err := StorageFromMountedOwnerSet(evidence)
		if err != nil {
			return err
		}
		if err = validateStorageSnapshot(snapshot, config.Shares); err != nil {
			return err
		}
		used, writes := referencedVolumes(fileservice.Config{NFS: config.NFS})
		bindings, err := bindVolumes(config.Shares, snapshot, used, writes)
		if err != nil {
			return err
		}
		roots, err := nfsCandidateRoots(config.NFS, bindings)
		if err != nil {
			return err
		}
		return identity.WithNativeForNFS(ctx, func(native identityowner.NativeLookupSnapshot) error {
			if err := validateNFSIdentities(config.NFS, native.UIDs, native.GIDs); err != nil {
				return err
			}
			candidate = NFSv3Candidate{table: preview.Table, roots: roots, valid: true, freshness: Freshness{
				PolicyRevision: config.Revision, ActiveRevision: activeRevision,
				IdentityGeneration: native.Registry.Revision, IdentityFingerprint: native.Fingerprint,
				StorageGeneration: snapshot.Generation, StorageFingerprint: fingerprintStorageSnapshot(snapshot),
			}}
			return nil
		})
	})
	if err != nil {
		return NFSv3Candidate{}, errors.Join(ErrNotReady, err)
	}
	if err := policy.Verify(ctx); err != nil {
		return NFSv3Candidate{}, errors.Join(ErrNotReady, err)
	}
	if err := ctx.Err(); err != nil {
		return NFSv3Candidate{}, errors.Join(ErrNotReady, err)
	}
	return candidate, nil
}
