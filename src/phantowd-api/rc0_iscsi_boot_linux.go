// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"net/netip"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/backingpin"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/iscsipolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nftguard"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
)

type rc0ISCSIApproval struct {
	rc0ServiceEndpoint
	Target             iscsipolicy.TargetID `json:"target_id"`
	CredentialRevision uint64               `json:"credential_revision"`
	Sources            []netip.Addr         `json:"initiator_addresses"`
}

func (a rc0ISCSIApproval) valid() bool {
	return a.rc0ServiceEndpoint.valid() && a.Target.Valid() && a.CredentialRevision > 0 &&
		nftguard.ValidISCSISources(a.Address, a.Sources)
}

func startRC0ISCSI(ctx context.Context, approval *rc0ISCSIApproval, policy *naspolicystore.Owner,
	chap *rc0ISCSICredentials, state *os.File, storage *registeredStorage) (_ *backingpin.NetworkTarget, result error) {
	if approval == nil {
		return nil, nil
	}
	if !approval.valid() || chap == nil || storage == nil {
		return nil, errRC0Review
	}
	volumes, err := storage.Volumes(ctx)
	if err != nil || volumes == nil {
		return nil, errors.Join(errRC0Review, err)
	}
	nft, err := openLocalNFSExecutable("/usr/sbin/nft")
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, nft.Close()) }()
	return backingpin.StartNetworkTarget(ctx, backingpin.NetworkTargetGrant{
		Policy: policy, Secrets: chap.owner, Volumes: volumes,
		Target: approval.Target, Revision: approval.CredentialRevision,
		Address: approval.Address, Interface: approval.IngressIndex, Sources: approval.Sources, Filter: nft,
		Verify: func(ctx context.Context) error {
			current, err := storage.Volumes(ctx)
			if err != nil || current != volumes {
				return errors.Join(errRC0Review, servicestatus.ErrStorageUnverified, err)
			}
			return chap.check(ctx, state)
		},
	})
}
