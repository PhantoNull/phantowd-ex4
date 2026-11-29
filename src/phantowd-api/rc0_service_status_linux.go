// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/backingpin"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
)

type rc0ServiceOwners struct {
	smb   *registeredSamba
	nfs   *registeredNFS
	iscsi *backingpin.NetworkTarget
}

func rc0InitialServiceStatus(approval *rc0StorageApproval) servicestatus.Snapshot {
	result := servicestatus.Snapshot{
		SMB: servicestatus.Inactive, NFS: servicestatus.Inactive, ISCSI: servicestatus.Inactive,
	}
	if approval != nil {
		if approval.SMB != nil {
			result.SMB = servicestatus.Starting
		}
		if approval.NFS != nil {
			result.NFS = servicestatus.Starting
		}
		if approval.ISCSI != nil {
			result.ISCSI = servicestatus.Starting
		}
	}
	return result
}

func (o *rc0ServiceOwners) status() servicestatus.Snapshot {
	return servicestatus.Snapshot{
		SMB: o.smb.runtimeState(), NFS: o.nfs.runtimeState(), ISCSI: o.iscsi.RuntimeState(),
	}
}

func (s *registeredSamba) runtimeState() servicestatus.State {
	if s == nil {
		return servicestatus.Inactive
	}
	if !s.mu.TryLock() {
		return servicestatus.Transitioning
	}
	defer s.mu.Unlock()
	switch {
	case s.review != nil:
		return servicestatus.ReviewRequired
	case s.stopped || s.closed:
		return servicestatus.Stopped
	case s.started:
		return servicestatus.Admitted
	default:
		return servicestatus.Starting
	}
}

func (s *registeredNFS) runtimeState() servicestatus.State {
	if s == nil {
		return servicestatus.Inactive
	}
	if !s.mu.TryLock() {
		return servicestatus.Transitioning
	}
	defer s.mu.Unlock()
	switch {
	case s.review != nil:
		return servicestatus.ReviewRequired
	case s.closed:
		return servicestatus.Stopped
	default:
		// Only the successfully started owner is published.
		return servicestatus.Admitted
	}
}
