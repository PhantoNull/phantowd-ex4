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
	smb, smbReason := o.smb.runtimeState()
	nfs, nfsReason := o.nfs.runtimeState()
	iscsi, iscsiReason := o.iscsi.RuntimeStatus()
	return servicestatus.Snapshot{
		SMB: smb, NFS: nfs, ISCSI: iscsi,
		Reasons: servicestatus.ReviewReasons{SMB: smbReason, NFS: nfsReason, ISCSI: iscsiReason},
	}
}

func (s *registeredSamba) runtimeState() (servicestatus.State, servicestatus.Reason) {
	if s == nil {
		return servicestatus.Inactive, 0
	}
	if !s.mu.TryLock() {
		return servicestatus.Transitioning, 0
	}
	defer s.mu.Unlock()
	switch {
	case s.review != nil:
		return servicestatus.ReviewRequired, servicestatus.ReasonForReview(s.review)
	case s.stopped || s.closed:
		return servicestatus.Stopped, 0
	case s.started:
		return servicestatus.Admitted, 0
	default:
		return servicestatus.Starting, 0
	}
}

func (s *registeredNFS) runtimeState() (servicestatus.State, servicestatus.Reason) {
	if s == nil {
		return servicestatus.Inactive, 0
	}
	if !s.mu.TryLock() {
		return servicestatus.Transitioning, 0
	}
	defer s.mu.Unlock()
	switch {
	case s.review != nil:
		return servicestatus.ReviewRequired, servicestatus.ReasonForReview(s.review)
	case s.closed:
		return servicestatus.Stopped, 0
	default:
		// Only the successfully started owner is published.
		return servicestatus.Admitted, 0
	}
}
