// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package servicestatus carries the fixed, redacted states reported by the
// original boot supervisor. These states describe its authority and lifecycle.
package servicestatus

import "errors"

type State byte

const (
	Inactive State = iota + 1
	Starting
	Admitted
	Transitioning
	ReviewRequired
	Stopped
)

func (s State) label() string {
	switch s {
	case Inactive:
		return "inactive"
	case Starting:
		return "starting"
	case Admitted:
		return "admitted"
	case Transitioning:
		return "transitioning"
	case ReviewRequired:
		return "review_required"
	case Stopped:
		return "stopped"
	default:
		return ""
	}
}

type Snapshot struct {
	SMB, NFS, ISCSI State
	Reasons         ReviewReasons
	CoolingGate     CoolingGate
}

// CoolingGate reports the supervisor's current admission basis for this boot.
type CoolingGate byte

const (
	CoolingVerificationRequired CoolingGate = iota + 1
	CoolingQEMUResearch
	CoolingAdmissionLost
)

func (g CoolingGate) Label() string {
	switch g {
	case CoolingVerificationRequired:
		return "verification_required"
	case CoolingQEMUResearch:
		return "qemu_research"
	case CoolingAdmissionLost:
		return "admission_lost"
	default:
		return ""
	}
}

type Reason byte

const (
	StorageUnverified Reason = iota + 1
	CoolingUnverified
	SambaJournalUnresolved
	FileServicePathOverlap
)

var ErrStorageUnverified = errors.New("approved storage could not be verified")
var ErrCoolingUnverified = errors.New("approved cooling basis could not be verified")

type ReviewReasons struct {
	SMB, NFS, ISCSI Reason
}

func ReasonForReview(err error) Reason {
	if errors.Is(err, ErrCoolingUnverified) {
		return CoolingUnverified
	}
	if errors.Is(err, ErrStorageUnverified) {
		return StorageUnverified
	}
	return 0
}

func (r Reason) validFor(s State) bool {
	return r == 0 || (r.label() != "" && s == ReviewRequired)
}

func (r Reason) label() string {
	switch r {
	case StorageUnverified:
		return "storage_unverified"
	case CoolingUnverified:
		return "cooling_unverified"
	case SambaJournalUnresolved:
		return "samba_journal_unresolved"
	case FileServicePathOverlap:
		return "smb_nfs_paths_overlap"
	default:
		return ""
	}
}

func (s Snapshot) Valid() bool {
	return s.SMB.label() != "" && s.NFS.label() != "" && s.ISCSI.label() != "" &&
		s.Reasons.SMB.validFor(s.SMB) && s.Reasons.NFS.validFor(s.NFS) && s.Reasons.ISCSI.validFor(s.ISCSI) &&
		(s.CoolingGate == 0 || s.CoolingGate.Label() != "")
}

func (s Snapshot) Labels() map[string]string {
	return map[string]string{"smb": s.SMB.label(), "nfs": s.NFS.label(), "iscsi": s.ISCSI.label()}
}

func (s Snapshot) ReviewLabels() map[string]string {
	labels := make(map[string]string)
	for service, reason := range map[string]Reason{"smb": s.Reasons.SMB, "nfs": s.Reasons.NFS, "iscsi": s.Reasons.ISCSI} {
		if label := reason.label(); label != "" {
			labels[service] = label
		}
	}
	return labels
}
