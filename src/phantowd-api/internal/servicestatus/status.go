// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package servicestatus carries the fixed, redacted states reported by the
// original boot supervisor. These states describe its authority and lifecycle.
package servicestatus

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
}

func (s Snapshot) Valid() bool {
	return s.SMB.label() != "" && s.NFS.label() != "" && s.ISCSI.label() != ""
}

func (s Snapshot) Labels() map[string]string {
	return map[string]string{"smb": s.SMB.label(), "nfs": s.NFS.label(), "iscsi": s.ISCSI.label()}
}
