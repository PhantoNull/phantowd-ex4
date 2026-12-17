// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

// RuntimeStatus is the bounded management view of the local trial journal.
type RuntimeStatus byte

const (
	StatusUnavailable RuntimeStatus = iota + 1
	StatusNoTrial
	StatusAwaitingConfirmation
	StatusCandidateConfirmed
	StatusFallbackConfirmed
	StatusReviewRequired
	StatusPublicationInterrupted
	StatusCandidateBootUnrecorded
	StatusCandidateConfirmationExpired
	StatusFallbackConfirmationHistorical
)

func (s RuntimeStatus) Label() string {
	switch s {
	case StatusUnavailable:
		return "unavailable"
	case StatusNoTrial:
		return "no_trial"
	case StatusAwaitingConfirmation:
		return "awaiting_confirmation"
	case StatusCandidateConfirmed:
		return "candidate_confirmed"
	case StatusFallbackConfirmed:
		return "fallback_confirmed"
	case StatusReviewRequired:
		return "review_required"
	case StatusPublicationInterrupted:
		return "publication_interrupted"
	case StatusCandidateBootUnrecorded:
		return "candidate_boot_unrecorded"
	case StatusCandidateConfirmationExpired:
		return "candidate_confirmation_expired"
	case StatusFallbackConfirmationHistorical:
		return "fallback_confirmation_historical"
	default:
		return ""
	}
}
