// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
	"io"
	"os"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

// ReviewReport describes journal evidence seen under the writer's lock.
// It omits boot IDs and image digests and cannot authorize an action.
type ReviewReport struct {
	SchemaVersion            int          `json:"schema_version"`
	State                    string       `json:"state"`
	ReviewRequired           bool         `json:"review_required"`
	Revision                 uint64       `json:"revision,omitempty"`
	Phase                    Phase        `json:"phase,omitempty"`
	Reason                   ReviewReason `json:"reason,omitempty"`
	RunningBoot              string       `json:"running_boot_relation,omitempty"`
	PreparationBoot          string       `json:"preparation_boot_relation,omitempty"`
	HealthDeadlineStatus     string       `json:"health_deadline_status,omitempty"`
	ExpectedImageBinding     string       `json:"expected_image_binding,omitempty"`
	CandidateBootObservation string       `json:"candidate_boot_observation,omitempty"`
}

// ReviewOptions enable independent comparisons without exposing the retained
// boot ID or image digests in the diagnostic.
type ReviewOptions struct {
	CompareCurrentBoot      bool
	ExpectedCandidateSHA256 string
	ExpectedFallbackSHA256  string
}

// RuntimeStatus projects internal diagnostic details onto the management view.
func (r ReviewReport) RuntimeStatus() RuntimeStatus {
	if r.State == "publication-intent" {
		return StatusPublicationInterrupted
	}
	if r.ReviewRequired {
		if r.State == "current-record" && r.ExpectedImageBinding != "mismatched" {
			unobserved := r.Phase == ReviewRequired && r.Reason == Interrupted ||
				r.Phase == BootPending && r.HealthDeadlineStatus == "expired"
			switch {
			case unobserved && r.CandidateBootObservation == "not-recorded":
				return StatusCandidateBootUnrecorded
			case r.Phase == BootObserved && r.RunningBoot == "same-boot" && r.HealthDeadlineStatus == "expired",
				r.Phase == ReviewRequired && r.Reason == HealthDeadlineExpired:
				return StatusCandidateConfirmationExpired
			case r.Phase == FallbackConfirmed && r.RunningBoot == "different-boot":
				return StatusFallbackConfirmationHistorical
			}
		}
		return StatusReviewRequired
	}
	switch r.State {
	case "empty-directory":
		return StatusNoTrial
	case "current-record":
		switch r.Phase {
		case BootPending, BootObserved:
			return StatusAwaitingConfirmation
		case HealthConfirmed:
			if r.RunningBoot == "same-boot" {
				return StatusCandidateConfirmed
			}
		case FallbackConfirmed:
			if r.RunningBoot == "same-boot" {
				return StatusFallbackConfirmed
			}
		}
	}
	return StatusUnavailable
}

// InspectReview borrows a dedicated journal directory for a bounded read-only
// diagnostic. Stage and intent files are identified by metadata only.
func InspectReview(ctx context.Context, directory *os.File) (ReviewReport, error) {
	return InspectReviewWithOptions(ctx, directory, ReviewOptions{})
}

// InspectRunningBoot adds a comparison with the kernel on the inspecting
// machine. A comparison cannot confirm a trial or change its journal.
func InspectRunningBoot(ctx context.Context, directory *os.File) (ReviewReport, error) {
	return InspectReviewWithOptions(ctx, directory, ReviewOptions{CompareCurrentBoot: true})
}

// InspectReviewWithOptions compares a stable current record with the requested
// boot and independently supplied candidate and fallback digests.
func InspectReviewWithOptions(ctx context.Context, directory *os.File, options ReviewOptions) (ReviewReport, error) {
	var readBoot func() (string, time.Duration)
	if options.CompareCurrentBoot {
		readBoot = readReviewBoot
	}
	return inspectReview(ctx, directory, readBoot, options)
}

func readReviewBoot() (string, time.Duration) {
	id, elapsed, err := bootidentity.ReadWithElapsed()
	if err != nil {
		id, _ = bootidentity.Read()
		elapsed = -1
	}
	return strings.ReplaceAll(id, "-", ""), elapsed
}

func inspectReview(ctx context.Context, directory *os.File, readBoot func() (string, time.Duration), options ReviewOptions) (ReviewReport, error) {
	candidate, fallback := options.ExpectedCandidateSHA256, options.ExpectedFallbackSHA256
	compareImages := candidate != "" || fallback != ""
	if compareImages && (!nonzeroHex(candidate, 64) || !nonzeroHex(fallback, 64) || candidate == fallback) {
		return ReviewReport{}, ErrInvalid
	}
	codec := journalCodec()
	decode := codec.Decode
	var decoded Record
	codec.Decode = func(reader io.Reader) (Record, error) {
		record, err := decode(reader)
		decoded = record
		return record, err
	}
	observed, err := revisionstore.ObserveBootstrapDirectoryWithCodec(ctx, directory, codec)
	if err != nil {
		return ReviewReport{}, err
	}
	report := ReviewReport{SchemaVersion: 1, State: string(observed.Kind), ReviewRequired: true}
	if readBoot != nil {
		report.RunningBoot = "unavailable"
	}
	if compareImages {
		report.ExpectedImageBinding = "unavailable"
	}
	switch observed.Kind {
	case revisionstore.BootstrapEmptyDirectory:
		report.ReviewRequired = compareImages
		if readBoot != nil {
			report.RunningBoot = "not-recorded"
		}
	case revisionstore.BootstrapInvalidPolicy:
		report.State = "invalid-record"
	case revisionstore.BootstrapValidCurrentPolicy:
		// Use the decoded values only after the observer confirms a stable
		// current-only snapshot and releases its original lock.
		report.State = "current-record"
		report.Revision, report.Phase, report.Reason = observed.Revision, decoded.Phase(), decoded.Reason()
		report.ReviewRequired = decoded.Phase() == ReviewRequired
		if decoded.data.SchemaVersion == initialBootSchema {
			report.CandidateBootObservation = "not-recorded"
			if decoded.data.BootID != "" {
				report.CandidateBootObservation = "observed"
			}
		}
		if readBoot != nil {
			runningBoot, elapsed := readBoot()
			if decoded.data.InitialBootID != "" {
				report.PreparationBoot = bootRelation(decoded.data.InitialBootID, runningBoot)
			}
			recordedBoot := decoded.data.BootID
			if decoded.Phase() == FallbackConfirmed {
				recordedBoot = decoded.data.FallbackBootID
			}
			report.RunningBoot = bootRelation(recordedBoot, runningBoot)
			switch decoded.Phase() {
			case BootObserved, HealthConfirmed, FallbackConfirmed:
				report.ReviewRequired = report.RunningBoot != "same-boot"
			}
			if decoded.Phase() == BootObserved && decoded.data.HealthDeadline > 0 {
				switch {
				case report.RunningBoot != "same-boot" || elapsed < decoded.data.ObservedAt:
					report.HealthDeadlineStatus = "unavailable"
				case decoded.deadlineReached(elapsed):
					report.HealthDeadlineStatus = "expired"
				default:
					report.HealthDeadlineStatus = "open"
				}
				report.ReviewRequired = report.HealthDeadlineStatus != "open"
			}
			if deadline := decoded.unobservedDeadline(runningBoot, elapsed); deadline != "" {
				report.HealthDeadlineStatus = deadline
				report.ReviewRequired = deadline != "open"
			}
		}
		if compareImages {
			if candidate == decoded.data.CandidateSHA256 && fallback == decoded.data.FallbackSHA256 {
				report.ExpectedImageBinding = "matched"
			} else {
				report.ExpectedImageBinding = "mismatched"
				report.ReviewRequired = true
			}
		}
	}
	return report, nil
}

func bootRelation(recorded, running string) string {
	switch {
	case recorded == "":
		return "not-recorded"
	case running == "":
		return "unavailable"
	case recorded == running:
		return "same-boot"
	default:
		return "different-boot"
	}
}
