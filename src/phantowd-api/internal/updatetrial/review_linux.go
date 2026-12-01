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
	SchemaVersion        int          `json:"schema_version"`
	State                string       `json:"state"`
	ReviewRequired       bool         `json:"review_required"`
	Revision             uint64       `json:"revision,omitempty"`
	Phase                Phase        `json:"phase,omitempty"`
	Reason               ReviewReason `json:"reason,omitempty"`
	RunningBoot          string       `json:"running_boot_relation,omitempty"`
	HealthDeadlineStatus string       `json:"health_deadline_status,omitempty"`
}

// InspectReview borrows a dedicated journal directory for a bounded read-only
// diagnostic. Stage and intent files are identified by metadata only.
func InspectReview(ctx context.Context, directory *os.File) (ReviewReport, error) {
	return inspectReview(ctx, directory, nil)
}

// InspectRunningBoot adds a comparison with the kernel on the inspecting
// machine. A comparison cannot confirm a trial or change its journal.
func InspectRunningBoot(ctx context.Context, directory *os.File) (ReviewReport, error) {
	return inspectReview(ctx, directory, func() (string, time.Duration) {
		id, elapsed, err := bootidentity.ReadWithElapsed()
		if err != nil {
			id, _ = bootidentity.Read()
			elapsed = -1
		}
		return strings.ReplaceAll(id, "-", ""), elapsed
	})
}

func inspectReview(ctx context.Context, directory *os.File, readBoot func() (string, time.Duration)) (ReviewReport, error) {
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
	switch observed.Kind {
	case revisionstore.BootstrapEmptyDirectory:
		report.ReviewRequired = false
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
		if readBoot != nil {
			runningBoot, elapsed := readBoot()
			recordedBoot := decoded.data.BootID
			if decoded.Phase() == FallbackConfirmed {
				recordedBoot = decoded.data.FallbackBootID
			}
			report.RunningBoot = bootRelation(recordedBoot, runningBoot)
			if decoded.Phase() == BootObserved {
				report.ReviewRequired = report.RunningBoot != "same-boot"
				if decoded.data.HealthDeadline > 0 {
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
