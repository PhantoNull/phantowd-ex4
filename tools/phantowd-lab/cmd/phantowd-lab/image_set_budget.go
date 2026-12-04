// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"flag"
	"io"
	"strconv"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/diskimage"
)

// This comparison concerns recorded counters, never actual allocator capacity.
type extSpaceBudgetReview struct {
	Relation                    string                `json:"relation"`
	ObservedBlockSizeBytes      uint64                `json:"observed_block_size_bytes,omitempty"`
	RecordedUnreservedFreeBytes *uint64               `json:"recorded_unreserved_free_bytes"`
	RecordedShortfallBytes      *uint64               `json:"recorded_shortfall_bytes"`
	MigrationCapacityQualified  bool                  `json:"migration_capacity_qualified"`
	InodeReview                 *extInodeBudgetReview `json:"inode_review,omitempty"`
}

type extInodeBudgetReview struct {
	Relation                string  `json:"relation"`
	RecordedFreeInodes      *uint64 `json:"recorded_free_inodes"`
	RecordedShortfallInodes *uint64 `json:"recorded_shortfall_inodes"`
}

const filesystemBudgetUsage = "[--required-per-filesystem-bytes UINT64 | --restore-space-estimate FILE [--restore-space-estimate-sha256 SHA256] | --combined-restore-space-input SHA256=FILE --combined-restore-space-input SHA256=FILE ...]"

type filesystemSpaceRequest struct {
	bytes          uint64
	estimatePath   string
	combinedInputs []restoreSpaceInput
	estimate       *restoreSpaceEstimate
}

func (r *filesystemSpaceRequest) flagName() string {
	if len(r.combinedInputs) != 0 {
		return "--combined-restore-space-input"
	}
	if r.estimatePath != "" {
		return "--restore-space-estimate"
	}
	return "--required-per-filesystem-bytes"
}

func bindFilesystemByteRequest(flags *flag.FlagSet, requested **filesystemSpaceRequest) func() error {
	flags.Func("required-per-filesystem-bytes", "compare each filesystem's recorded ext counters with this byte request", func(text string) error {
		n, err := strconv.ParseUint(text, 10, 64)
		if err != nil || strconv.FormatUint(n, 10) != text || *requested != nil {
			return errors.New("invalid or repeated byte request")
		}
		*requested = &filesystemSpaceRequest{bytes: n}
		return nil
	})
	flags.Func("restore-space-estimate", "compare an offline share estimate against matching ext allocation geometry", func(path string) error {
		if path == "" || *requested != nil {
			return errors.New("specify one restore-space estimate or byte request")
		}
		*requested = &filesystemSpaceRequest{estimatePath: path}
		return nil
	})
	flags.Func("combined-restore-space-input", "add one independently pinned estimate (SHA256=FILE) for the same destination filesystem", func(text string) error {
		pin, path, ok := strings.Cut(text, "=")
		if !ok || path == "" || !validSHA256(pin) {
			return errors.New("combined restore-space input requires SHA256=FILE")
		}
		if *requested == nil {
			*requested = &filesystemSpaceRequest{combinedInputs: []restoreSpaceInput{}}
		}
		request := *requested
		if request.combinedInputs == nil || len(request.combinedInputs) >= maxCombinedRestoreSpaceInputs {
			return errors.New("combined restore-space inputs must be used alone and within the input limit")
		}
		request.combinedInputs = append(request.combinedInputs, restoreSpaceInput{path: path, pin: pin})
		return nil
	})
	var pin string
	flags.Func("restore-space-estimate-sha256", "independently recorded SHA-256 of the exact estimate file", func(digest string) error {
		if pin != "" || !validSHA256(digest) {
			return errors.New("invalid or repeated restore-space estimate SHA-256")
		}
		pin = digest
		return nil
	})
	return func() error { return (*requested).load(pin) }
}

func parseStorageSpaceArgs(args []string) ([]string, *filesystemSpaceRequest, error) {
	f := flag.NewFlagSet("inspect-storage-image-set", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var requested *filesystemSpaceRequest
	loadBudget := bindFilesystemByteRequest(f, &requested)
	if err := f.Parse(args); err != nil || len(f.Args()) < 1 || len(f.Args()) > maxStorageImageSetInputs {
		return nil, nil, errors.New("usage: phantowd-lab inspect-storage-image-set " + filesystemBudgetUsage + " [--] DISK-IMAGE-1 [DISK-IMAGE-2 [DISK-IMAGE-3 [DISK-IMAGE-4]]]")
	}
	if err := loadBudget(); err != nil {
		return nil, nil, err
	}
	return f.Args(), requested, nil
}

func extEvidenceRequiresReview(filesystem diskimage.ExtReport) bool {
	return filesystem.Status != diskimage.ExtStatusCandidate || filesystem.FilesystemState != "clean-unmount-flag-set" ||
		filesystem.NeedsJournalRecovery || filesystem.NeedsOrphanRecovery || filesystem.FeatureReview == nil || filesystem.FeatureReview.Required
}

func reviewRecordedExtSpace(counters *diskimage.ExtSpaceCounters, blockSize uint64, usesBigalloc bool, requested *filesystemSpaceRequest) *extSpaceBudgetReview {
	review := &extSpaceBudgetReview{Relation: "unobserved"}
	if requested.estimate != nil && requested.estimate.RequiredPerFilesystemInodes != nil {
		review.InodeReview = reviewRecordedExtInodes(counters, *requested.estimate.RequiredPerFilesystemInodes)
	}
	if counters == nil {
		return review
	}
	if requested.estimate != nil {
		review.ObservedBlockSizeBytes = blockSize
		switch {
		case usesBigalloc:
			review.Relation = "allocation-profile-unsupported"
			return review
		case blockSize != requested.estimate.DestinationBlockBytes:
			review.Relation = "destination-block-size-mismatch"
			return review
		}
	}
	recorded, shortfall := counters.UnreservedFreeBytes, uint64(0)
	review.Relation = "recorded-at-least-requested"
	if recorded < requested.bytes {
		shortfall = requested.bytes - recorded
		review.Relation = "recorded-shortfall"
	}
	review.RecordedUnreservedFreeBytes = &recorded
	review.RecordedShortfallBytes = &shortfall
	return review
}

func reviewRecordedExtInodes(counters *diskimage.ExtSpaceCounters, requested uint64) *extInodeBudgetReview {
	if counters == nil || counters.InodeCounters == nil {
		return &extInodeBudgetReview{Relation: "unobserved"}
	}
	recorded, shortfall := uint64(counters.InodeCounters.FreeInodeCount), uint64(0)
	relation := "recorded-at-least-requested"
	if recorded < requested {
		shortfall = requested - recorded
		relation = "recorded-shortfall"
	}
	return &extInodeBudgetReview{Relation: relation, RecordedFreeInodes: &recorded, RecordedShortfallInodes: &shortfall}
}

func (r extSpaceBudgetReview) requiresReview() bool {
	return r.Relation != "recorded-at-least-requested" ||
		(r.InodeReview != nil && r.InodeReview.Relation != "recorded-at-least-requested")
}

// Called after conflicting-layer counters have been withheld. Reports remain
// per supplied image/partition: no summation, volume identity or admission.
func applyStorageSpaceRequest(result *storageImageSetAssessment, requested *filesystemSpaceRequest) {
	if requested == nil {
		return
	}
	result.RequestedPerFilesystemBytes = &requested.bytes
	result.RestoreSpaceEstimate = requested.estimate
	observations, needsReview := 0, false
	for i := range result.Inputs {
		for j := range result.Inputs[i].PartitionObservations {
			p := &result.Inputs[i].PartitionObservations[j]
			observations++
			p.ExtSpaceBudgetReview = reviewRecordedExtSpace(p.ExtSpaceCounters, p.extBlockSizeBytes, p.extUsesBigalloc, requested)
			needsReview = needsReview || p.ExtSpaceBudgetReview.requiresReview()
		}
	}
	if needsReview || observations == 0 {
		finding := "the caller's per-filesystem byte request has a recorded shortfall or an unobserved counter; allocation and migration remain unqualified"
		if requested.estimate != nil {
			finding = "one or more restore-space comparisons require review of the counters or destination geometry; allocation and migration remain unqualified"
		}
		result.Findings = append(result.Findings, finding)
		if result.Status == "metadata-observed" {
			result.Status = "space-review-required"
		}
	}
}
