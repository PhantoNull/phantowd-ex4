// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/diskimage"
)

type raid1DataInput struct {
	file    *os.File
	initial os.FileInfo
	data    io.ReaderAt
}

type raid1DataComparison struct {
	RestoreSpaceEstimate        *restoreSpaceEstimate `json:"restore_space_estimate,omitempty"`
	Status                      string                `json:"status"`
	ExtentBytes                 int64                 `json:"extent_bytes_per_member,omitempty"`
	DataSHA256                  string                `json:"data_sha256,omitempty"`
	ExpectedDataSHA256          string                `json:"expected_data_sha256,omitempty"`
	Members                     int                   `json:"members,omitempty"`
	Finding                     string                `json:"finding"`
	ExtSuperblock               *diskimage.ExtReport  `json:"ext_superblock,omitempty"`
	ExtReviewRequired           *bool                 `json:"ext_review_required,omitempty"`
	RequestedPerFilesystemBytes *uint64               `json:"requested_per_filesystem_bytes,omitempty"`
	ExtSpaceBudgetReview        *extSpaceBudgetReview `json:"ext_space_budget_review,omitempty"`
}

func (r raid1DataComparison) requiresReview() bool {
	return r.Status != "identical" || (r.ExtReviewRequired != nil && *r.ExtReviewRequired) ||
		(r.ExtSpaceBudgetReview != nil && r.ExtSpaceBudgetReview.requiresReview())
}

func (r *raid1DataComparison) applyExtSpaceRequest(requested *filesystemSpaceRequest) {
	if requested == nil {
		return
	}

	r.RequestedPerFilesystemBytes = &requested.bytes
	r.RestoreSpaceEstimate = requested.estimate
	var ext diskimage.ExtReport
	if r.ExtSuperblock != nil {
		ext = *r.ExtSuperblock
	}
	r.ExtSpaceBudgetReview = reviewRecordedExtSpace(ext.SpaceCounters, ext.BlockSizeBytes, ext.UsesBigalloc(), requested)
}

func bindRAID1DataDigest(flags *flag.FlagSet, expected *string) {
	flags.Func("expected-raid1-data-sha256", "independently recorded SHA-256 of the logical RAID1 extent", func(digest string) error {
		if *expected != "" || !validSHA256(digest) {
			return errors.New("invalid or repeated RAID1 data SHA-256")
		}
		*expected = digest
		return nil
	})
}

func bindRAID1GPTPartitions(flags *flag.FlagSet, partitions *[]int) {
	bindRAID1Partitions(flags, "gpt-partitions", "one GPT partition number per disk image", 128, partitions)
}

func bindRAID1Partitions(flags *flag.FlagSet, name, usage string, maxPartition int, partitions *[]int) {
	flags.Func(name, usage, func(text string) error {
		if *partitions != nil {
			return fmt.Errorf("specify --%s once", name)
		}
		selected, err := parseRAID1Partitions(text, maxPartition)
		if err != nil {
			return err
		}
		*partitions = selected
		return nil
	})
}

func parseRAID1Partitions(value string, maxPartition int) ([]int, error) {
	if len(value) > maxStorageImageSetInputs*4-1 {
		return nil, errors.New("expected two to four comma-separated partition numbers")
	}
	fields := strings.Split(value, ",")
	if len(fields) < 2 || len(fields) > maxStorageImageSetInputs {
		return nil, errors.New("expected two to four comma-separated partition numbers")
	}
	partitions := make([]int, 0, len(fields))
	for _, field := range fields {
		number, err := strconv.Atoi(field)
		if err != nil || number < 1 || number > maxPartition || strconv.Itoa(number) != field {
			return nil, fmt.Errorf("partition numbers must be decimal integers from 1 to %d", maxPartition)
		}
		partitions = append(partitions, number)
	}
	return partitions, nil
}

func readRAID1DOSPartition(file io.ReaderAt, size int64, number int) (diskimage.DOSPrimaryPartition, error) {
	dos, err := diskimage.InspectDOSPrimary(file, size)
	if err != nil {
		return diskimage.DOSPrimaryPartition{}, errors.New("could not read DOS primary metadata")
	}
	if dos.Status != diskimage.StatusDOSPrimary {
		return diskimage.DOSPrimaryPartition{}, errors.New("the DOS primary table must validate")
	}
	for _, partition := range dos.Partitions {
		if partition.Number == number {
			return partition, nil
		}
	}
	return diskimage.DOSPrimaryPartition{}, fmt.Errorf("selected partition %d is absent", number)
}

func readRAID1GPTPartition(file io.ReaderAt, size int64, number int) (diskimage.Partition, error) {
	gpt, err := diskimage.Inspect(file, size)
	if err != nil {
		return diskimage.Partition{}, errors.New("could not read GPT metadata")
	}
	if gpt.Status != diskimage.StatusValid {
		return diskimage.Partition{}, errors.New("the protective MBR and both GPT tables must validate")
	}
	partition, found := findGPTPartition(gpt.Partitions, number)
	if !found {
		return diskimage.Partition{}, fmt.Errorf("selected partition %d is absent", number)
	}
	return partition, nil
}

func findGPTPartition(partitions []diskimage.Partition, number int) (diskimage.Partition, bool) {
	for _, partition := range partitions {
		if partition.Number == number {
			return partition, true
		}
	}
	return diskimage.Partition{}, false
}

func compareMDV10RAID1Data(inputs []raid1DataInput, components []diskimage.MDV10ImageComponent,
	set diskimage.MDV10ImageSetReport, inspectExt bool, expected string) (*raid1DataComparison, error) {
	result := &raid1DataComparison{
		Status:             "unavailable",
		ExpectedDataSHA256: expected,
		Finding:            "data comparison requires one metadata-consistent MD v1.0 RAID1 array with exactly its active members",
	}
	if set.UnqualifiedComponents != 0 || set.UnidentifiedCandidateComponents != 0 || len(set.Arrays) != 1 {
		return result, nil
	}
	array := set.Arrays[0]
	if array.Status != diskimage.MDV10ArrayMetadataConsistent || array.ArrayLevel != 1 ||
		array.FeatureMap != 0 || array.ArrayLayout != 0 || array.RAIDDisks != uint32(len(inputs)) {
		return result, nil
	}
	for _, component := range components {
		md := component.Report
		if md.MemberIdentityFingerprint == "" || md.MemberRoleDescription != "active-slot" ||
			md.ComponentDataOffsetSectors != 0 || md.ArraySizeSectors > md.ComponentDataSectors {
			result.Finding = "one or more members lack an identity or a supported RAID1 data extent"
			return result, nil
		}
	}

	// The component parser bounds its data region to the portion before its
	// superblock. Only the array's declared span is mirrored and compared.
	const logicalSector = 512
	return compareRAID1Extent(inputs, int64(array.ArraySizeSectors*logicalSector), inspectExt, expected)
}

func compareRAID1Extent(inputs []raid1DataInput, extentBytes int64, inspectExt bool, expected string) (*raid1DataComparison, error) {
	const logicalSector = 512
	const endOfExtSuperblock = 2048
	var prefix []byte
	if inspectExt {
		prefix = make([]byte, min(extentBytes, endOfExtSuperblock))
	}
	digest, err := digestMatchingRAID1Extent(inputs, extentBytes, prefix)
	if err != nil {
		return nil, err
	}
	for _, input := range inputs {
		// The retained descriptor pins the bytes. Recheck that the supplied
		// pathname still names that same image before reporting a comparison.
		current, err := os.Lstat(input.file.Name())
		if err != nil || !os.SameFile(input.initial, current) || current.Mode() != input.initial.Mode() ||
			current.Size() != input.initial.Size() || !current.ModTime().Equal(input.initial.ModTime()) {
			return nil, errors.New("observed component image pathname or metadata changed during comparison")
		}
	}
	result := &raid1DataComparison{
		ExtentBytes: extentBytes, Members: len(inputs), DataSHA256: digest, ExpectedDataSHA256: expected,
	}
	switch {
	case digest == "":
		result.Status = "different"
		result.Finding = "the declared data extent differs across RAID1 members and requires review"
		return result, nil
	case expected != "" && digest != expected:
		result.Status = "expected-data-mismatch"
		result.Finding = "the matching RAID1 extent differs from the independently recorded SHA-256"
		return result, nil
	}
	result.Status = "identical"
	result.Finding = "every supplied mirror contains identical bytes throughout the declared RAID1 data extent"
	if inspectExt {
		// Decode the same bytes already compared across all members, without
		// trusting a second read or exposing space beyond the array extent.
		ext, err := diskimage.InspectExtSuperblock(bytes.NewReader(prefix), extentBytes, 0, uint64(extentBytes/logicalSector)-1)
		if err != nil {
			return nil, err
		}
		review := extEvidenceRequiresReview(ext)
		result.ExtSuperblock = &ext
		result.ExtReviewRequired = &review
	}
	return result, nil
}

func digestMatchingRAID1Extent(inputs []raid1DataInput, extentBytes int64, prefix []byte) (string, error) {
	const chunkSize = 256 * 1024
	first := make([]byte, chunkSize)
	other := make([]byte, chunkSize)
	digest := sha256.New()
	for offset := int64(0); offset < extentBytes; {
		width := min(chunkSize, extentBytes-offset)
		if _, err := inputs[0].data.ReadAt(first[:width], offset); err != nil {
			return "", errors.New("could not read the complete data extent of RAID1 input 1")
		}
		for _, input := range inputs[1:] {
			if _, err := input.data.ReadAt(other[:width], offset); err != nil {
				return "", errors.New("could not read a complete RAID1 member data extent")
			}
			if !bytes.Equal(first[:width], other[:width]) {
				return "", nil
			}
		}
		if offset == 0 {
			copy(prefix, first[:width])
		}
		digest.Write(first[:width])
		offset += width
	}
	return hex.EncodeToString(digest.Sum(nil)), nil
}
