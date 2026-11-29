// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"errors"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/diskimage"
)

type raid1DataInput struct {
	file    *os.File
	initial os.FileInfo
}

type raid1DataComparison struct {
	Status      string `json:"status"`
	ExtentBytes int64  `json:"extent_bytes_per_member,omitempty"`
	Members     int    `json:"members,omitempty"`
	Finding     string `json:"finding"`
}

func compareMDV10RAID1Data(inputs []raid1DataInput, components []diskimage.MDV10ImageComponent,
	set diskimage.MDV10ImageSetReport) (*raid1DataComparison, error) {
	result := &raid1DataComparison{
		Status:  "unavailable",
		Finding: "data comparison requires one metadata-consistent MD v1.0 RAID1 array with exactly its active members",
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
	extentBytes := int64(array.ArraySizeSectors * logicalSector)
	identical, err := matchRAID1Extent(inputs, extentBytes)
	if err != nil {
		return nil, err
	}
	for _, input := range inputs {
		current, err := input.file.Stat()
		if err != nil || !os.SameFile(input.initial, current) || current.Mode() != input.initial.Mode() ||
			current.Size() != input.initial.Size() || !current.ModTime().Equal(input.initial.ModTime()) {
			return nil, errors.New("observed component image metadata changed during comparison")
		}
	}
	result.ExtentBytes = extentBytes
	result.Members = len(inputs)
	if identical {
		result.Status = "identical"
		result.Finding = "every supplied mirror contains identical bytes throughout the declared RAID1 data extent"
	} else {
		result.Status = "different"
		result.Finding = "the declared data extent differs across RAID1 members and requires review"
	}
	return result, nil
}

func matchRAID1Extent(inputs []raid1DataInput, extentBytes int64) (bool, error) {
	const chunkSize = 256 * 1024
	first := make([]byte, chunkSize)
	other := make([]byte, chunkSize)
	for offset := int64(0); offset < extentBytes; {
		width := min(chunkSize, extentBytes-offset)
		if _, err := inputs[0].file.ReadAt(first[:width], offset); err != nil {
			return false, errors.New("could not read the complete data extent of RAID1 input 1")
		}
		for _, input := range inputs[1:] {
			if _, err := input.file.ReadAt(other[:width], offset); err != nil {
				return false, errors.New("could not read a complete RAID1 member data extent")
			}
			if !bytes.Equal(first[:width], other[:width]) {
				return false, nil
			}
		}
		offset += width
	}
	return true, nil
}
