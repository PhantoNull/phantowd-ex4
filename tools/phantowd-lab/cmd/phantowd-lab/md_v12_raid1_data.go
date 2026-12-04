// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/diskimage"
)

func inspectMDV12RAID1DataSet(args []string, output io.Writer) (int, error) {
	flags := flag.NewFlagSet("inspect-md-v1.2-image-set", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	inspectExt := flags.Bool("inspect-ext", false, "")
	var expectedDataSHA256 string
	bindRAID1DataDigest(flags, &expectedDataSHA256)
	var requested *filesystemSpaceRequest
	loadBudget := bindFilesystemByteRequest(flags, &requested)
	var partitions []int
	bindRAID1GPTPartitions(flags, &partitions)
	if err := flags.Parse(args); err != nil {
		return 1, err
	}
	if partitions == nil {
		return 1, errors.New("usage: phantowd-lab inspect-md-v1.2-image-set --compare-raid1-data [--expected-raid1-data-sha256 SHA256] [--inspect-ext [--required-per-filesystem-bytes UINT64 | --restore-space-estimate FILE [--restore-space-estimate-sha256 SHA256]]] --gpt-partitions N,N[,N[,N]] DISK-IMAGE-1 DISK-IMAGE-2 [DISK-IMAGE-3 [DISK-IMAGE-4]]")
	}
	if requested != nil && !*inspectExt {
		return 1, errors.New(requested.flagName() + " requires --inspect-ext")
	}
	paths := flags.Args()
	if len(partitions) != len(paths) {
		return 1, errors.New("specify one partition number per disk image")
	}
	if err := loadBudget(); err != nil {
		return 1, err
	}
	result := storageImageSetReport{
		Format: "phantowd-md-v1.2-raid1-data-inspection", SchemaVersion: 1, WDCompatibility: "unqualified",
		Inputs: make([]storageImageSetInput, 0, len(paths)),
		Limitations: []string{
			"only the explicitly selected GPT partition of each stable offline image supplies an MD v1.2 component",
			"matching bytes cover the declared RAID1 data extent only and do not establish filesystem integrity, disk health, WD layout compatibility, or migration safety",
			"no block device is opened, no array is assembled, no filesystem is mounted, and no input is modified",
		},
	}
	inputs := make([]raid1DataInput, 0, len(paths))
	components := make([]diskimage.MDV12ImageComponent, 0, len(paths))
	for index, path := range paths {
		file, size, err := openRegular(path)
		if err != nil {
			return 1, err
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil || info.Size() != size {
			return 1, errors.New("could not retain stable component image metadata")
		}
		for _, earlier := range inputs {
			if os.SameFile(info, earlier.initial) {
				return 1, fmt.Errorf("GPT input %d refers to a disk image already supplied", index+1)
			}
		}
		partition, err := readRAID1GPTPartition(file, size, partitions[index])
		if err != nil {
			return 1, fmt.Errorf("GPT input %d: %w", index+1, err)
		}
		md, err := diskimage.InspectMDV12Superblock(file, size, partition.FirstLBA, partition.LastLBA)
		if err != nil {
			return 1, err
		}
		input := storageImageSetInput{InputIndex: index + 1, PartitionNumber: partition.Number, GPTStatus: diskimage.StatusValid}
		if md.Status == diskimage.MDStatusCandidate {
			input.MDV12Candidates = 1
		} else {
			input.MDV12Unqualified = 1
		}
		result.Inputs = append(result.Inputs, input)
		components = append(components, diskimage.MDV12ImageComponent{InputIndex: index + 1, PartitionNumber: partition.Number, Report: md})
		inputs = append(inputs, raid1DataInput{file: file, initial: info,
			data: io.NewSectionReader(file, int64(partition.FirstLBA*512), int64(partition.SizeBytes))})
	}
	var err error
	result.Comparison, err = diskimage.CompareMDV12ImageSet(components)
	if err != nil {
		return 1, err
	}
	result.RAID1Data, err = compareMDV12RAID1Data(inputs, components, result.Comparison, *inspectExt, expectedDataSHA256)
	if err != nil {
		return 1, err
	}
	result.RAID1Data.applyExtSpaceRequest(requested)
	if err := writeJSON(output, result); err != nil {
		return 1, err
	}
	if result.RAID1Data.requiresReview() {
		return 2, nil
	}
	return 0, nil
}

func compareMDV12RAID1Data(inputs []raid1DataInput, components []diskimage.MDV12ImageComponent,
	set diskimage.MDV12ImageSetReport, inspectExt bool, expected string) (*raid1DataComparison, error) {
	result := &raid1DataComparison{
		Status:             "unavailable",
		ExpectedDataSHA256: expected,
		Finding:            "data comparison requires one metadata-consistent MD v1.2 RAID1 array with exactly its active members",
	}
	if set.UnqualifiedComponents != 0 || set.UnidentifiedCandidateComponents != 0 || len(set.Arrays) != 1 {
		return result, nil
	}
	array := set.Arrays[0]
	if array.Status != diskimage.MDV12ArrayMetadataConsistent || array.ArrayLevel != 1 ||
		array.FeatureMap != 0 || array.ArrayLayout != 0 || array.RAIDDisks != uint32(len(inputs)) || array.ArraySizeSectors == 0 {
		return result, nil
	}
	const logicalSector = 512
	for index, component := range components {
		md := component.Report
		if md.MemberIdentityFingerprint == "" || md.MemberRoleDescription != "active-slot" ||
			array.ArraySizeSectors > md.ComponentDataSectors {
			result.Finding = "one or more members lack an identity or a supported RAID1 data extent"
			return result, nil
		}
		// The metadata parser has already bounded each offset and available
		// span to this partition. Mirror byte zero starts at each own offset.
		inputs[index].data = io.NewSectionReader(inputs[index].data, int64(md.ComponentDataOffsetSectors*logicalSector),
			int64(array.ArraySizeSectors*logicalSector))
	}
	return compareRAID1Extent(inputs, int64(array.ArraySizeSectors*logicalSector), inspectExt, expected)
}
