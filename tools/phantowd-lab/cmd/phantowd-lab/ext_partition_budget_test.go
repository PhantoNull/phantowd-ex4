// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"testing"
)

func TestInspectExtPartitionRestoreBudget(t *testing.T) {
	const sector, sectors = 512, 2048
	const extOffset = 64*sector + 1024
	for _, tc := range []struct {
		name, partition, relation, inodeRelation string
		freeInodes                               uint32
		raidType, mdMetadata, dirty, review      bool
		exit                                     int
	}{
		{name: "fits", partition: "1", relation: "recorded-at-least-requested", inodeRelation: "recorded-at-least-requested", freeInodes: 5},
		{name: "inode-shortfall", partition: "1", relation: "recorded-at-least-requested", inodeRelation: "recorded-shortfall", freeInodes: 4, exit: 2},
		{name: "declared-raid", partition: "1", relation: "unobserved", inodeRelation: "unobserved", freeInodes: 5, raidType: true, review: true, exit: 2},
		{name: "md-metadata", partition: "1", relation: "unobserved", inodeRelation: "unobserved", freeInodes: 5, mdMetadata: true, review: true, exit: 2},
		{name: "unclean", partition: "1", relation: "recorded-at-least-requested", inodeRelation: "recorded-at-least-requested", freeInodes: 5, dirty: true, review: true, exit: 2},
		{name: "missing", partition: "2", relation: "unobserved", inodeRelation: "unobserved", exit: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := imageSetSpaceFixture()
			if !tc.raidType {
				primary := image[2*sector : 2*sector+128]
				copy(primary, []byte{0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4})
				copy(image[(sectors-2)*sector:], primary)
				checksum := crc32.ChecksumIEEE(primary)
				putGPTHeaderForCommandWithBounds(image[sector:2*sector], 1, sectors-1, 2, checksum, 3, sectors-3)
				putGPTHeaderForCommandWithBounds(image[(sectors-1)*sector:], sectors-1, 1, sectors-2, checksum, 3, sectors-3)
			}
			if tc.mdMetadata {
				partitionBytes := (sectors - 64 - 64 + 1) * sector
				offset := 64*sector + (partitionBytes &^ (64*1024 - 1)) - 64*1024
				copy(image[offset:offset+4096], syntheticGPTImageWithMDV090()[offset:offset+4096])
			}
			binary.LittleEndian.PutUint32(image[extOffset+16:], tc.freeInodes)
			if tc.dirty {
				binary.LittleEndian.PutUint16(image[extOffset+58:], 0)
			}
			dir := t.TempDir()
			path, estimatePath := filepath.Join(dir, "disk.img"), filepath.Join(dir, "estimate.json")
			if err := os.WriteFile(path, image, 0600); err != nil {
				t.Fatal(err)
			}
			estimate := []byte(restoreEstimateWithInodes(1024, 2, 1, 1, 5))
			if err := os.WriteFile(estimatePath, estimate, 0600); err != nil {
				t.Fatal(err)
			}
			pin := fmt.Sprintf("%x", sha256.Sum256(estimate))
			var output bytes.Buffer
			code, err := run([]string{"inspect-ext-partition", "--restore-space-estimate", estimatePath, "--restore-space-estimate-sha256", pin, path, tc.partition}, &output)
			var report extImageReport
			if err != nil || code != tc.exit || json.Unmarshal(output.Bytes(), &report) != nil ||
				report.RestoreSpaceEstimate == nil || !report.RestoreSpaceEstimate.ReportPinVerified || report.RestoreSpaceEstimate.ReportSHA256 != pin ||
				report.RequestedPerFilesystemBytes == nil || *report.RequestedPerFilesystemBytes != 1024 {
				t.Fatalf("code=%d error=%v report=%s", code, err, output.String())
			}
			budget := report.ExtSpaceBudgetReview
			if budget == nil || budget.Relation != tc.relation || budget.MigrationCapacityQualified ||
				budget.InodeReview == nil || budget.InodeReview.Relation != tc.inodeRelation ||
				(report.ExtReviewRequired != nil && *report.ExtReviewRequired) != tc.review {
				t.Fatalf("unexpected result: %s", output.String())
			}
			if (tc.raidType || tc.mdMetadata) && (report.Filesystem == nil || report.Filesystem.SpaceCounters != nil) {
				t.Fatalf("RAID member counters were exposed as standalone: %s", output.String())
			}
		})
	}
}
