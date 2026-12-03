// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sourceRestoreDigest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func restoreEstimateJSON(block uint64) string {
	return fmt.Sprintf(`{"format":"phantowd-share-restore-space-v1","source_manifest_sha256":%q,"destination_block_bytes":%d,"regular_file_inodes":1,"logical_file_bytes":1,"allocated_bytes_if_sparse_preserved":%d,"allocated_bytes_if_dense":%d,"additional_bytes":0,"required_per_filesystem_bytes":%d}`, sourceRestoreDigest, block, block, block, block)
}

func TestRestoreSpaceEstimateStrictInput(t *testing.T) {
	valid := restoreEstimateJSON(1024)
	for _, tc := range []struct{ name, input string }{
		{"duplicate", strings.Replace(valid, `"additional_bytes":0`, `"additional_bytes":1,"additional_bytes":0`, 1)},
		{"missing", strings.Replace(valid, `"additional_bytes":0,`, "", 1)},
		{"unknown", strings.Replace(valid, `"additional_bytes":0`, `"Additional_Bytes":0`, 1)},
		{"null", strings.Replace(valid, `"additional_bytes":0`, `"additional_bytes":null`, 1)},
		{"fraction", strings.Replace(valid, `"additional_bytes":0`, `"additional_bytes":0.0`, 1)},
		{"overflow", strings.Replace(valid, `"additional_bytes":0`, `"additional_bytes":18446744073709551615`, 1)},
		{"wrong-sum", strings.Replace(valid, `"additional_bytes":0`, `"additional_bytes":1`, 1)},
		{"wrong-geometry", restoreEstimateJSON(3072)},
		{"wrong-digest", strings.Replace(valid, sourceRestoreDigest, strings.ToUpper(sourceRestoreDigest), 1)},
		{"trailing", valid + ` {}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if estimate, _, err := parseRestoreSpaceEstimate([]byte(tc.input)); err == nil || estimate != nil {
				t.Fatal("accepted an invalid estimate")
			}
		})
	}
}

func TestInspectStorageImageSetRestoreSpaceEstimate(t *testing.T) {
	for _, tc := range []struct {
		name, relation string
		block          uint64
		bigalloc       bool
		wantCode       int
	}{
		{"matched", "recorded-at-least-requested", 1024, false, 0},
		{"mismatched", "destination-block-size-mismatch", 4096, false, 2},
		{"clustered", "allocation-profile-unsupported", 1024, true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := imageSetSpaceFixture()
			if tc.bigalloc {
				sb := image[64*512+1024 : 64*512+2048]
				binary.LittleEndian.PutUint32(sb[0x1c:], 1)     // 2 KiB clusters
				binary.LittleEndian.PutUint32(sb[0x24:], 16)    // clusters per group
				binary.LittleEndian.PutUint32(sb[0x64:], 0x200) // bigalloc feature
			}
			dir := t.TempDir()
			imagePath, estimatePath := filepath.Join(dir, "disk.img"), filepath.Join(dir, "private-estimate.json")
			estimate := []byte(restoreEstimateJSON(tc.block) + "\n")
			if err := os.WriteFile(imagePath, image, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(estimatePath, estimate, 0600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			code, err := run([]string{"inspect-storage-image-set", "--restore-space-estimate", estimatePath, imagePath}, &output)
			var report storageImageSetAssessment
			if err != nil || code != tc.wantCode || json.Unmarshal(output.Bytes(), &report) != nil || strings.Contains(output.String(), estimatePath) {
				t.Fatalf("code=%d error=%v report=%s", code, err, output.String())
			}
			receipt := report.RestoreSpaceEstimate
			if receipt == nil || receipt.ReportSHA256 != fmt.Sprintf("%x", sha256.Sum256(estimate)) ||
				receipt.SourceManifestSHA256 != sourceRestoreDigest || receipt.DestinationBlockBytes != tc.block ||
				report.RequestedPerFilesystemBytes == nil || *report.RequestedPerFilesystemBytes != tc.block || report.MigrationAuthorized {
				t.Fatalf("missing estimate binding: %s", output.String())
			}
			budget := report.Inputs[0].PartitionObservations[0].ExtSpaceBudgetReview
			if budget == nil || budget.Relation != tc.relation || budget.ObservedBlockSizeBytes != 1024 || budget.MigrationCapacityQualified ||
				(budget.RecordedShortfallBytes != nil) != (tc.wantCode == 0) || (budget.RecordedUnreservedFreeBytes != nil) != (tc.wantCode == 0) {
				t.Fatalf("unexpected estimate comparison: %s", output.String())
			}
		})
	}
}

func restoreEstimateWithInodes(block, directory, symlink, extra, total uint64) string {
	v1 := strings.Replace(restoreEstimateJSON(block), "restore-space-v1", "restore-space-v2", 1)
	return strings.TrimSuffix(v1, "}") + fmt.Sprintf(`,"directory_inodes":%d,"symlink_inodes":%d,"additional_inodes":%d,"required_per_filesystem_inodes":%d}`, directory, symlink, extra, total)
}

func TestRestoreSpaceEstimateRejectsInvalidInodeExtension(t *testing.T) {
	valid := restoreEstimateWithInodes(1024, 2, 1, 1, 5)
	for _, input := range []string{
		strings.Replace(valid, "restore-space-v2", "restore-space-v1", 1),
		strings.Replace(valid, `"additional_inodes":1,`, "", 1),
		strings.Replace(valid, `"directory_inodes":2`, `"directory_inodes":2,"directory_inodes":2`, 1),
		restoreEstimateWithInodes(1024, 2, 1, 1, 4),
		restoreEstimateWithInodes(1024, 2, 1, 1, 6),
		restoreEstimateWithInodes(1024, 2, 1, ^uint64(0), 3),
	} {
		if estimate, _, err := parseRestoreSpaceEstimate([]byte(input)); estimate != nil || err == nil {
			t.Fatalf("accepted inconsistent inode counts %q", input)
		}
	}
}

func TestInspectStorageImageSetRestoreInodeRequirement(t *testing.T) {
	for _, tc := range []struct {
		name, relation string
		free           uint32
		shortfall      uint64
		exit           int
	}{
		{"exact", "recorded-at-least-requested", 5, 0, 0},
		{"short", "recorded-shortfall", 4, 1, 2},
		{"empty", "recorded-shortfall", 0, 5, 2},
		{"invalid", "unobserved", 33, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := imageSetSpaceFixture()
			binary.LittleEndian.PutUint32(image[64*512+1024+16:], tc.free)
			dir := t.TempDir()
			path, estimatePath := filepath.Join(dir, "disk.img"), filepath.Join(dir, "estimate.json")
			if err := os.WriteFile(path, image, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(estimatePath, []byte(restoreEstimateWithInodes(1024, 2, 1, 1, 5)), 0600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			code, err := run([]string{"inspect-storage-image-set", "--restore-space-estimate", estimatePath, path}, &output)
			var report storageImageSetAssessment
			if err != nil || code != tc.exit || json.Unmarshal(output.Bytes(), &report) != nil || report.MigrationAuthorized ||
				report.RestoreSpaceEstimate == nil || report.RestoreSpaceEstimate.RequiredPerFilesystemInodes == nil || *report.RestoreSpaceEstimate.RequiredPerFilesystemInodes != 5 {
				t.Fatalf("code=%d error=%v report=%s", code, err, output.String())
			}
			budget := report.Inputs[0].PartitionObservations[0].ExtSpaceBudgetReview
			if budget == nil || budget.Relation != "recorded-at-least-requested" || budget.InodeReview == nil || budget.InodeReview.Relation != tc.relation {
				t.Fatalf("unexpected result: %s", output.String())
			}
			inode := budget.InodeReview
			if tc.relation == "unobserved" {
				if inode.RecordedFreeInodes != nil || inode.RecordedShortfallInodes != nil {
					t.Fatalf("unobserved inode counts were reported as numbers: %s", output.String())
				}
			} else if inode.RecordedFreeInodes == nil || *inode.RecordedFreeInodes != uint64(tc.free) ||
				inode.RecordedShortfallInodes == nil || *inode.RecordedShortfallInodes != tc.shortfall {
				t.Fatalf("unexpected inode count or shortfall: %s", output.String())
			}
		})
	}
}
