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
