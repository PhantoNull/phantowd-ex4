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

const combinedLUNSource = "ad002c5d16394f80778d245ebe6abcf2f495ad4fd7384d44969c1fad34b8aeb5"

func combinedLUNEstimate(block uint64) string {
	return fmt.Sprintf(`{"format":"phantowd-lun-restore-space-v1","source_manifest_sha256":%q,"destination_block_bytes":%d,"lun_count":1,"logical_lun_bytes":1024,"allocated_lun_bytes":%d,"additional_bytes":2048,"required_per_filesystem_bytes":%d,"additional_inodes":2,"required_per_filesystem_inodes":3}`, combinedLUNSource, block, block, block+2048)
}

func pinnedRestoreInput(t *testing.T, name, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x=%s", sha256.Sum256([]byte(data)), path)
}

func TestCombinedRestoreBudgetOneVolume(t *testing.T) {
	share := pinnedRestoreInput(t, "private=share.json", restoreEstimateWithInodes(1024, 2, 1, 0, 4))
	lun := pinnedRestoreInput(t, "private-lun.json", combinedLUNEstimate(1024))
	for _, tc := range []struct {
		name      string
		free      uint32
		inodes    uint32
		shortfall uint64
		shortIno  uint64
		wantCode  int
	}{
		{name: "both exact", free: 8, inodes: 7},
		{name: "bytes short", free: 7, inodes: 7, shortfall: 1024, wantCode: 2},
		{name: "inodes short", free: 8, inodes: 6, shortIno: 1, wantCode: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			image := imageSetSpaceFixture()
			sb := image[64*512+1024:]
			binary.LittleEndian.PutUint32(sb[12:], tc.free)
			binary.LittleEndian.PutUint32(sb[16:], tc.inodes)
			path := filepath.Join(t.TempDir(), "synthetic.img")
			if err := os.WriteFile(path, image, 0600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			for _, input := range []string{share, lun} {
				pin, estimate, _ := strings.Cut(input, "=")
				code, err := run([]string{"inspect-storage-image-set", "--restore-space-estimate", estimate,
					"--restore-space-estimate-sha256", pin, path}, &output)
				if err != nil || code != 0 {
					t.Fatalf("the individual estimate should fit: %v %d %s", err, code, output.String())
				}
				output.Reset()
			}
			code, err := run([]string{"inspect-storage-image-set", "--combined-restore-space-input", share,
				"--combined-restore-space-input", lun, path}, &output)
			var report storageImageSetAssessment
			if decodeErr := json.Unmarshal(output.Bytes(), &report); err != nil || decodeErr != nil || code != tc.wantCode {
				t.Fatalf("code=%d error=%v decode=%v report=%s", code, err, decodeErr, output.String())
			}
			receipt := report.RestoreSpaceEstimate
			if report.MigrationAuthorized || report.RequestedPerFilesystemBytes == nil || *report.RequestedPerFilesystemBytes != 4096 ||
				receipt == nil || !receipt.ReportPinVerified || receipt.ReportSHA256 != "" || receipt.SourceManifestSHA256 != "" ||
				receipt.DestinationBlockBytes != 1024 || receipt.RequiredPerFilesystemInodes == nil ||
				*receipt.RequiredPerFilesystemInodes != 7 || len(receipt.Inputs) != 2 ||
				strings.Contains(output.String(), "private") {
				t.Fatalf("unexpected combined evidence: %s", output.String())
			}
			first, second := receipt.Inputs[0], receipt.Inputs[1]
			if first.ReportSHA256 != share[:64] || first.SourceManifestSHA256 != sourceRestoreDigest ||
				first.RequiredPerFilesystemBytes != 1024 || first.RequiredPerFilesystemInodes != 4 ||
				second.ReportSHA256 != lun[:64] || second.SourceManifestSHA256 != combinedLUNSource ||
				second.RequiredPerFilesystemBytes != 3072 || second.RequiredPerFilesystemInodes != 3 {
				t.Fatalf("combined evidence lost its constituent estimates: %s", output.String())
			}
			review := report.Inputs[0].PartitionObservations[0].ExtSpaceBudgetReview
			if review == nil || review.MigrationCapacityQualified || review.RecordedShortfallBytes == nil ||
				*review.RecordedShortfallBytes != tc.shortfall || review.InodeReview == nil ||
				review.InodeReview.RecordedShortfallInodes == nil || *review.InodeReview.RecordedShortfallInodes != tc.shortIno {
				t.Fatalf("unexpected combined shortfall: %s", output.String())
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, image) {
				t.Fatal("review changed the image", err)
			}
		})
	}
}

func TestCombinedRestoreBudgetRefusesUnqualifiedInputBeforeImages(t *testing.T) {
	validShare := restoreEstimateWithInodes(1024, 0, 0, 0, 1)
	share := pinnedRestoreInput(t, "share.json", validShare)
	lun := pinnedRestoreInput(t, "lun.json", combinedLUNEstimate(1024))
	wrongPin := strings.Repeat("0", 64) + lun[64:]
	bigBytes := strings.NewReplacer(`"additional_bytes":0`, `"additional_bytes":18446744073709550591`,
		`"required_per_filesystem_bytes":1024`, `"required_per_filesystem_bytes":18446744073709551615`).Replace(validShare)
	for _, tc := range []struct {
		name   string
		inputs []string
		want   string
	}{
		{"one", []string{share}, "at least two"},
		{"unmatched digest", []string{share, wrongPin}, "independently recorded digest"},
		{"same source", []string{share, pinnedRestoreInput(t, "other.json", restoreEstimateWithInodes(1024, 1, 0, 0, 2))}, "repeat a source manifest"},
		{"missing inodes", []string{lun, pinnedRestoreInput(t, "old.json", restoreEstimateJSON(1024))}, "must account for inodes"},
		{"mismatched block size", []string{share, pinnedRestoreInput(t, "larger.json", combinedLUNEstimate(4096))}, "destination block size"},
		{"bytes overflow", []string{pinnedRestoreInput(t, "overflow-bytes.json", bigBytes), lun}, "exceed the supported range"},
		{"inodes overflow", []string{pinnedRestoreInput(t, "overflow-inodes.json", restoreEstimateWithInodes(1024, 0, 0, ^uint64(0)-1, ^uint64(0))), lun}, "exceed the supported range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			missing := filepath.Join(t.TempDir(), "missing.img")
			args := []string{"inspect-ext-partition"}
			for _, input := range tc.inputs {
				args = append(args, "--combined-restore-space-input", input)
			}
			var output bytes.Buffer
			code, err := run(append(args, missing, "1"), &output)
			if code != 1 || err == nil || !strings.Contains(err.Error(), tc.want) || output.Len() != 0 {
				t.Fatalf("code=%d error=%v report=%s", code, err, output.String())
			}
		})
	}
}
