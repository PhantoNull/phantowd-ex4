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
	"strconv"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/diskimage"
)

func TestInspectExtFromComparedRAID1Extent(t *testing.T) {
	const sector = 512
	template := syntheticGPTImageForCommand()
	for _, profile := range []struct {
		command string
		member  func(uint32, uint16, uint64) []byte
		start   [2]int
		extent  int
	}{
		{"inspect-md-v1.0-component-set", syntheticGPTImageForMDV10Member, [2]int{3 * sector, 4 * sector}, 40 * sector},
		{"inspect-md-v1.2-image-set", syntheticGPTImageForMDV12Member, [2]int{(3 + 16) * sector, (4 + 20) * sector}, 32 * sector},
	} {
		t.Run(profile.command, func(t *testing.T) {
			for _, tc := range []struct {
				name       string
				mirror     string
				ext        diskimage.ExtStatus
				wantReview bool
				exit       int
				request    string
				relation   string
				shortfall  uint64
			}{
				{"observed", "identical", diskimage.ExtStatusCandidate, false, 0, "", "", 0},
				{"estimate-matched", "identical", diskimage.ExtStatusCandidate, false, 0, "1024", "recorded-at-least-requested", 0},
				{"estimate-inode-short", "identical", diskimage.ExtStatusCandidate, false, 2, "1024", "recorded-at-least-requested", 0},
				{"estimate-mismatched", "identical", diskimage.ExtStatusCandidate, false, 2, "4096", "destination-block-size-mismatch", 0},
				{"explicit-zero", "identical", diskimage.ExtStatusCandidate, false, 0, "0", "recorded-at-least-requested", 0},
				{"exact-fit", "identical", diskimage.ExtStatusCandidate, false, 0, "1024", "recorded-at-least-requested", 0},
				{"combined-short", "identical", diskimage.ExtStatusCandidate, false, 2, "4096", "recorded-shortfall", 3072},
				{"one-byte-short", "identical", diskimage.ExtStatusCandidate, false, 2, "1025", "recorded-shortfall", 1},
				{"max-request", "identical", diskimage.ExtStatusCandidate, false, 2, "18446744073709551615", "recorded-shortfall", ^uint64(0) - 1024},
				{"needs-journal", "identical", diskimage.ExtStatusCandidate, true, 2, "1024", "recorded-at-least-requested", 0},
				{"beyond-array", "identical", diskimage.ExtStatusDamaged, true, 2, "1", "unobserved", 0},
				{"absent", "identical", diskimage.ExtStatusNotFound, true, 2, "0", "unobserved", 0},
				{"last-byte-differs", "different", "", false, 2, "1", "unobserved", 0},
				{"expected-data-matches", "identical", diskimage.ExtStatusCandidate, false, 0, "1024", "recorded-at-least-requested", 0},
				{"expected-data-differs", "expected-data-mismatch", "", false, 2, "1024", "unobserved", 0},
			} {
				t.Run(tc.name, func(t *testing.T) {
					paths := make([]string, 0, 2)
					var firstMemberSHA256 string
					for index, start := range profile.start {
						image := profile.member(uint32(index), uint16(index), 5)
						if index == 1 {
							moveToSecondGPTSlot(image)
							if profile.command == "inspect-md-v1.2-image-set" {
								md := image[12*sector : 12*sector+260]
								binary.LittleEndian.PutUint64(md[128:], 20)
								sealMDV12SuperblockForCommand(md)
							}
						}
						ext := image[start+1024 : start+2048]
						copy(ext, template[3*sector+1024:3*sector+2048])
						switch tc.name {
						case "estimate-inode-short":
							binary.LittleEndian.PutUint32(ext[16:], 2)
						case "needs-journal":
							ext[96] |= 4
						case "beyond-array":
							binary.LittleEndian.PutUint32(ext[4:], uint32(profile.extent/1024+1))
						case "absent":
							clear(ext)
						case "last-byte-differs":
							image[start+profile.extent-1] = byte(index)
						}
						if index == 0 {
							firstMemberSHA256 = fmt.Sprintf("%x", sha256.Sum256(image[start:start+profile.extent]))
						}
						path := filepath.Join(t.TempDir(), "disk.raw")
						if err := os.WriteFile(path, image, 0600); err != nil {
							t.Fatal(err)
						}
						paths = append(paths, path)
					}
					var output bytes.Buffer
					args := []string{profile.command, "--compare-raid1-data", "--inspect-ext", "--gpt-partitions", "1,2"}
					if tc.name == "combined-short" {
						share := pinnedRestoreInput(t, "share.json", restoreEstimateWithInodes(1024, 0, 0, 0, 1))
						lun := pinnedRestoreInput(t, "lun.json", combinedLUNEstimate(1024))
						args = append(args, "--combined-restore-space-input", share, "--combined-restore-space-input", lun)
					} else if strings.HasPrefix(tc.name, "estimate-") {
						block, err := strconv.ParseUint(tc.request, 10, 64)
						if err != nil {
							t.Fatal(err)
						}
						path := filepath.Join(t.TempDir(), "estimate.json")
						estimate := restoreEstimateJSON(block)
						if tc.name == "estimate-inode-short" {
							estimate = restoreEstimateWithInodes(block, 1, 1, 0, 3)
						}
						if err := os.WriteFile(path, []byte(estimate), 0600); err != nil {
							t.Fatal(err)
						}
						pin := fmt.Sprintf("%x", sha256.Sum256([]byte(estimate)))
						args = append(args, "--restore-space-estimate", path, "--restore-space-estimate-sha256", pin)
					} else if tc.request != "" {
						args = append(args, "--required-per-filesystem-bytes", tc.request)
					}
					var expectedDataSHA256 string
					switch tc.name {
					case "expected-data-matches", "last-byte-differs":
						expectedDataSHA256 = firstMemberSHA256
					case "expected-data-differs":
						expectedDataSHA256 = strings.Repeat("0", 64)
					}
					if expectedDataSHA256 != "" {
						args = append(args, "--expected-raid1-data-sha256", expectedDataSHA256)
					}
					code, err := run(append(args, paths...), &output)
					var report struct {
						Data raid1DataComparison `json:"raid1_data_comparison"`
					}
					if decodeErr := json.Unmarshal(output.Bytes(), &report); err != nil || decodeErr != nil || code != tc.exit || report.Data.Status != tc.mirror {
						t.Fatalf("code=%d err=%v decoder=%v report=%s", code, err, decodeErr, output.String())
					}
					wantDataSHA256 := firstMemberSHA256
					if tc.mirror == "different" {
						wantDataSHA256 = ""
					}
					if report.Data.DataSHA256 != wantDataSHA256 || report.Data.ExpectedDataSHA256 != expectedDataSHA256 {
						t.Fatalf("shared logical extent or approved digest differs: %s", output.String())
					}
					budget, requested := report.Data.ExtSpaceBudgetReview, report.Data.RequestedPerFilesystemBytes
					if tc.request == "" {
						if budget != nil || requested != nil {
							t.Fatal("an absent byte request changed the report")
						}
					} else {
						if requested == nil || strconv.FormatUint(*requested, 10) != tc.request || budget == nil ||
							budget.Relation != tc.relation || budget.MigrationCapacityQualified {
							t.Fatalf("unexpected byte comparison: %s", output.String())
						}
						if strings.HasPrefix(tc.name, "estimate-") {
							estimate := report.Data.RestoreSpaceEstimate
							if estimate == nil || !estimate.ReportPinVerified || estimate.SourceManifestSHA256 != sourceRestoreDigest || budget.ObservedBlockSizeBytes != 1024 {
								t.Fatalf("missing geometry or estimate binding: %s", output.String())
							}
						}
						if tc.relation == "unobserved" || tc.relation == "destination-block-size-mismatch" {
							if budget.RecordedShortfallBytes != nil || budget.RecordedUnreservedFreeBytes != nil {
								t.Fatal("unobserved space was reported as a number")
							}
						} else if budget.RecordedShortfallBytes == nil || *budget.RecordedShortfallBytes != tc.shortfall ||
							budget.RecordedUnreservedFreeBytes == nil || *budget.RecordedUnreservedFreeBytes != 1024 {
							t.Fatalf("incorrect shortfall or budget added across mirrors: %s", output.String())
						}
					}
					if tc.name == "estimate-inode-short" {
						inode := budget.InodeReview
						if inode == nil || inode.Relation != "recorded-shortfall" || inode.RecordedFreeInodes == nil || *inode.RecordedFreeInodes != 2 ||
							inode.RecordedShortfallInodes == nil || *inode.RecordedShortfallInodes != 1 {
							t.Fatalf("inode count or shortfall differed across matched mirrors: %s", output.String())
						}
					}
					if tc.ext == "" {
						if report.Data.ExtSuperblock != nil || report.Data.ExtReviewRequired != nil {
							t.Fatal("divergent mirror exposed a filesystem observation")
						}
						return
					}
					fs := report.Data.ExtSuperblock
					if fs == nil || fs.Status != tc.ext || fs.PartitionFirstLBA != 0 || fs.PartitionBytes != uint64(profile.extent) ||
						report.Data.ExtReviewRequired == nil || *report.Data.ExtReviewRequired != tc.wantReview || strings.Contains(output.String(), "EXT4_PRIVATE_LABEL") {
						t.Fatalf("unexpected ext projection: %s", output.String())
					}
					if tc.name == "observed" && (fs.SpaceCounters == nil || fs.SpaceCounters.UnreservedFreeBytes != 1024 || fs.SpaceCounters.MigrationCapacityQualified) {
						t.Fatalf("unexpected ext space counters: %+v", fs.SpaceCounters)
					}
				})
			}
		})
	}
}

func TestRAID1ByteRequestRejectsInvalidFlagsBeforeOpeningImages(t *testing.T) {
	for _, command := range []string{"inspect-md-v1.0-component-set", "inspect-md-v1.2-image-set"} {
		for _, tc := range []struct {
			flags []string
			want  string
		}{
			{[]string{"--restore-space-estimate", "unread-estimate.json"}, "--restore-space-estimate requires --inspect-ext"},
			{[]string{"--required-per-filesystem-bytes", "0"}, "requires --inspect-ext"},
			{[]string{"--inspect-ext", "--required-per-filesystem-bytes", "01"}, "invalid or repeated byte request"},
			{[]string{"--inspect-ext", "--required-per-filesystem-bytes", "0", "--required-per-filesystem-bytes", "1"}, "invalid or repeated byte request"},
			{[]string{"--expected-raid1-data-sha256", strings.Repeat("A", 64)}, "invalid or repeated RAID1 data SHA-256"},
			{[]string{"--expected-raid1-data-sha256", strings.Repeat("a", 64), "--expected-raid1-data-sha256", strings.Repeat("b", 64)}, "invalid or repeated RAID1 data SHA-256"},
		} {
			args := append([]string{command, "--compare-raid1-data", "--gpt-partitions", "1,2"}, tc.flags...)
			var output bytes.Buffer
			code, err := run(append(args, "first-nonexistent.img", "second-nonexistent.img"), &output)
			if code != 1 || err == nil || !strings.Contains(err.Error(), tc.want) || output.Len() != 0 {
				t.Fatalf("args=%q code=%d error=%v output=%s", args, code, err, output.String())
			}
		}
	}
}
