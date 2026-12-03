// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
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
			}{
				{"observed", "identical", diskimage.ExtStatusCandidate, false, 0},
				{"needs-journal", "identical", diskimage.ExtStatusCandidate, true, 2},
				{"beyond-array", "identical", diskimage.ExtStatusDamaged, true, 2},
				{"absent", "identical", diskimage.ExtStatusNotFound, true, 2},
				{"last-byte-differs", "different", "", false, 2},
			} {
				t.Run(tc.name, func(t *testing.T) {
					paths := make([]string, 0, 2)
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
						case "needs-journal":
							ext[96] |= 4
						case "beyond-array":
							binary.LittleEndian.PutUint32(ext[4:], uint32(profile.extent/1024+1))
						case "absent":
							clear(ext)
						case "last-byte-differs":
							image[start+profile.extent-1] = byte(index)
						}
						path := filepath.Join(t.TempDir(), "disk.raw")
						if err := os.WriteFile(path, image, 0600); err != nil {
							t.Fatal(err)
						}
						paths = append(paths, path)
					}
					var output bytes.Buffer
					args := append([]string{profile.command, "--compare-raid1-data", "--inspect-ext", "--gpt-partitions", "1,2"}, paths...)
					code, err := run(args, &output)
					var report struct {
						Data raid1DataComparison `json:"raid1_data_comparison"`
					}
					if decodeErr := json.Unmarshal(output.Bytes(), &report); err != nil || decodeErr != nil || code != tc.exit || report.Data.Status != tc.mirror {
						t.Fatalf("code=%d err=%v decoder=%v report=%s", code, err, decodeErr, output.String())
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
