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
)

func TestInspectMDV12RAID1DataWithDifferentMemberOffsets(t *testing.T) {
	const sector, extent = 512, 32 * 512
	const firstData, secondData = (3 + 16) * sector, (4 + 20) * sector
	const secondSuperblock = (4 + 8) * sector
	dir := t.TempDir()
	firstPath, secondPath := filepath.Join(dir, "first-disk"), filepath.Join(dir, "second-disk")
	first := syntheticGPTImageForMDV12Member(0, 0, 5)
	first[firstData], first[firstData+extent-1] = 17, 77
	if err := os.WriteFile(firstPath, first, 0600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, status string
		code         int
		edit         func([]byte, []byte)
	}{
		{"reserved-gap-and-unused-tail", "identical", 0, func(disk, _ []byte) {
			disk[secondData-1], disk[secondData+extent] = 19, 20
		}},
		{"last-declared-byte", "different", 2, func(disk, _ []byte) { disk[secondData+extent-1]++ }},
		{"short-member-extent", "unavailable", 2, func(_, sb []byte) { binary.LittleEndian.PutUint64(sb[136:], 31) }},
		{"offset-inside-superblock", "unavailable", 2, func(_, sb []byte) { binary.LittleEndian.PutUint64(sb[128:], 8) }},
		{"different-event-counter", "unavailable", 2, func(_, sb []byte) { binary.LittleEndian.PutUint64(sb[200:], 6) }},
		{"nonzero-feature-map", "unavailable", 2, func(_, sb []byte) { sb[8] = 1 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			second := syntheticGPTImageForMDV12Member(1, 1, 5)
			moveToSecondGPTSlot(second)
			sb := second[secondSuperblock : secondSuperblock+260]
			binary.LittleEndian.PutUint64(sb[128:], 20)
			second[secondData], second[secondData+extent-1] = 17, 77
			test.edit(second, sb)
			sealMDV12SuperblockForCommand(sb)
			if err := os.WriteFile(secondPath, second, 0600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			code, err := run([]string{"inspect-md-v1.2-image-set", "--compare-raid1-data", "--gpt-partitions", "2,1", secondPath, firstPath}, &output)
			var report storageImageSetReport
			if decodeErr := json.Unmarshal(output.Bytes(), &report); err != nil || decodeErr != nil || code != test.code ||
				report.Format != "phantowd-md-v1.2-raid1-data-inspection" || report.RAID1Data == nil || report.RAID1Data.Status != test.status ||
				report.WDCompatibility != "unqualified" || report.BlockDeviceOpened || report.MutationsPerformed || report.AssemblyPerformed || report.MountPerformed {
				t.Fatalf("code=%d err=%v decoder=%v report=%s", code, err, decodeErr, output.String())
			}
			if test.status != "unavailable" && (report.RAID1Data.ExtentBytes != extent || report.RAID1Data.Members != 2) {
				t.Fatal(report.RAID1Data)
			}
			if len(report.Inputs) != 2 || report.Inputs[0].PartitionNumber != 2 || report.Inputs[1].PartitionNumber != 1 {
				t.Fatalf("wrong selected partition order: %s", output.String())
			}
			for index, path := range []string{firstPath, secondPath} {
				observed, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(observed, [][]byte{first, second}[index]) || strings.Contains(output.String(), path) {
					t.Fatalf("input %d changed or its path was returned: %v", index+1, err)
				}
			}
		})
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v1.2-image-set", "--compare-raid1-data", "--gpt-partitions", "1,1", firstPath, firstPath}, &output)
	if err == nil || !strings.Contains(err.Error(), "disk image already supplied") || code != 1 || output.Len() != 0 {
		t.Fatalf("duplicate disk accepted: %d %v %s", code, err, output.String())
	}
}
