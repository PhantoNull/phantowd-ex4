// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/diskimage"
)

func TestInspectMDV10RAID1Data(t *testing.T) {
	dir := t.TempDir()
	paths := []string{filepath.Join(dir, "member-a"), filepath.Join(dir, "member-b")}
	first := syntheticMDV10Component(0, 0, 42)
	const superOffset = 40 * 512
	const metadataLength = 256 + 3*2
	const arrayBytes = 39 * 512
	binary.LittleEndian.PutUint64(first[superOffset+80:], 39)
	sealMDV12SuperblockForCommand(first[superOffset : superOffset+metadataLength])
	first[arrayBytes-1] = 32
	writeMember := func(path string, contents []byte) {
		t.Helper()
		if err := os.WriteFile(path, contents, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeMember(paths[0], first)
	for _, tc := range []struct {
		name   string
		status string
		exit   int
		edit   func([]byte)
	}{
		{"different-slack", "identical", 0, func(image []byte) { image[arrayBytes] = 50 }},
		{"different-final-data-byte", "different", 2, func(image []byte) { image[arrayBytes-1]++ }},
		{"insufficient-component-extent", "unavailable", 2, func(image []byte) {
			binary.LittleEndian.PutUint64(image[superOffset+136:], 38)
		}},
		{"nonzero-feature-map", "unavailable", 2, func(image []byte) { image[superOffset+8] = 1 }},
		{"divergent-events", "unavailable", 2, func(image []byte) { image[superOffset+200] = 43 }},
		{"no-member-identity", "unavailable", 2, func(image []byte) {
			clear(image[superOffset+168 : superOffset+184])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			second := syntheticMDV10Component(1, 1, 42)
			binary.LittleEndian.PutUint64(second[superOffset+80:], 39)
			second[arrayBytes-1] = 32
			tc.edit(second)
			sealMDV12SuperblockForCommand(second[superOffset : superOffset+metadataLength])
			writeMember(paths[1], second)
			var output bytes.Buffer
			// Reversed order exercises role accounting independently of input
			// order and checks that the padding byte never enters the extent.
			code, err := run([]string{"inspect-md-v1.0-component-set", "--compare-raid1-data", paths[1], paths[0]}, &output)
			var report mdV10ComponentSetInspection
			if decodeErr := json.Unmarshal(output.Bytes(), &report); decodeErr != nil || err != nil ||
				code != tc.exit || report.RAID1Data == nil || report.RAID1Data.Status != tc.status ||
				report.WDCompatibility != "unqualified" || report.BlockDeviceOpened || report.MutationsPerformed ||
				report.AssemblyPerformed || report.MountPerformed {
				t.Fatalf("code=%d err=%v decoder=%v report=%s", code, err, decodeErr, output.String())
			}
			if tc.status != "unavailable" && (report.RAID1Data.ExtentBytes != arrayBytes || report.RAID1Data.Members != 2) {
				t.Fatal(report.RAID1Data)
			}
			for index, expected := range [][]byte{first, second} {
				current, err := os.ReadFile(paths[index])
				if err != nil || !bytes.Equal(current, expected) {
					t.Fatalf("member %d differs after read-only inspection: %v", index, err)
				}
			}
		})
	}
}

func TestCompareMDV10RAID1DataRefusesObservedChanges(t *testing.T) {
	var inputs []raid1DataInput
	var components []diskimage.MDV10ImageComponent
	for index := range 2 {
		path := filepath.Join(t.TempDir(), "member")
		image := syntheticMDV10Component(uint32(index), uint16(index), 42)
		if err := os.WriteFile(path, image, 0o600); err != nil {
			t.Fatal(err)
		}
		file, size, err := openRegular(path)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		info, err := file.Stat()
		if err != nil {
			t.Fatal(err)
		}
		report, err := diskimage.InspectMDV10Superblock(file, size, 0, uint64(size/512-1))
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, raid1DataInput{file, info})
		components = append(components, diskimage.MDV10ImageComponent{InputIndex: index + 1, Report: report})
		if index == 1 {
			modified := info.ModTime().Add(-3 * time.Second)
			if err := os.Chtimes(path, modified, modified); err != nil {
				t.Fatal(err)
			}
		}
	}
	comparison, err := diskimage.CompareMDV10ImageSet(components)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := compareMDV10RAID1Data(inputs, components, comparison); err == nil || result != nil {
		t.Fatalf("observed in-place drift accepted: %#v, %v", result, err)
	}
}
