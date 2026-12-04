// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	t.Run("modified-in-place", func(t *testing.T) {
		assertRAID1ComparisonRefusesChangedInput(t, func(path string, image []byte, info os.FileInfo) error {
			modified := info.ModTime().Add(-3 * time.Second)
			return os.Chtimes(path, modified, modified)
		})
	})
	t.Run("replaced-input-path", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("requires replacing a pathname while its original file is open")
		}
		assertRAID1ComparisonRefusesChangedInput(t, func(path string, image []byte, info os.FileInfo) error {
			if err := os.Rename(path, path+".original"); err != nil {
				return err
			}
			if err := os.WriteFile(path, image, 0o600); err != nil {
				return err
			}
			return os.Chtimes(path, info.ModTime(), info.ModTime())
		})
	})
}

func assertRAID1ComparisonRefusesChangedInput(t *testing.T, change func(string, []byte, os.FileInfo) error) {
	t.Helper()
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
		inputs = append(inputs, raid1DataInput{file: file, initial: info, data: file})
		components = append(components, diskimage.MDV10ImageComponent{InputIndex: index + 1, Report: report})
		if index == 1 {
			if err := change(path, image, info); err != nil {
				t.Fatal(err)
			}
		}
	}
	comparison, err := diskimage.CompareMDV10ImageSet(components)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := compareMDV10RAID1Data(inputs, components, comparison, false, ""); err == nil || result != nil {
		t.Fatalf("observed image change accepted: %#v, %v", result, err)
	}
}

func TestInspectMDV10RAID1DataDirectlyFromGPT(t *testing.T) {
	dir := t.TempDir()
	firstPath := filepath.Join(dir, "first-disk")
	secondPath := filepath.Join(dir, "second-disk")
	first := syntheticGPTImageForMDV10Member(0, 0, 42)
	second := syntheticGPTImageForMDV10Member(1, 1, 42)
	const sector = 512
	const extent = 40 * sector
	const firstStart = 3 * sector
	const secondStart = 4 * sector
	moveToSecondGPTSlot(second)
	first[firstStart+extent-1], second[secondStart+extent-1] = 27, 27
	second[62*sector-1] = 80 // Outside the declared extent, within partition 2.
	write := func(path string, image []byte) {
		t.Helper()
		if err := os.WriteFile(path, image, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(firstPath, first)
	compare := func(status string, wantCode int) {
		t.Helper()
		write(secondPath, second)
		var output bytes.Buffer
		args := []string{"inspect-md-v1.0-component-set", "--compare-raid1-data",
			"--gpt-partitions", "1,2", firstPath, secondPath}
		code, err := run(args, &output)
		var report mdV10ComponentSetInspection
		decodeErr := json.Unmarshal(output.Bytes(), &report)
		if err != nil || decodeErr != nil || code != wantCode ||
			report.RAID1Data == nil || report.RAID1Data.Status != status ||
			report.RAID1Data.ExtentBytes != extent || report.RAID1Data.Members != 2 ||
			report.WDCompatibility != "unqualified" || report.BlockDeviceOpened || report.MutationsPerformed ||
			report.AssemblyPerformed || report.MountPerformed || len(report.Components) != 2 ||
			len(report.Comparison.Arrays) != 1 || len(report.Comparison.Arrays[0].Members) != 2 {
			t.Fatalf("code=%d err=%v decoder=%v report=%s", code, err, decodeErr, output.String())
		}
		for i, start := range []uint64{3, 4} {
			if report.Components[i].PartitionNumber != i+1 || report.Components[i].Report.PartitionFirstLBA != start ||
				report.Comparison.Arrays[0].Members[i].PartitionNumber != i+1 {
				t.Fatalf("partition mapping differs: %s", output.String())
			}
		}
		for i, path := range []string{firstPath, secondPath} {
			current, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(current, [][]byte{first, second}[i]) {
				t.Fatalf("disk %d changed during inspection: %v", i+1, err)
			}
			if strings.Contains(output.String(), path) {
				t.Fatalf("disk %d path was exposed", i+1)
			}
		}
	}
	compare("identical", 0)
	second[secondStart+extent-1]++
	compare("different", 2)

	refuse := func(reason string, args ...string) {
		t.Helper()
		var output bytes.Buffer
		code, err := run(append([]string{"inspect-md-v1.0-component-set"}, args...), &output)
		if code != 1 || err == nil || !strings.Contains(err.Error(), reason) || output.Len() != 0 {
			t.Fatalf("args=%q code=%d err=%v output=%s", args, code, err, output.String())
		}
	}
	refuse("requires --compare-raid1-data", "--gpt-partitions", "1,2", firstPath, secondPath)
	refuse("one partition number per disk image", "--compare-raid1-data", "--gpt-partitions", "1,2,3", firstPath, secondPath)
	refuse("decimal integers from 1 to 128", "--compare-raid1-data", "--gpt-partitions", "0,2", firstPath, secondPath)
	refuse("selected partition 1 is absent", "--compare-raid1-data", "--gpt-partitions", "1,1", firstPath, secondPath)
	refuse("disk image already supplied", "--compare-raid1-data", "--gpt-partitions", "1,1", firstPath, firstPath)
	second[63*sector] ^= 0x01
	write(secondPath, second)
	refuse("both GPT tables must validate", "--compare-raid1-data", "--gpt-partitions", "1,2", firstPath, secondPath)
}

func TestInspectMDV10RAID1DataDirectlyFromDOSPrimary(t *testing.T) {
	const sector = 512
	const extent = 40 * sector
	const firstStart, secondStart = 8, 24
	makeDisk := func(slot, start int, role uint32) []byte {
		component := syntheticMDV10Component(role, uint16(role), 42)
		ext := syntheticGPTImageForCommand()
		copy(component[1024:2048], ext[3*sector+1024:3*sector+2048])
		component[extent-1] = 81
		image := make([]byte, 128*sector)
		image[510], image[511] = 0x55, 0xaa
		entry := image[446+(slot-1)*16:][:16]
		entry[4] = 0xfd
		binary.LittleEndian.PutUint32(entry[8:], uint32(start))
		binary.LittleEndian.PutUint32(entry[12:], uint32(len(component)/sector))
		copy(image[start*sector:], component)
		return image
	}
	first, second := makeDisk(1, firstStart, 0), makeDisk(3, secondStart, 1)
	paths := []string{filepath.Join(t.TempDir(), "disk-a.img"), filepath.Join(t.TempDir(), "disk-b.img")}
	write := func(index int, data []byte) {
		t.Helper()
		if err := os.WriteFile(paths[index], data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(0, first)
	// This byte is in the second partition, beyond the declared RAID extent.
	second[secondStart*sector+extent+8*sector] = 50
	compare := func(status string, wantCode int) {
		t.Helper()
		write(1, second)
		var output bytes.Buffer
		args := append([]string{"inspect-md-v1.0-component-set", "--compare-raid1-data", "--inspect-ext",
			"--required-per-filesystem-bytes", "1024", "--dos-partitions", "1,3"}, paths...)
		code, err := run(args, &output)
		var report mdV10ComponentSetInspection
		decodeErr := json.Unmarshal(output.Bytes(), &report)
		if err != nil || decodeErr != nil || code != wantCode || report.PartitionTable != "dos-primary" ||
			report.RAID1Data == nil || report.RAID1Data.Status != status || report.RAID1Data.ExtentBytes != extent ||
			report.WDCompatibility != "unqualified" || report.BlockDeviceOpened || report.MutationsPerformed ||
			report.AssemblyPerformed || report.MountPerformed || len(report.Components) != 2 || len(report.Comparison.Arrays) != 1 ||
			len(report.Comparison.Arrays[0].Members) != 2 {
			t.Fatalf("code=%d err=%v decode=%v report=%s", code, err, decodeErr, output.String())
		}
		if status == "identical" {
			if report.RAID1Data.ExtSuperblock == nil || report.RAID1Data.ExtSuperblock.Status != diskimage.ExtStatusCandidate ||
				report.RAID1Data.ExtSpaceBudgetReview == nil || report.RAID1Data.ExtSpaceBudgetReview.requiresReview() {
				t.Fatalf("matching mirror did not support the recorded ext space check: %s", output.String())
			}
		} else if report.RAID1Data.ExtSuperblock != nil {
			t.Fatalf("read filesystem evidence from different members: %s", output.String())
		}
		for i, start := range []uint64{firstStart, secondStart} {
			wantSlot := []int{1, 3}[i]
			if report.Components[i].PartitionNumber != wantSlot || report.Components[i].Report.PartitionFirstLBA != start ||
				report.Comparison.Arrays[0].Members[i].PartitionNumber != wantSlot {
				t.Fatalf("partition mapping differs: %s", output.String())
			}
			current, err := os.ReadFile(paths[i])
			if err != nil || !bytes.Equal(current, [][]byte{first, second}[i]) || strings.Contains(output.String(), paths[i]) {
				t.Fatalf("disk %d changed or its path was exposed: %v", i+1, err)
			}
		}
	}
	compare("identical", 0)
	second[secondStart*sector+extent-1]++
	compare("different", 2)
	refuse := func(reason string, args ...string) {
		t.Helper()
		var output bytes.Buffer
		code, err := run(append([]string{"inspect-md-v1.0-component-set", "--compare-raid1-data"}, args...), &output)
		if code != 1 || err == nil || !strings.Contains(err.Error(), reason) || output.Len() != 0 {
			t.Fatalf("args=%q code=%d err=%v output=%s", args, code, err, output.String())
		}
	}
	refuse("decimal integers from 1 to 4", append([]string{"--dos-partitions", "1,5"}, paths...)...)
	refuse("selected partition 2 is absent", append([]string{"--dos-partitions", "1,2"}, paths...)...)
	refuse("one partition number per disk image", append([]string{"--dos-partitions", "1,3,4"}, paths...)...)
	refuse("must be supplied separately", append([]string{"--dos-partitions", "1,3", "--gpt-partitions", "1,3"}, paths...)...)
	refuse("disk image already supplied", "--dos-partitions", "1,1", paths[0], paths[0])
	write(1, syntheticGPTImageForMDV10Member(1, 1, 42))
	refuse("DOS primary table must validate", append([]string{"--dos-partitions", "1,3"}, paths...)...)
	second[446+4] = 0x0f // An extended entry anywhere in the table requires a different inspector.
	write(1, second)
	refuse("DOS primary table must validate", append([]string{"--dos-partitions", "1,3"}, paths...)...)
}

func moveToSecondGPTSlot(image []byte) {
	const sector = 512
	const entryBytes = 128
	copy(image[4*sector:62*sector], image[3*sector:61*sector])
	clear(image[3*sector : 4*sector])
	entries := image[2*sector : 2*sector+2*entryBytes]
	copy(entries[entryBytes:], entries[:entryBytes])
	clear(entries[:entryBytes])
	binary.LittleEndian.PutUint64(entries[entryBytes+32:], 4)
	binary.LittleEndian.PutUint64(entries[entryBytes+40:], 61)
	copy(image[62*sector:], entries)
	for _, offset := range []int{sector, 63 * sector} {
		header := image[offset : offset+92]
		binary.LittleEndian.PutUint32(header[80:84], 2)
		binary.LittleEndian.PutUint32(header[88:92], crc32.ChecksumIEEE(entries))
		clear(header[16:20])
		binary.LittleEndian.PutUint32(header[16:20], crc32.ChecksumIEEE(header))
	}
}
