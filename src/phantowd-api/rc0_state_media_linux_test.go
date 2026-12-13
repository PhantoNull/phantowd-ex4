// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"golang.org/x/sys/unix"
)

func TestClassifyRC0StateMedia(t *testing.T) {
	baseline := unix.Statfs_t{
		Type: unix.EXT4_SUPER_MAGIC, Bsize: 1024, Blocks: 100, Bfree: 20, Bavail: 10, Files: 50, Ffree: 20,
	}
	for _, test := range []struct {
		name   string
		change func(*unix.Statfs_t)
		want   naspolicyrpc.StateMedia
	}{
		{"available", nil, naspolicyrpc.StateMediaSpaceAvailable},
		{"reserve-only", func(fs *unix.Statfs_t) { fs.Bavail = 0 }, naspolicyrpc.StateMediaNoAvailableBlocks},
		{"no-free-inodes", func(fs *unix.Statfs_t) { fs.Ffree = 0 }, naspolicyrpc.StateMediaNoFreeInodes},
		{"read-only", func(fs *unix.Statfs_t) { fs.Flags = unix.ST_RDONLY; fs.Bavail = 0 }, naspolicyrpc.StateMediaReadOnly},
		{"foreign-filesystem", func(fs *unix.Statfs_t) { fs.Type = unix.TMPFS_MAGIC }, naspolicyrpc.StateMediaUnavailable},
		{"invalid-block-count", func(fs *unix.Statfs_t) { fs.Bavail = fs.Bfree + 1 }, naspolicyrpc.StateMediaUnavailable},
		{"invalid-inode-count", func(fs *unix.Statfs_t) { fs.Ffree = fs.Files + 1 }, naspolicyrpc.StateMediaUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			fs := baseline
			if test.change != nil {
				test.change(&fs)
			}
			if got := classifyRC0StateMedia(fs); got != test.want {
				t.Fatalf("got %s, want %s", got.Label(), test.want.Label())
			}
		})
	}
}

func TestStateMediaUsageUsesAllocationSizeAndAvailableBlocks(t *testing.T) {
	fs := unix.Statfs_t{
		Type: unix.EXT4_SUPER_MAGIC, Bsize: 4096, Frsize: 1024, Blocks: 100, Bfree: 20, Bavail: 10, Files: 50, Ffree: 20,
	}
	status := classifyRC0StateMedia(fs)
	usage := stateMediaUsage(fs, status)
	if usage == nil || usage.AvailableBytes != 10240 || usage.FreeInodes != 20 || !usage.Valid(status) {
		t.Fatal(status, usage)
	}
	size := dataVolumeSize(fs)
	if size == nil || size.TotalBytes != 102400 || size.UsedBytes != 81920 {
		t.Fatalf("volume use must exclude both free user space and free reserve: %+v", size)
	}
	fs.Ffree = 0
	status = classifyRC0StateMedia(fs)
	usage = stateMediaUsage(fs, status)
	if usage == nil || usage.AvailableBytes != 10240 || usage.FreeInodes != 0 || !usage.Valid(status) {
		t.Fatal(status, usage)
	}
	fs.Blocks, fs.Bfree, fs.Bavail = ^uint64(0), ^uint64(0), ^uint64(0)
	if usage := stateMediaUsage(fs, classifyRC0StateMedia(fs)); usage != nil {
		t.Fatal("overflowing allocation observation was accepted", usage)
	}
	if size := dataVolumeSize(fs); size != nil {
		t.Fatal("overflowing volume size was accepted", size)
	}
}
