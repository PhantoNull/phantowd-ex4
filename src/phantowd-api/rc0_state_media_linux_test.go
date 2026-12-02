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
