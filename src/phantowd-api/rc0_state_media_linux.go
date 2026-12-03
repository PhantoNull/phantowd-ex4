// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"golang.org/x/sys/unix"
)

func observeRC0StateMedia(ctx context.Context, state *os.File) naspolicyrpc.StateMedia {
	var fs unix.Statfs_t
	if ctx.Err() != nil || unix.Fstatfs(int(state.Fd()), &fs) != nil || ctx.Err() != nil {
		return naspolicyrpc.StateMediaUnavailable
	}
	return classifyRC0StateMedia(fs)
}

func classifyRC0StateMedia(fs unix.Statfs_t) naspolicyrpc.StateMedia {
	switch {
	case fs.Type != unix.EXT4_SUPER_MAGIC || fs.Bsize <= 0 ||
		fs.Blocks == 0 || fs.Bfree > fs.Blocks || fs.Bavail > fs.Bfree ||
		fs.Files == 0 || fs.Ffree > fs.Files:
		return naspolicyrpc.StateMediaUnavailable
	case fs.Flags&unix.ST_RDONLY != 0:
		return naspolicyrpc.StateMediaReadOnly
	case fs.Ffree == 0:
		return naspolicyrpc.StateMediaNoFreeInodes
	case fs.Bavail == 0:
		return naspolicyrpc.StateMediaNoAvailableBlocks
	default:
		return naspolicyrpc.StateMediaSpaceAvailable
	}
}
