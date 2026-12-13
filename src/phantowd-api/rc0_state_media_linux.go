// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"math"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"golang.org/x/sys/unix"
)

func observeRC0StateMedia(ctx context.Context, state *os.File) naspolicyrpc.StateMedia {
	status, _ := observeRC0StateMediaUsage(ctx, state)
	return status
}

func observeRC0StateMediaUsage(ctx context.Context, state *os.File) (naspolicyrpc.StateMedia, *naspolicyrpc.StateMediaUsage) {
	fs, status := observeRC0StateMediaStats(ctx, state)
	return status, stateMediaUsage(fs, status)
}

func observeRC0StateMediaStats(ctx context.Context, state *os.File) (unix.Statfs_t, naspolicyrpc.StateMedia) {
	var fs unix.Statfs_t
	if ctx.Err() != nil || unix.Fstatfs(int(state.Fd()), &fs) != nil || ctx.Err() != nil {
		return unix.Statfs_t{}, naspolicyrpc.StateMediaUnavailable
	}
	return fs, classifyRC0StateMedia(fs)
}

func stateMediaBlockSize(fs unix.Statfs_t) uint64 {
	size := fs.Frsize
	if size == 0 {
		size = fs.Bsize
	}
	if size <= 0 {
		return 0
	}
	return uint64(size)
}

func stateMediaUsage(fs unix.Statfs_t, status naspolicyrpc.StateMedia) *naspolicyrpc.StateMediaUsage {
	size := stateMediaBlockSize(fs)
	if status == naspolicyrpc.StateMediaUnavailable || size == 0 || fs.Bavail > math.MaxUint64/size {
		return nil
	}
	return &naspolicyrpc.StateMediaUsage{AvailableBytes: fs.Bavail * size, FreeInodes: fs.Ffree}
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
