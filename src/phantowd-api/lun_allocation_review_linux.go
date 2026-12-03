// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"io"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/backingpin"
	"golang.org/x/sys/unix"
)

func writeLUNAllocationReview(ctx context.Context, output io.Writer) error {
	file, err := takeStartupFile(0, unix.S_IFREG)
	if err != nil {
		return err
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	info, statErr := file.Stat()
	if err != nil || flags&(unix.O_ACCMODE|unix.O_PATH) != unix.O_RDONLY ||
		statErr != nil || info.Size() <= 0 {
		return errors.Join(errStartupFile, file.Close())
	}
	if err := errors.Join(backingpin.CheckPreallocatedExtents(ctx, file, uint64(info.Size())), file.Close()); err != nil {
		return err
	}
	_, err = io.WriteString(output, "PHANTOWD_RC0_LUN_EXTENTS_VERIFIED\n")
	return err
}
