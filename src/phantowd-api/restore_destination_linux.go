// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"io"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/mountguard"
	"golang.org/x/sys/unix"
)

func writeRestoreDestinationReview(output io.Writer, uuid string) error {
	file, err := takeStartupFile(0, unix.S_IFDIR)
	if err != nil {
		return err
	}
	if err := errors.Join(mountguard.VerifyExtRootUUID(int(file.Fd()), uuid), file.Close()); err != nil {
		return err
	}
	_, err = io.WriteString(output, "PHANTOWD_RC0_RESTORE_DESTINATION_VERIFIED\n")
	return err
}
