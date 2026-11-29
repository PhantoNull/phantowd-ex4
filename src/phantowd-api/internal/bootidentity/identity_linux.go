// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package bootidentity

import (
	"errors"
	"io"
	"os"
)

// Read opens the fixed, read-only boot identity published by the running kernel.
func Read() (string, error) {
	file, err := os.Open("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	data, readErr := io.ReadAll(io.LimitReader(file, 38))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return "", err
	}
	if len(data) != 37 || data[36] != '\n' || !Valid(string(data[:36])) {
		return "", errors.New("invalid local kernel boot identity")
	}
	return string(data[:36]), nil
}
