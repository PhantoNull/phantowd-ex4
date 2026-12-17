// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package bootidentity

import (
	"errors"
	"io"
	"math"
	"os"
	"time"

	"golang.org/x/sys/unix"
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

// ReadWithElapsed reads the kernel boot ID and elapsed boot time, including
// suspension. Wall-clock changes cannot extend a trial.
func ReadWithElapsed() (string, time.Duration, error) {
	id, err := Read()
	if err != nil {
		return "", 0, err
	}
	var elapsed unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &elapsed); err != nil {
		return "", 0, err
	}
	sec, nsec := int64(elapsed.Sec), int64(elapsed.Nsec)
	if sec < 0 || nsec < 0 || nsec >= int64(time.Second) || sec > (math.MaxInt64-nsec)/int64(time.Second) {
		return "", 0, errors.New("invalid elapsed boot time")
	}
	return id, time.Duration(sec)*time.Second + time.Duration(nsec), nil
}
