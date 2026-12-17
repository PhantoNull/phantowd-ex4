// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import "golang.org/x/sys/unix"

func observeKernelClock() clockSynchronizationStatus {
	return queryClockSynchronization(unix.Adjtimex)
}

func queryClockSynchronization(query func(*unix.Timex) (int, error)) clockSynchronizationStatus {
	// Zero modes queries the kernel's current state without adjusting the clock.
	var timing unix.Timex
	state, err := query(&timing)
	if err != nil {
		return clockUnavailable
	}
	if state == unix.TIME_ERROR || timing.Status&(unix.STA_UNSYNC|unix.STA_CLOCKERR) != 0 {
		return clockUnsynchronized
	}
	switch state {
	case unix.TIME_OK:
		return clockSynchronized
	case unix.TIME_INS, unix.TIME_DEL, unix.TIME_OOP, unix.TIME_WAIT:
		return clockLeapAdjustment
	default:
		return clockUnavailable
	}
}
