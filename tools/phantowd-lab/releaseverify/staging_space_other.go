// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build !darwin && !linux && !windows

package releaseverify

func stagingFilesystemCanFit(string, []uint64, uint64) (bool, error) {
	// Hosts outside the staging space check retain the bounded write path.
	return true, nil
}
