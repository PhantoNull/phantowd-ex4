// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import "syscall"

func stagingFilesystemCanFit(stage string, requiredBytes uint64) (bool, error) {
	var info syscall.Statfs_t
	if err := syscall.Statfs(stage, &info); err != nil {
		return false, err
	}
	blockBytes := int64(info.Frsize)
	if blockBytes == 0 {
		blockBytes = int64(info.Bsize)
	}
	if blockBytes <= 0 {
		return false, syscall.EINVAL
	}
	// Round up the required bytes without multiplying the filesystem counters.
	return requiredBytes == 0 || 1+(requiredBytes-1)/uint64(blockBytes) <= info.Bavail, nil
}
