// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import "syscall"

func stagingFilesystemCanFit(stage string, sizes []uint64, directories uint64) (bool, error) {
	var info syscall.Statfs_t
	if err := syscall.Statfs(stage, &info); err != nil {
		return false, err
	}
	blockBytes := int64(info.Frsize)
	if blockBytes == 0 {
		blockBytes = int64(info.Bsize)
	}
	if blockBytes <= 0 || info.Files != 0 && info.Ffree > info.Files {
		return false, syscall.EINVAL
	}
	if info.Files != 0 && uint64(len(sizes))+directories > info.Ffree {
		return false, nil
	}
	return stagingPayloadsFitBlocks(sizes, uint64(blockBytes), info.Bavail), nil
}
