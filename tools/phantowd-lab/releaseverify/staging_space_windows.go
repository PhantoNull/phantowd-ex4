// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"path/filepath"
	"syscall"
	"unsafe"
)

var getDiskFreeSpaceEx = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW")

func stagingFilesystemCanFit(stage string, requiredBytes uint64) (bool, error) {
	absolute, err := filepath.Abs(stage)
	if err != nil {
		return false, err
	}
	// A trailing separator also satisfies the API's UNC directory form.
	name, err := syscall.UTF16PtrFromString(absolute + string(filepath.Separator))
	if err != nil {
		return false, err
	}
	var available uint64
	ok, _, callErr := getDiskFreeSpaceEx.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&available)), 0, 0)
	if ok == 0 {
		return false, callErr
	}
	return requiredBytes <= available, nil
}
