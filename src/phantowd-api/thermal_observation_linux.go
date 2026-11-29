// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

type thermalSysFS struct{ root int }

func (sys thermalSysFS) Open(name string) (fs.File, error) {
	fd, err := sys.open(name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

// Pin each zone while reading both attributes so a reused zone number cannot
// supply a temperature from a different device.
func (sys thermalSysFS) Sub(name string) (fs.FS, error) {
	fd, err := sys.open(name, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	return thermalSysFS{root: fd}, nil
}

func (sys thermalSysFS) Close() error { return unix.Close(sys.root) }

func (sys thermalSysFS) open(name string, flags uint64) (int, error) {
	return unix.Openat2(sys.root, name, &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
}

func observeKernelSoCTemperature() socTemperatureObservation {
	root, err := unix.Open("/sys", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return socTemperatureObservation{status: socTempUnavailable}
	}
	defer unix.Close(root)
	var stat unix.Statfs_t
	if unix.Fstatfs(root, &stat) != nil || stat.Type != unix.SYSFS_MAGIC {
		return socTemperatureObservation{status: socTempUnavailable}
	}
	return observeEX4SoCTemperature(thermalSysFS{root: root})
}
