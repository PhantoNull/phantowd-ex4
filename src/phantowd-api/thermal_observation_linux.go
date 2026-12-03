// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

type thermalSysFS struct{ root int }

type pinnedThermalZone struct {
	thermalSysFS
	parent thermalSysFS
	path   string
}

func (sys thermalSysFS) Open(name string) (fs.File, error) {
	fd, err := sys.open(name, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (sys thermalSysFS) pinZone(name string) (thermalZone, error) {
	fd, err := sys.open(name, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	return pinnedThermalZone{thermalSysFS: thermalSysFS{root: fd}, parent: sys, path: name}, nil
}

// Keep the original open until its registered path has been rechecked.
func (zone pinnedThermalZone) stillRegistered() bool {
	current, err := zone.parent.open(zone.path, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return false
	}
	defer unix.Close(current)
	var originalStat, currentStat unix.Stat_t
	return unix.Fstat(zone.root, &originalStat) == nil && unix.Fstat(current, &currentStat) == nil &&
		originalStat.Dev == currentStat.Dev && originalStat.Ino == currentStat.Ino
}

func (sys thermalSysFS) Close() error { return unix.Close(sys.root) }

func (sys thermalSysFS) open(name string, flags uint64) (int, error) {
	return unix.Openat2(sys.root, name, &unix.OpenHow{
		Flags:   flags | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
	})
}

func openThermalSysFS() (thermalSysFS, bool) {
	root, err := unix.Open("/sys", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return thermalSysFS{}, false
	}
	var stat unix.Statfs_t
	if unix.Fstatfs(root, &stat) != nil || stat.Type != unix.SYSFS_MAGIC {
		unix.Close(root)
		return thermalSysFS{}, false
	}
	return thermalSysFS{root: root}, true
}

func observeKernelSoCTemperature() socTemperatureObservation {
	sys, ok := openThermalSysFS()
	if !ok {
		return socTemperatureObservation{status: socTempUnavailable}
	}
	defer sys.Close()
	return observeEX4SoCTemperature(sys)
}
