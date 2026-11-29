// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"strconv"
	"strings"
)

const (
	ex4ThermalDirectory   = "devices/virtual/thermal"
	ex4DeviceTree         = "firmware/devicetree/base/compatible"
	maxThermalAttribute   = 128
	maxThermalZoneEntries = 32
)

// This reading follows the kernel's millidegree ABI. Thermal policy and
// calibration require independent hardware evidence.
func observeEX4SoCTemperature(sys fs.FS) *int32 {
	compatible, err := readThermalAttribute(sys, ex4DeviceTree)
	if err != nil || !bytes.HasPrefix(compatible, []byte("wd,my-cloud-ex4\x00marvell,kirkwood-88f6282\x00")) ||
		!bytes.HasSuffix(compatible, []byte{0}) {
		return nil
	}
	directory, err := sys.Open(ex4ThermalDirectory)
	if err != nil {
		return nil
	}
	defer directory.Close()
	reader, ok := directory.(fs.ReadDirFile)
	if !ok {
		return nil
	}
	entries, err := reader.ReadDir(maxThermalZoneEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > maxThermalZoneEntries {
		return nil
	}
	var reading *int32
	found := false
	for _, entry := range entries {
		if !entry.IsDir() || !validThermalZoneName(entry.Name()) {
			continue
		}
		path := ex4ThermalDirectory + "/" + entry.Name()
		matches, sample, err := readEX4ThermalZone(sys, path)
		if err != nil {
			return nil
		}
		if matches {
			if found {
				return nil
			}
			found, reading = true, sample
		}
	}
	return reading
}

func readEX4ThermalZone(sys fs.FS, path string) (bool, *int32, error) {
	zone, err := fs.Sub(sys, path)
	if err != nil {
		return false, nil, err
	}
	if resource, ok := zone.(io.Closer); ok {
		defer resource.Close()
	}
	kind, err := readThermalAttribute(zone, "type")
	if err != nil {
		return false, nil, err
	}
	if string(kind) != "kirkwood_thermal\n" {
		return false, nil, nil
	}
	data, err := readThermalAttribute(zone, "temp")
	if err != nil {
		return true, nil, nil
	}
	value := strings.TrimSuffix(string(data), "\n")
	temperature, err := strconv.ParseInt(value, 10, 32)
	if err != nil || strconv.FormatInt(temperature, 10) != value {
		return true, nil, nil
	}
	result := int32(temperature)
	return true, &result, nil
}

func validThermalZoneName(name string) bool {
	index, ok := strings.CutPrefix(name, "thermal_zone")
	if !ok {
		return false
	}
	id, err := strconv.ParseUint(index, 10, 31)
	return err == nil && strconv.FormatUint(id, 10) == index
}

func readThermalAttribute(sys fs.FS, name string) ([]byte, error) {
	file, err := sys.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("unavailable thermal attribute")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxThermalAttribute+1))
	if err != nil || len(data) > maxThermalAttribute {
		return nil, errors.New("unavailable thermal attribute")
	}
	return data, nil
}
