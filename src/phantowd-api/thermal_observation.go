// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
)

const (
	ex4ThermalDirectory   = "devices/virtual/thermal"
	ex4DeviceTree         = "firmware/devicetree/base/compatible"
	maxThermalAttribute   = 128
	maxThermalZoneEntries = 32
)

type socTemperatureStatus string

const (
	socTempObserved      socTemperatureStatus = "observed"
	socTempNotApplicable socTemperatureStatus = "not-applicable"
	socTempUnavailable   socTemperatureStatus = "unavailable"
	socTempInvalid       socTemperatureStatus = "invalid-reading"
	socTempAmbiguous     socTemperatureStatus = "ambiguous-zone"
)

type socTemperatureObservation struct {
	status socTemperatureStatus
	milliC *int32
}

type thermalSource interface {
	fs.FS
	pinZone(path string) (thermalZone, error)
}

type thermalZone interface {
	fs.FS
	io.Closer
	stillRegistered() bool
}

// This reading follows the kernel's millidegree ABI. Thermal policy and
// calibration require independent hardware evidence.
func observeEX4SoCTemperature(sys thermalSource) socTemperatureObservation {
	unavailable := socTemperatureObservation{status: socTempUnavailable}
	compatible, err := readThermalAttribute(sys, ex4DeviceTree)
	if err != nil || len(compatible) < 2 || compatible[0] == 0 || !bytes.HasSuffix(compatible, []byte{0}) ||
		bytes.Contains(compatible, []byte{0, 0}) {
		return unavailable
	}
	if !bytes.HasPrefix(compatible, []byte("wd,my-cloud-ex4\x00")) {
		return socTemperatureObservation{status: socTempNotApplicable}
	}
	if !bytes.HasPrefix(compatible, []byte("wd,my-cloud-ex4\x00marvell,kirkwood-88f6282\x00")) {
		return unavailable
	}
	names, err := thermalZoneNames(sys)
	if err != nil {
		return unavailable
	}
	zones := make([]thermalZone, 0, len(names))
	for _, name := range names {
		zone, err := sys.pinZone(ex4ThermalDirectory + "/" + name)
		if err != nil {
			return unavailable
		}
		defer zone.Close()
		zones = append(zones, zone)
	}
	reading := unavailable
	matches := 0
	for _, zone := range zones {
		selected, sample, err := readEX4ThermalZone(zone)
		if err != nil {
			return unavailable
		}
		if selected {
			matches++
			reading = sample
		}
	}
	current, err := thermalZoneNames(sys)
	if err != nil || !slices.Equal(names, current) {
		return unavailable
	}
	currentCompatible, err := readThermalAttribute(sys, ex4DeviceTree)
	if err != nil || !bytes.Equal(compatible, currentCompatible) {
		return unavailable
	}
	// Recheck the retained zone paths after the census. A replacement can
	// preserve the complete list of names while changing a directory.
	for _, zone := range zones {
		if !zone.stillRegistered() {
			return unavailable
		}
	}
	if matches > 1 {
		return socTemperatureObservation{status: socTempAmbiguous}
	}
	return reading
}

func thermalZoneNames(sys fs.FS) ([]string, error) {
	directory, err := sys.Open(ex4ThermalDirectory)
	if err != nil {
		return nil, err
	}
	defer directory.Close()
	reader, ok := directory.(fs.ReadDirFile)
	if !ok {
		return nil, errors.New("unavailable thermal directory")
	}
	entries, err := reader.ReadDir(maxThermalZoneEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) || len(entries) > maxThermalZoneEntries {
		return nil, errors.New("incomplete thermal zone list")
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() && validThermalZoneName(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	slices.Sort(names)
	return names, nil
}

func readEX4ThermalZone(zone fs.FS) (bool, socTemperatureObservation, error) {
	kind, err := readThermalAttribute(zone, "type")
	if err != nil {
		return false, socTemperatureObservation{}, err
	}
	if string(kind) != "kirkwood_thermal\n" {
		return false, socTemperatureObservation{}, nil
	}
	data, err := readThermalAttribute(zone, "temp")
	if err != nil {
		return true, socTemperatureObservation{status: socTempUnavailable}, nil
	}
	value, complete := strings.CutSuffix(string(data), "\n")
	temperature, err := strconv.ParseInt(value, 10, 32)
	if !complete || err != nil || strconv.FormatInt(temperature, 10) != value {
		return true, socTemperatureObservation{status: socTempInvalid}, nil
	}
	result := int32(temperature)
	return true, socTemperatureObservation{status: socTempObserved, milliC: &result}, nil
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
