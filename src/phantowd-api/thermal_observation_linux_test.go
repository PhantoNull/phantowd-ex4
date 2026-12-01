// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

type changingThermalSource struct {
	thermalSysFS
	change     func()
	beforeOpen func(name string)
}

func (sys changingThermalSource) Open(name string) (fs.File, error) {
	if sys.beforeOpen != nil {
		sys.beforeOpen(name)
	}
	return sys.thermalSysFS.Open(name)
}

func (sys changingThermalSource) pinZone(path string) (thermalZone, error) {
	zone, err := sys.thermalSysFS.pinZone(path)
	if err != nil {
		return nil, err
	}
	return changingThermalZone{zone, sys.change}, nil
}

type changingThermalZone struct {
	thermalZone
	change func()
}

func (zone changingThermalZone) Open(name string) (fs.File, error) {
	file, err := zone.thermalZone.Open(name)
	if err == nil && name == "temp" {
		zone.change()
	}
	return file, err
}

func TestThermalSourceRevalidation(t *testing.T) {
	const selected = ex4ThermalDirectory + "/thermal_zone2"
	const competitor = ex4ThermalDirectory + "/thermal_zone1"
	for _, trial := range []struct {
		name          string
		remove        string
		add           string
		compatible    string
		atFinalCensus bool
		want          socTemperatureStatus
	}{
		{name: "stable", want: socTempObserved},
		{name: "new competing zone", add: ex4ThermalDirectory + "/thermal_zone3", want: socTempUnavailable},
		{name: "removed selected zone", remove: selected, want: socTempUnavailable},
		{name: "replaced selected number", remove: selected, add: selected, want: socTempUnavailable},
		{name: "replaced competing number", remove: competitor, add: competitor, want: socTempUnavailable},
		{name: "replacement during final census", remove: selected, add: selected, atFinalCensus: true, want: socTempUnavailable},
		{name: "changed board identity", compatible: "arm,versatile-pb\x00", want: socTempUnavailable},
	} {
		t.Run(trial.name, func(t *testing.T) {
			root := t.TempDir()
			write := func(name, data string) {
				t.Helper()
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			write(ex4DeviceTree, "wd,my-cloud-ex4\x00marvell,kirkwood-88f6282\x00")
			write(competitor+"/type", "other_sensor\n")
			write(selected+"/type", "kirkwood_thermal\n")
			write(selected+"/temp", "-733\n")
			fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			changed := false
			change := func() {
				changed = true
				if trial.compatible != "" {
					write(ex4DeviceTree, trial.compatible)
				}
				if trial.remove != "" {
					if err := os.Rename(filepath.Join(root, trial.remove), filepath.Join(root, "retired")); err != nil {
						t.Fatal(err)
					}
				}
				if trial.add != "" {
					write(trial.add+"/type", "kirkwood_thermal\n")
					write(trial.add+"/temp", "80000\n")
				}
			}
			source := changingThermalSource{thermalSysFS: thermalSysFS{root: fd}, change: change}
			if trial.atFinalCensus {
				source.change = func() {}
				censuses := 0
				source.beforeOpen = func(name string) {
					if name == ex4ThermalDirectory {
						censuses++
						if censuses == 2 {
							change()
						}
					}
				}
			}
			got := observeEX4SoCTemperature(source)
			if !changed || got.status != trial.want {
				t.Fatalf("mutation callback ran: %t, observed %q, want %q", changed, got.status, trial.want)
			}
			if got.status == socTempObserved {
				if got.milliC == nil || *got.milliC != -733 {
					t.Fatal("stable source lost its signed temperature")
				}
			} else if got.milliC != nil {
				t.Fatal("unstable source returned a numeric temperature")
			}
		})
	}
}
