// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/json"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

type thermalFixtureFS struct{ fstest.MapFS }

func (sys thermalFixtureFS) pinZone(name string) (thermalZone, error) {
	zone, err := fs.Sub(sys.MapFS, name)
	return thermalFixtureZone{zone}, err
}

type thermalFixtureZone struct{ fs.FS }

func (thermalFixtureZone) Close() error          { return nil }
func (thermalFixtureZone) stillRegistered() bool { return true }

func TestEX4SoCTemperature(t *testing.T) {
	const primary = ex4ThermalDirectory + "/thermal_zone1"
	const other = ex4ThermalDirectory + "/thermal_zone11"
	for _, tc := range []struct {
		name   string
		change func(fstest.MapFS)
		status socTemperatureStatus
	}{
		{"matching board and driver", func(fstest.MapFS) {}, socTempObserved},
		{"other board", func(sys fstest.MapFS) { sys[ex4DeviceTree].Data = []byte("arm,versatile-pb\x00") }, socTempNotApplicable},
		{"missing device tree", func(sys fstest.MapFS) { delete(sys, ex4DeviceTree) }, socTempUnavailable},
		{"empty compatible list", func(sys fstest.MapFS) { sys[ex4DeviceTree].Data = []byte{0} }, socTempUnavailable},
		{"unterminated device tree", func(sys fstest.MapFS) {
			sys[ex4DeviceTree].Data = []byte("wd,my-cloud-ex4\x00marvell,kirkwood-88f6282")
		}, socTempUnavailable},
		{"same board with unknown SoC", func(sys fstest.MapFS) {
			sys[ex4DeviceTree].Data = []byte("wd,my-cloud-ex4\x00marvell,kirkwood\x00")
		}, socTempUnavailable},
		{"unrelated sensor open", func(sys fstest.MapFS) {
			sys[other+"/type"] = &fstest.MapFile{Data: []byte("unrelated_sensor\n")}
			sys[other+"/temp"] = &fstest.MapFile{Data: []byte("100000\n")}
		}, socTempObserved},
		{"duplicate driver", func(sys fstest.MapFS) { sys[other+"/type"] = sys[primary+"/type"] }, socTempAmbiguous},
		{"unreadable competing type", func(sys fstest.MapFS) { sys[other+"/temp"] = sys[primary+"/temp"] }, socTempUnavailable},
		{"missing reading", func(sys fstest.MapFS) { delete(sys, primary+"/temp") }, socTempUnavailable},
		{"empty reading", func(sys fstest.MapFS) { sys[primary+"/temp"].Data = nil }, socTempInvalid},
		{"truncated reading", func(sys fstest.MapFS) { sys[primary+"/temp"].Data = []byte("475") }, socTempInvalid},
		{"extra tokens", func(sys fstest.MapFS) { sys[primary+"/temp"].Data = []byte("47500\n2\n") }, socTempInvalid},
		{"overflow", func(sys fstest.MapFS) { sys[primary+"/temp"].Data = []byte("2147483648\n") }, socTempInvalid},
		{"unbounded attribute", func(sys fstest.MapFS) { sys[primary+"/temp"].Data = []byte(strings.Repeat("5", 129)) }, socTempUnavailable},
		{"nonregular reading", func(sys fstest.MapFS) { sys[primary+"/temp"].Mode = fs.ModeNamedPipe }, socTempUnavailable},
		{"overflowed zone census", func(sys fstest.MapFS) {
			for i := 100; i < 100+maxThermalZoneEntries; i++ {
				sys[ex4ThermalDirectory+"/thermal_zone"+strconv.Itoa(i)+"/type"] = &fstest.MapFile{Data: []byte("unrelated\n")}
			}
		}, socTempUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := fstest.MapFS{
				ex4DeviceTree:     {Data: []byte("wd,my-cloud-ex4\x00marvell,kirkwood-88f6282\x00marvell,kirkwood\x00")},
				primary + "/type": {Data: []byte("kirkwood_thermal\n")},
				primary + "/temp": {Data: []byte("47500\n")},
			}
			tc.change(sys)
			reading := observeEX4SoCTemperature(thermalFixtureFS{sys})
			if reading.status != tc.status {
				t.Fatalf("observed %q, want %q", reading.status, tc.status)
			}
			if tc.status == socTempObserved {
				if reading.milliC == nil || *reading.milliC != 47500 {
					t.Fatal("the matched sensor did not report the expected temperature")
				}
			} else if reading.milliC != nil {
				t.Fatalf("unqualified temperature = %d", *reading.milliC)
			}
		})
	}
}

func TestUnavailableSoCTemperatureIsOmitted(t *testing.T) {
	const field = `"soc_temperature_millicelsius"`
	zero := int32(0)
	for _, observation := range []socTemperatureObservation{
		{status: socTempObserved, milliC: &zero}, {status: socTempNotApplicable}, {status: socTempUnavailable},
		{status: socTempInvalid}, {status: socTempAmbiguous},
	} {
		encoded, err := json.Marshal(systemSnapshot{SoCTemperatureStatus: observation.status, SoCTemperatureMilliC: observation.milliC})
		if err != nil || !strings.Contains(string(encoded), `"soc_temperature_status":"`+string(observation.status)+`"`) ||
			strings.Contains(string(encoded), field) != (observation.milliC != nil) {
			t.Fatalf("temperature presence differs from availability: %s (%v)", encoded, err)
		}
	}
}
