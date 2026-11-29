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

func TestEX4SoCTemperature(t *testing.T) {
	const primary = ex4ThermalDirectory + "/thermal_zone1"
	const other = ex4ThermalDirectory + "/thermal_zone11"
	for _, tc := range []struct {
		name    string
		change  func(fstest.MapFS)
		present bool
	}{
		{"matching board and driver", func(fstest.MapFS) {}, true},
		{"other board", func(sys fstest.MapFS) { sys[ex4DeviceTree].Data = []byte("arm,versatile-pb\x00") }, false},
		{"unterminated device tree", func(sys fstest.MapFS) {
			sys[ex4DeviceTree].Data = []byte("wd,my-cloud-ex4\x00marvell,kirkwood-88f6282")
		}, false},
		{"same board with unknown SoC", func(sys fstest.MapFS) { sys[ex4DeviceTree].Data = []byte("wd,my-cloud-ex4\x00marvell,kirkwood\x00") }, false},
		{"unrelated sensor open", func(sys fstest.MapFS) {
			sys[other+"/type"] = &fstest.MapFile{Data: []byte("unrelated_sensor\n")}
			sys[other+"/temp"] = &fstest.MapFile{Data: []byte("100000\n")}
		}, true},
		{"duplicate driver", func(sys fstest.MapFS) { sys[other+"/type"] = sys[primary+"/type"] }, false},
		{"unreadable competing type", func(sys fstest.MapFS) { sys[other+"/temp"] = sys[primary+"/temp"] }, false},
		{"missing reading", func(sys fstest.MapFS) { delete(sys, primary+"/temp") }, false},
		{"extra tokens", func(sys fstest.MapFS) { sys[primary+"/temp"].Data = []byte("47500\n2\n") }, false},
		{"overflow", func(sys fstest.MapFS) { sys[primary+"/temp"].Data = []byte("2147483648\n") }, false},
		{"unbounded attribute", func(sys fstest.MapFS) { sys[primary+"/temp"].Data = []byte(strings.Repeat("5", 129)) }, false},
		{"nonregular reading", func(sys fstest.MapFS) { sys[primary+"/temp"].Mode = fs.ModeNamedPipe }, false},
		{"overflowed zone census", func(sys fstest.MapFS) {
			for i := 100; i < 100+maxThermalZoneEntries; i++ {
				sys[ex4ThermalDirectory+"/thermal_zone"+strconv.Itoa(i)+"/type"] = &fstest.MapFile{Data: []byte("unrelated\n")}
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sys := fstest.MapFS{
				ex4DeviceTree:     {Data: []byte("wd,my-cloud-ex4\x00marvell,kirkwood-88f6282\x00marvell,kirkwood\x00")},
				primary + "/type": {Data: []byte("kirkwood_thermal\n")},
				primary + "/temp": {Data: []byte("47500\n")},
			}
			tc.change(sys)
			reading := observeEX4SoCTemperature(sys)
			if tc.present {
				if reading == nil || *reading != 47500 {
					t.Fatalf("qualified temperature = %v", reading)
				}
			} else if reading != nil {
				t.Fatalf("unqualified temperature = %d", *reading)
			}
		})
	}
}

func TestUnavailableSoCTemperatureIsOmitted(t *testing.T) {
	const field = `"soc_temperature_millicelsius"`
	zero := int32(0)
	for _, sample := range []*int32{nil, &zero} {
		encoded, err := json.Marshal(systemSnapshot{SoCTemperatureMilliC: sample})
		if err != nil || strings.Contains(string(encoded), field) != (sample != nil) {
			t.Fatalf("temperature presence differs from availability: %s (%v)", encoded, err)
		}
	}
}
