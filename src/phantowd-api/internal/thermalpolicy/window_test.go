// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"testing"
	"time"
)

func TestAssessmentUsesFullAcquisitionWindows(t *testing.T) {
	profile, snapshot := fixture()
	profile.MaximumSkew = 250 * time.Millisecond
	closeToNow := current - 100*time.Millisecond
	snapshot.Temperatures[Thermistor1] = Reading[int32]{
		Window: windowAt(closeToNow), Value: 39000,
	}
	tests := []struct {
		name    string
		window  *AcquisitionWindow
		value   int32
		want    Issue
		startup Action
	}{
		{"inclusive skew limit", &AcquisitionWindow{current - profile.MaximumSkew, current}, 35000, 0, Ready},
		{"long acquisition with a recent end", &AcquisitionWindow{current - profile.MaximumSkew - 1, current}, 35000, ObservationsSeparated, Hold},
		{"inclusive age limit", &AcquisitionWindow{current - profile.MaximumAge, current}, 35000, ObservationsSeparated, Hold},
		{"stale start with a recent end", &AcquisitionWindow{current - profile.MaximumAge - 1, current}, 80000, TemperatureUnavailable, Hold},
		{"end after evaluation", &AcquisitionWindow{closeToNow, current + 1}, 35000, TemperatureUnavailable, Hold},
		{"reversed window", &AcquisitionWindow{current, closeToNow}, 35000, TemperatureUnavailable, Hold},
		{"negative start", &AcquisitionWindow{-1, current}, 35000, TemperatureUnavailable, Hold},
		{"unknown acquisition", nil, 35000, TemperatureUnavailable, Hold},
		{"critical reading despite incoherent windows", &AcquisitionWindow{current - profile.MaximumSkew - 1, current}, 80000,
			ObservationsSeparated | CriticalTemperature, ShutdownRequired},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			snapshot.Temperatures[SoC] = Reading[int32]{Window: test.window, Value: test.value}
			if got, want := Assess(profile, Startup, current, snapshot), (Decision{test.startup, test.want}); got != want {
				t.Errorf("startup got %+v, want %+v", got, want)
			}
			operating := Ready
			if test.want != 0 {
				operating = ShutdownRequired
			}
			if got, want := Assess(profile, Operating, current, snapshot), (Decision{operating, test.want}); got != want {
				t.Errorf("operating got %+v, want %+v", got, want)
			}
		})
	}
}

func TestAssessmentDistinguishesZeroTimeFromUnknownAcquisition(t *testing.T) {
	profile, snapshot := fixture()
	snapshot.Temperatures[SoC] = Reading[int32]{Window: windowAt(0), Value: 35000}
	snapshot.Temperatures[Thermistor1] = Reading[int32]{Window: windowAt(0), Value: 35000}
	snapshot.Fan.Window = windowAt(0)
	snapshot.Controller.Window = windowAt(0)
	if got := Assess(profile, Startup, 0, snapshot); got != (Decision{Ready, 0}) {
		t.Fatalf("explicit boot origin got %+v", got)
	}
	snapshot.Fan.Window = nil
	snapshot.Controller.Window = nil
	if got := Assess(profile, Operating, 0, snapshot); got != (Decision{ShutdownRequired, FanUnavailable | ControllerUnavailable}) {
		t.Fatalf("unknown fan and controller timing got %+v", got)
	}
}
