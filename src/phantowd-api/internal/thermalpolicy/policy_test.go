// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"testing"
	"time"
)

const current = 20 * time.Second

func windowAt(at time.Duration) *AcquisitionWindow {
	return &AcquisitionWindow{Earliest: at, Latest: at}
}

func fixture() (Profile, Snapshot) {
	// Synthetic values used to test edges, unrelated to the EX4 calibration.
	limits := TemperatureLimits{MinimumMilliC: 10000, WarningMilliC: 40000,
		ShutdownMilliC: 60000, MaximumMilliC: 90000}
	profile := Profile{
		Temperatures:  map[TemperatureSource]TemperatureLimits{SoC: limits, Thermistor1: limits},
		MinimumFanRPM: 500, MaximumFanRPM: 4000, MaximumAge: 2 * time.Second,
		MaximumSkew: 2 * time.Second, MaximumWarningDuration: 5 * time.Second,
	}
	snapshot := Snapshot{
		Temperatures: map[TemperatureSource]Reading[int32]{
			SoC:         {Window: windowAt(current), Value: 35000},
			Thermistor1: {Window: windowAt(current - profile.MaximumAge), Value: 39999},
		},
		Fan:        &Reading[uint32]{Window: windowAt(current), Value: profile.MinimumFanRPM},
		Controller: &Reading[bool]{Window: windowAt(current), Value: true},
	}
	return profile, snapshot
}

func TestAssessmentSafetyBoundaries(t *testing.T) {
	tests := []struct {
		name      string
		edit      func(*Profile, *Snapshot)
		issues    Issue
		startup   Action
		operating Action
	}{
		{name: "complete evidence and inclusive age and RPM limits", startup: Ready, operating: Ready},
		{
			name: "fresh warning",
			edit: func(_ *Profile, s *Snapshot) {
				s.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: 40000}
			},
			issues: TemperatureWarning, startup: CoolingRequired, operating: CoolingRequired,
		},
		{
			name: "critical threshold reached",
			edit: func(_ *Profile, s *Snapshot) {
				s.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: 60000}
			},
			issues: CriticalTemperature, startup: ShutdownRequired, operating: ShutdownRequired,
		},
		{
			name:   "required source missing",
			edit:   func(_ *Profile, s *Snapshot) { delete(s.Temperatures, Thermistor1) },
			issues: TemperatureUnavailable, startup: Hold, operating: ShutdownRequired,
		},
		{
			name: "stale critical sensor value cannot establish current heat",
			edit: func(p *Profile, s *Snapshot) {
				s.Temperatures[Thermistor1] = Reading[int32]{Window: windowAt(current - p.MaximumAge - 1), Value: 80000}
			},
			issues: TemperatureUnavailable, startup: Hold, operating: ShutdownRequired,
		},
		{
			name: "sample outside calibrated range",
			edit: func(_ *Profile, s *Snapshot) {
				s.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: 90001}
			},
			issues: TemperatureUnavailable, startup: Hold, operating: ShutdownRequired,
		},
		{
			name:   "future reading",
			edit:   func(_ *Profile, s *Snapshot) { s.Fan.Window = windowAt(current + 1) },
			issues: FanUnavailable, startup: Hold, operating: ShutdownRequired,
		},
		{
			name:   "tachometer exceeds selected range",
			edit:   func(p *Profile, s *Snapshot) { s.Fan.Value = p.MaximumFanRPM + 1 },
			issues: FanUnavailable, startup: Hold, operating: ShutdownRequired,
		},
		{
			name:   "fan stopped",
			edit:   func(_ *Profile, s *Snapshot) { s.Fan.Value = 0 },
			issues: FanTooSlow, startup: ShutdownRequired, operating: ShutdownRequired,
		},
		{
			name:   "controller missing",
			edit:   func(_ *Profile, s *Snapshot) { s.Controller = nil },
			issues: ControllerUnavailable, startup: Hold, operating: ShutdownRequired,
		},
		{
			name:   "controller explicitly reports a fault",
			edit:   func(_ *Profile, s *Snapshot) { s.Controller.Value = false },
			issues: ControllerFault, startup: ShutdownRequired, operating: ShutdownRequired,
		},
		{
			name: "credible hazard takes priority over missing feeds",
			edit: func(_ *Profile, s *Snapshot) {
				s.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: 60000}
				s.Controller = nil
				s.Fan = nil
			},
			issues:  CriticalTemperature | ControllerUnavailable | FanUnavailable,
			startup: ShutdownRequired, operating: ShutdownRequired,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			profile, snapshot := fixture()
			if test.edit != nil {
				test.edit(&profile, &snapshot)
			}
			for phase, action := range map[Phase]Action{Startup: test.startup, Operating: test.operating} {
				want := Decision{Action: action, Issues: test.issues}
				if got := Assess(profile, phase, current, snapshot); got != want {
					t.Fatalf("phase %v got %+v, want %+v", phase, got, want)
				}
			}
		})
	}
}

func TestAssessmentRequiresCoherentFreshReadings(t *testing.T) {
	profile, snapshot := fixture()
	profile.MaximumSkew = 250 * time.Millisecond
	snapshot.Temperatures[Thermistor1] = Reading[int32]{Window: windowAt(current - profile.MaximumSkew), Value: 39999}
	if got := Assess(profile, Startup, current, snapshot); got != (Decision{Ready, 0}) {
		t.Fatalf("inclusive skew limit rejected: %+v", got)
	}
	// Each individual sample remains fresh. Moving a single reading outside
	// the common window must still prevent a readiness decision.
	snapshot.Fan.Window = windowAt(current - profile.MaximumSkew - time.Nanosecond)
	if got := Assess(profile, Startup, current, snapshot); got != (Decision{Hold, ObservationsSeparated}) {
		t.Errorf("startup admitted separate observations: %+v", got)
	}
	if got := Assess(profile, Operating, current, snapshot); got != (Decision{ShutdownRequired, ObservationsSeparated}) {
		t.Errorf("operation admitted separate observations: %+v", got)
	}
	snapshot.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: 60000}
	if got := Assess(profile, Startup, current, snapshot); got != (Decision{ShutdownRequired, ObservationsSeparated | CriticalTemperature}) {
		t.Errorf("decision did not retain both critical temperature and observation spread: %+v", got)
	}
	snapshot.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: 35000}
	snapshot.Fan.Window = windowAt(current)
	snapshot.Controller.Window = windowAt(current - profile.MaximumSkew - time.Nanosecond)
	if got := Assess(profile, Startup, current, snapshot); got != (Decision{Hold, ObservationsSeparated}) {
		t.Errorf("startup ignored the controller observation time: %+v", got)
	}
	snapshot.Controller.Window = windowAt(current)
	snapshot.Temperatures[Thermistor1] = Reading[int32]{Window: windowAt(current - profile.MaximumSkew - time.Nanosecond), Value: 39999}
	if got := Assess(profile, Startup, current, snapshot); got != (Decision{Hold, ObservationsSeparated}) {
		t.Errorf("startup ignored the thermistor observation time: %+v", got)
	}
}

func TestAssessmentRejectsInvalidInput(t *testing.T) {
	for name, edit := range map[string]func(*Profile){
		"unset age":             func(p *Profile) { p.MaximumAge = 0 },
		"unset skew":            func(p *Profile) { p.MaximumSkew = 0 },
		"skew exceeds age":      func(p *Profile) { p.MaximumSkew = p.MaximumAge + 1 },
		"zero tachometer floor": func(p *Profile) { p.MinimumFanRPM = 0 },
		"reversed RPM limits":   func(p *Profile) { p.MaximumFanRPM = p.MinimumFanRPM - 1 },
		"empty roster":          func(p *Profile) { p.Temperatures = nil },
		"unnamed source":        func(p *Profile) { p.Temperatures[0] = p.Temperatures[SoC] },
		"missing limit":         func(p *Profile) { p.Temperatures[SoC] = TemperatureLimits{} },
	} {
		t.Run(name, func(t *testing.T) {
			profile, snapshot := fixture()
			edit(&profile)
			if got := Assess(profile, Startup, current, snapshot); got != (Decision{Hold, InvalidInput}) {
				t.Fatalf("invalid startup profile: %+v", got)
			}
			if got := Assess(profile, Operating, current, snapshot); got != (Decision{ShutdownRequired, InvalidInput}) {
				t.Fatalf("invalid operating profile: %+v", got)
			}
		})
	}
	profile, snapshot := fixture()
	if got := Assess(profile, 0, current, snapshot); got != (Decision{Hold, InvalidInput}) {
		t.Fatalf("unknown phase: %+v", got)
	}
	if got := Assess(profile, Operating, -1, snapshot); got != (Decision{ShutdownRequired, InvalidInput}) {
		t.Fatalf("negative clock time: %+v", got)
	}
}
