// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package thermalpolicy assesses already-qualified cooling observations.
// Its decisions carry no authority to run hardware or system commands.
package thermalpolicy

import "time"

type Phase uint8

const (
	Startup Phase = iota + 1
	Operating
)

type TemperatureSource uint8

const (
	SoC TemperatureSource = iota + 1
	Thermistor1
	Thermistor2
)

type TemperatureLimits struct {
	MinimumMilliC  int32
	WarningMilliC  int32
	ShutdownMilliC int32
	MaximumMilliC  int32
}

// Profile selects the required sensors and specifies their calibrated ranges,
// decision thresholds, the tachometer range, and timing limits. All values
// come from separate qualification. Assessment supplies no defaults.
type Profile struct {
	Temperatures  map[TemperatureSource]TemperatureLimits
	MinimumFanRPM uint32
	MaximumFanRPM uint32
	// A positive calibration requires a continuous tachometer capture.
	// Zero retains the existing independently calibrated RPM input.
	FanPulsesPerRevolution uint32
	MaximumFanPulseSilence time.Duration // measured within the continuous capture only
	MaximumAge             time.Duration // maximum age from the earliest possible acquisition
	MaximumSkew            time.Duration // maximum span across all usable acquisition windows
	// MaximumWarningDuration bounds the time allowed for confirmed cooling
	// recovery in the operating phase. Supervisor requires a positive value.
	MaximumWarningDuration time.Duration
}

// AcquisitionWindow bounds the possible acquisition time on the caller's
// monotonic clock for the current boot, including known timing uncertainty.
type AcquisitionWindow struct {
	Earliest time.Duration
	Latest   time.Duration
}

type Reading[T any] struct {
	Window *AcquisitionWindow // nil when the acquisition time is unknown
	Value  T
}

// Snapshot contains trusted observations from the same boot and the current
// admitted hardware sources. Omit a reading if its source or calibration is
// uncertain. The controller value reports whether the controller is healthy.
type Snapshot struct {
	Temperatures map[TemperatureSource]Reading[int32]
	Fan          *Reading[uint32]
	Tachometer   *TachometerCapture
	Controller   *Reading[bool]
}

type Action uint8

const (
	Hold Action = iota
	Ready
	CoolingRequired
	ShutdownRequired
)

type Issue uint16

const (
	InvalidInput Issue = 1 << iota
	TemperatureUnavailable
	ControllerUnavailable
	FanUnavailable
	TemperatureWarning
	CriticalTemperature
	ControllerFault
	FanTooSlow
	ObservationsSeparated
	SupervisionInterrupted
	CoolingRecoveryExpired
	ObservationDeadlineExpired
)

type Decision struct {
	Action Action
	Issues Issue
}

// Assess evaluates one snapshot. Ready expresses complete, acceptable
// evidence at now. The caller owns device and clock provenance, runtime
// lifecycle and any handling of previous decisions.
func Assess(profile Profile, phase Phase, now time.Duration, snapshot Snapshot) Decision {
	decision, _ := assessSnapshot(profile, phase, now, snapshot)
	return decision
}

func assessSnapshot(profile Profile, phase Phase, now time.Duration, snapshot Snapshot) (Decision, time.Duration) {
	if (phase != Startup && phase != Operating) || now < 0 || !profile.valid() {
		return decide(phase, InvalidInput), 0
	}
	var issues Issue
	oldest, newest := now, time.Duration(0)
	note := func(window *AcquisitionWindow) {
		oldest = min(oldest, window.Earliest)
		newest = max(newest, window.Latest)
	}
	for source, limits := range profile.Temperatures {
		reading, present := snapshot.Temperatures[source]
		if !present || !reading.Window.fresh(now, profile.MaximumAge) ||
			reading.Value < limits.MinimumMilliC || reading.Value > limits.MaximumMilliC {
			issues |= TemperatureUnavailable
			continue
		}
		note(reading.Window)
		switch {
		case reading.Value >= limits.ShutdownMilliC:
			issues |= CriticalTemperature
		case reading.Value >= limits.WarningMilliC:
			issues |= TemperatureWarning
		}
	}
	fanWindow, fanIssue := profile.assessFan(now, snapshot)
	issues |= fanIssue
	if fanWindow != nil {
		note(fanWindow)
	}
	if controller := snapshot.Controller; controller == nil || !controller.Window.fresh(now, profile.MaximumAge) {
		issues |= ControllerUnavailable
	} else {
		note(controller.Window)
		if !controller.Value {
			issues |= ControllerFault
		}
	}
	if newest-oldest > profile.MaximumSkew {
		issues |= ObservationsSeparated
	}
	return decide(phase, issues), oldest
}

func (window *AcquisitionWindow) fresh(now, maximumAge time.Duration) bool {
	return window != nil && window.Earliest >= 0 && window.Earliest <= window.Latest &&
		window.Latest <= now && now-window.Earliest <= maximumAge
}

func (p Profile) valid() bool {
	if p.MaximumAge <= 0 || p.MaximumSkew <= 0 || p.MaximumSkew > p.MaximumAge ||
		(p.FanPulsesPerRevolution == 0) != (p.MaximumFanPulseSilence == 0) ||
		p.MaximumFanPulseSilence < 0 || p.MaximumFanPulseSilence > p.MaximumAge ||
		p.MinimumFanRPM == 0 || p.MinimumFanRPM > p.MaximumFanRPM ||
		len(p.Temperatures) == 0 || len(p.Temperatures) > int(Thermistor2) {
		return false
	}
	for source, limits := range p.Temperatures {
		if source < SoC || source > Thermistor2 || limits.MinimumMilliC > limits.WarningMilliC ||
			limits.WarningMilliC >= limits.ShutdownMilliC || limits.ShutdownMilliC > limits.MaximumMilliC {
			return false
		}
	}
	return true
}

func decide(phase Phase, issues Issue) Decision {
	const shutdownEvidence = CriticalTemperature | ControllerFault | FanTooSlow | CoolingRecoveryExpired | ObservationDeadlineExpired
	const missingEvidence = InvalidInput | TemperatureUnavailable | ControllerUnavailable | FanUnavailable | ObservationsSeparated
	var action Action
	switch {
	case issues&shutdownEvidence != 0:
		action = ShutdownRequired
	case issues&missingEvidence != 0:
		if phase == Operating {
			action = ShutdownRequired
		}
	case issues&TemperatureWarning != 0:
		action = CoolingRequired
	default:
		action = Ready
	}
	return Decision{Action: action, Issues: issues}
}
