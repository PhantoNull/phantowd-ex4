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
	MaximumAge    time.Duration // maximum age of any individual observation
	MaximumSkew   time.Duration // maximum spread between usable observations
}

// Reading.At is elapsed time from the caller's monotonic boot-clock origin.
type Reading[T any] struct {
	At    time.Duration
	Value T
}

// Snapshot contains trusted observations from the same boot and the current
// admitted hardware sources. Omit a reading if its source or calibration is
// uncertain. The controller value reports whether the controller is healthy.
type Snapshot struct {
	Temperatures map[TemperatureSource]Reading[int32]
	Fan          *Reading[uint32]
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
)

type Decision struct {
	Action Action
	Issues Issue
}

// Assess evaluates one snapshot. Ready expresses complete, acceptable
// evidence at now. The caller owns device and clock provenance, runtime
// lifecycle and any handling of previous decisions.
func Assess(profile Profile, phase Phase, now time.Duration, snapshot Snapshot) Decision {
	if (phase != Startup && phase != Operating) || now < 0 || !profile.valid() {
		return decide(phase, InvalidInput)
	}
	var issues Issue
	oldest, newest := now, time.Duration(0)
	note := func(at time.Duration) {
		oldest, newest = min(oldest, at), max(newest, at)
	}
	for source, limits := range profile.Temperatures {
		reading, present := snapshot.Temperatures[source]
		if !present || !fresh(now, reading.At, profile.MaximumAge) ||
			reading.Value < limits.MinimumMilliC || reading.Value > limits.MaximumMilliC {
			issues |= TemperatureUnavailable
			continue
		}
		note(reading.At)
		switch {
		case reading.Value >= limits.ShutdownMilliC:
			issues |= CriticalTemperature
		case reading.Value >= limits.WarningMilliC:
			issues |= TemperatureWarning
		}
	}
	if fan := snapshot.Fan; fan == nil || !fresh(now, fan.At, profile.MaximumAge) || fan.Value > profile.MaximumFanRPM {
		issues |= FanUnavailable
	} else {
		note(fan.At)
		if fan.Value < profile.MinimumFanRPM {
			issues |= FanTooSlow
		}
	}
	if controller := snapshot.Controller; controller == nil || !fresh(now, controller.At, profile.MaximumAge) {
		issues |= ControllerUnavailable
	} else {
		note(controller.At)
		if !controller.Value {
			issues |= ControllerFault
		}
	}
	if newest-oldest > profile.MaximumSkew {
		issues |= ObservationsSeparated
	}
	return decide(phase, issues)
}

func fresh(now, at, maximumAge time.Duration) bool {
	return at >= 0 && at <= now && now-at <= maximumAge
}

func (p Profile) valid() bool {
	if p.MaximumAge <= 0 || p.MaximumSkew <= 0 || p.MaximumSkew > p.MaximumAge ||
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
	const confirmedHazards = CriticalTemperature | ControllerFault | FanTooSlow
	const missingEvidence = InvalidInput | TemperatureUnavailable | ControllerUnavailable | FanUnavailable | ObservationsSeparated
	var action Action
	switch {
	case issues&confirmedHazards != 0:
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
