// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"cmp"
	"math/bits"
	"time"
)

// TachometerCapture counts one polarity of calibrated, evenly spaced edges
// over a fixed gate. Continuous requires an independently verified counter
// with no gaps, wrap, reset or lost edges. It does not mean the rotor moved.
type TachometerCapture struct {
	Start, End *AcquisitionWindow
	LastPulse  *AcquisitionWindow // required exactly when Pulses is positive
	Pulses     uint32
	Continuous bool
}

// compareRate compares average RPM with a limit without division or rounding.
// Both products can exceed 64 bits, including on the ARMv5 target.
func compareRate(pulses uint64, elapsed time.Duration, perRevolution, limit uint32) int {
	hi, lo := bits.Mul64(pulses, uint64(time.Minute))
	wantHi, wantLo := bits.Mul64(uint64(elapsed), uint64(perRevolution)*uint64(limit))
	if hi != wantHi {
		return cmp.Compare(hi, wantHi)
	}
	return cmp.Compare(lo, wantLo)
}

func (p Profile) assessFan(now time.Duration, snapshot Snapshot) (*AcquisitionWindow, Issue) {
	rpm, tach := snapshot.Fan, snapshot.Tachometer
	if p.FanPulsesPerRevolution == 0 {
		if tach != nil || rpm == nil || !rpm.Window.fresh(now, p.MaximumAge) || rpm.Value > p.MaximumFanRPM {
			return nil, FanUnavailable
		}
		if rpm.Value < p.MinimumFanRPM {
			return rpm.Window, FanTooSlow
		}
		return rpm.Window, 0
	}
	if rpm != nil || tach == nil || !tach.Continuous ||
		!tach.Start.fresh(now, p.MaximumAge) || !tach.End.fresh(now, p.MaximumAge) ||
		tach.Start.Latest >= tach.End.Earliest {
		return nil, FanUnavailable
	}

	// Silence is observed only up to the end of the gate. Time after the
	// counter stopped sampling is not evidence that the rotor stopped.
	last := tach.LastPulse
	if tach.Pulses == 0 {
		if last != nil {
			return nil, FanUnavailable
		}
		last = tach.Start
	} else if !last.fresh(now, p.MaximumAge) ||
		last.Earliest < tach.Start.Latest || last.Latest > tach.End.Earliest {
		return nil, FanUnavailable
	}

	// Unknown rotor phase at the two gate boundaries costs up to one pulse.
	// The slowest plausible rate uses the longest gate and vice versa.
	window := &AcquisitionWindow{Earliest: tach.Start.Earliest, Latest: tach.End.Latest}
	shortest := tach.End.Earliest - tach.Start.Latest
	longest := window.Latest - window.Earliest
	upper := uint64(tach.Pulses) + 1
	lower := uint64(max(tach.Pulses, 1) - 1)
	if tach.End.Earliest-last.Latest > p.MaximumFanPulseSilence ||
		compareRate(upper, shortest, p.FanPulsesPerRevolution, p.MinimumFanRPM) < 0 {
		return window, FanTooSlow
	}
	if tach.End.Latest-last.Earliest > p.MaximumFanPulseSilence ||
		compareRate(lower, longest, p.FanPulsesPerRevolution, p.MinimumFanRPM) < 0 ||
		compareRate(upper, shortest, p.FanPulsesPerRevolution, p.MaximumFanRPM) > 0 {
		return nil, FanUnavailable
	}
	return window, 0
}
