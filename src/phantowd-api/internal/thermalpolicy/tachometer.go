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
	Start, End     *AcquisitionWindow
	LastPulse      *AcquisitionWindow  // for a positive aggregate count
	Edges          []AcquisitionWindow // an ordered recording instead of LastPulse
	SequenceBefore uint32              // event immediately before a recorded gate
	previous       *AcquisitionWindow  // retained by the supervisor for adjacent gates
	Pulses         uint32
	Continuous     bool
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
	minGap, maxGap, ok := tach.silence()
	if !ok {
		return nil, FanUnavailable
	}

	// Unknown rotor phase at the two gate boundaries costs up to one pulse.
	// The slowest plausible rate uses the longest gate and vice versa.
	window := &AcquisitionWindow{Earliest: tach.Start.Earliest, Latest: tach.End.Latest}
	shortest := tach.End.Earliest - tach.Start.Latest
	longest := window.Latest - window.Earliest
	upper := uint64(tach.Pulses) + 1
	lower := uint64(max(tach.Pulses, 1) - 1)
	if minGap > p.MaximumFanPulseSilence ||
		compareRate(upper, shortest, p.FanPulsesPerRevolution, p.MinimumFanRPM) < 0 {
		return window, FanTooSlow
	}
	if maxGap > p.MaximumFanPulseSilence ||
		compareRate(lower, longest, p.FanPulsesPerRevolution, p.MinimumFanRPM) < 0 ||
		compareRate(upper, shortest, p.FanPulsesPerRevolution, p.MaximumFanRPM) > 0 {
		return nil, FanUnavailable
	}
	return window, 0
}

// silence bounds the longest observed pause. An aggregate can establish
// only terminal silence. A recording covers the interior intervals too.
func (t TachometerCapture) silence() (time.Duration, time.Duration, bool) {
	last := t.Start
	var lower, upper time.Duration
	note := func(edge *AcquisitionWindow) {
		lower = max(lower, edge.Earliest-last.Latest)
		upper = max(upper, edge.Latest-last.Earliest)
		last = edge
	}
	if t.Edges != nil {
		if t.LastPulse != nil || uint64(len(t.Edges)) != uint64(t.Pulses) || t.SequenceBefore+t.Pulses < t.SequenceBefore {
			return 0, 0, false
		}
		if t.previous != nil {
			last = t.previous
		}
		for i := range t.Edges {
			edge := &t.Edges[i]
			if edge.Earliest < t.Start.Latest || edge.Earliest > edge.Latest || edge.Latest > t.End.Earliest ||
				((i > 0 || t.previous != nil) && edge.Earliest <= last.Latest) {
				return 0, 0, false
			}
			note(edge)
		}
	} else if t.Pulses > 0 {
		last = t.LastPulse
		if last == nil || last.Earliest < t.Start.Latest || last.Earliest > last.Latest || last.Latest > t.End.Earliest {
			return 0, 0, false
		}
	} else if t.LastPulse != nil {
		return 0, 0, false
	}
	note(t.End)
	return lower, upper, true
}

// fanBoundary preserves the final edge of an accepted recording by value.
// Only adjacent gates from the same uninterrupted request can share a gap.
type fanBoundary struct {
	end, last AcquisitionWindow
	sequence  uint32
}

func (b *fanBoundary) join(c *TachometerCapture) *TachometerCapture {
	if b == nil || c == nil {
		return c
	}
	next := *c
	if c.Edges == nil || c.Start == nil || *c.Start != b.end || c.SequenceBefore != b.sequence {
		next.Continuous = false
	} else {
		next.previous = &b.last
	}
	return &next
}

func (c *TachometerCapture) boundary() *fanBoundary {
	if c == nil || len(c.Edges) == 0 {
		return nil
	}
	return &fanBoundary{end: *c.End, last: c.Edges[len(c.Edges)-1], sequence: c.SequenceBefore + c.Pulses}
}
