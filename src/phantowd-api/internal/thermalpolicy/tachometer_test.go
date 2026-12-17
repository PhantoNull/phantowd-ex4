// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"math"
	"math/big"
	"testing"
	"time"
)

func tachSample(at time.Duration, pulses uint32) (Profile, Snapshot) {
	p, _ := fixture()
	p.MinimumFanRPM, p.MaximumFanRPM, p.FanPulsesPerRevolution = 600, 1800, 2
	p.MaximumFanPulseSilence = 100 * time.Millisecond
	s := coolingSampleAt(at, 35000)
	s.Fan = nil
	s.Tachometer = &TachometerCapture{Start: windowAt(at - time.Second), End: windowAt(at), Pulses: pulses, Continuous: true}
	if pulses > 0 {
		s.Tachometer.LastPulse = windowAt(at - 10*time.Millisecond)
	}
	return p, s
}

func TestFanTachometerGates(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pulses uint32
		edit   func(*Profile, *Snapshot)
		want   Issue
	}{
		{"complete stop", 0, nil, FanTooSlow},
		{"certain underspeed", 18, nil, FanTooSlow},
		{"possible minimum", 19, nil, FanUnavailable},
		{"nominal minimum", 20, nil, FanUnavailable},
		{"lower bound equals minimum", 21, nil, 0},
		{"upper bound equals maximum", 59, nil, 0},
		{"nominal maximum", 60, nil, FanUnavailable},
		{"counter extreme", math.MaxUint32, nil, FanUnavailable},
		{"short ambiguous silence", 0, func(_ *Profile, s *Snapshot) { s.Tachometer.Start = windowAt(current - 50*time.Millisecond) }, FanUnavailable},
		{"silence past lower bound", 0, func(_ *Profile, s *Snapshot) { s.Tachometer.Start = windowAt(current - 50*time.Millisecond - 1) }, FanTooSlow},
		{"slowest possible crosses floor", 21, func(_ *Profile, s *Snapshot) { s.Tachometer.Start.Earliest-- }, FanUnavailable},
		{"fastest possible crosses ceiling", 59, func(_ *Profile, s *Snapshot) { s.Tachometer.End.Earliest-- }, FanUnavailable},
		{"credible interval", 30, func(_ *Profile, s *Snapshot) {
			s.Tachometer.Start.Latest += time.Millisecond
			s.Tachometer.End.Earliest -= time.Millisecond
		}, 0},
		{"no count source", 30, func(_ *Profile, s *Snapshot) { s.Tachometer = nil }, FanUnavailable},
		{"no calibration", 30, func(p *Profile, _ *Snapshot) { p.FanPulsesPerRevolution = 0; p.MaximumFanPulseSilence = 0 }, FanUnavailable},
		{"missing silence limit", 30, func(p *Profile, _ *Snapshot) { p.MaximumFanPulseSilence = 0 }, InvalidInput},
		{"silence limit without calibration", 30, func(p *Profile, _ *Snapshot) { p.FanPulsesPerRevolution = 0 }, InvalidInput},
		{"negative silence limit", 30, func(p *Profile, _ *Snapshot) { p.MaximumFanPulseSilence = -1 }, InvalidInput},
		{"silence beyond freshness", 30, func(p *Profile, _ *Snapshot) { p.MaximumFanPulseSilence = p.MaximumAge + 1 }, InvalidInput},
		{"stop despite normal average", 30, func(p *Profile, s *Snapshot) {
			s.Tachometer.LastPulse = windowAt(current - p.MaximumFanPulseSilence - 1)
		}, FanTooSlow},
		{"at silence limit", 30, func(p *Profile, s *Snapshot) { s.Tachometer.LastPulse = windowAt(current - p.MaximumFanPulseSilence) }, 0},
		{"possible late stop", 30, func(p *Profile, s *Snapshot) {
			s.Tachometer.LastPulse.Earliest = current - p.MaximumFanPulseSilence - 1
		}, FanUnavailable},
		{"confirmed low rate despite uncertain stop", 10, func(p *Profile, s *Snapshot) {
			s.Tachometer.LastPulse.Earliest = current - p.MaximumFanPulseSilence - 1
		}, FanTooSlow},
		{"missing last pulse", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.LastPulse = nil }, FanUnavailable},
		{"extra last pulse", 0, func(_ *Profile, s *Snapshot) { s.Tachometer.LastPulse = windowAt(current) }, FanUnavailable},
		{"last before gate", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.LastPulse.Earliest = current - time.Second - 1 }, FanUnavailable},
		{"last after gate", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.End = windowAt(current - 20*time.Millisecond) }, FanUnavailable},
		{"last reversed", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.LastPulse.Earliest++ }, FanUnavailable},
		{"no inference after gate", 30, func(_ *Profile, s *Snapshot) {
			s.Tachometer.Start = windowAt(current - 1200*time.Millisecond)
			s.Tachometer.End = windowAt(current - 200*time.Millisecond)
			s.Tachometer.LastPulse = windowAt(current - 210*time.Millisecond)
		}, 0},
		{"uncertain counter continuity", 0, func(_ *Profile, s *Snapshot) { s.Tachometer.Continuous = false }, FanUnavailable},
		{"absent starting timestamp", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.Start = nil }, FanUnavailable},
		{"absent ending timestamp", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.End = nil }, FanUnavailable},
		{"overlapping clocks", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.Start.Latest = current }, FanUnavailable},
		{"inverted gate", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.End = windowAt(current - 2*time.Second) }, FanUnavailable},
		{"future", 30, func(_ *Profile, s *Snapshot) { s.Tachometer.End.Latest++ }, FanUnavailable},
		{"stale start", 0, func(_ *Profile, s *Snapshot) { s.Tachometer.Start.Earliest = current - 2*time.Second - 1 }, FanUnavailable},
		{"direct substitution", 30, func(_ *Profile, s *Snapshot) { s.Tachometer = nil; s.Fan = &Reading[uint32]{windowAt(current), 900} }, FanUnavailable},
		{"conflicting feeds", 30, func(_ *Profile, s *Snapshot) { s.Fan = &Reading[uint32]{windowAt(current), 900} }, FanUnavailable},
		{"wide gate", 30, func(p *Profile, _ *Snapshot) { p.MaximumSkew = time.Second - 1 }, ObservationsSeparated},
		{"stall overrides skew", 0, func(p *Profile, _ *Snapshot) { p.MaximumSkew = time.Second - 1 }, FanTooSlow | ObservationsSeparated},
		{"stall and lost controller", 0, func(_ *Profile, s *Snapshot) { s.Controller = nil }, FanTooSlow | ControllerUnavailable},
		{"critical despite missing fan", 0, func(_ *Profile, s *Snapshot) {
			s.Tachometer = nil
			s.Temperatures[SoC] = Reading[int32]{windowAt(current), 60000}
		}, CriticalTemperature | FanUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, s := tachSample(current, tc.pulses)
			if tc.edit != nil {
				tc.edit(&p, &s)
			}
			start, run := Ready, Ready
			if tc.want != 0 {
				start, run = Hold, ShutdownRequired
			}
			if tc.want&(FanTooSlow|CriticalTemperature) != 0 {
				start = ShutdownRequired
			}
			requireDecision(t, Assess(p, Startup, current, s), Decision{start, tc.want})
			requireDecision(t, Assess(p, Operating, current, s), Decision{run, tc.want})
		})
	}
}

func TestFanTachometerDeadlineUsesStart(t *testing.T) {
	p, s := tachSample(current, 30)
	owner := createSupervisor(t, p)
	requireDecision(t, owner.Admit(current, s), Decision{Action: Ready})
	want := current - time.Second + p.MaximumAge
	if deadline, ok := owner.AssessmentDeadline(); !ok || deadline != want {
		t.Fatalf("got deadline %v, %v, want %v", deadline, ok, want)
	}
	_, fresh := tachSample(want+1, 30)
	requireDecision(t, owner.Observe(want+1, fresh), Decision{ShutdownRequired, ObservationDeadlineExpired})
}

func FuzzTachometerRate(f *testing.F) {
	f.Add(uint32(20), int64(time.Second), uint32(2), uint32(600))
	f.Add(uint32(math.MaxUint32), int64(math.MaxInt64), uint32(math.MaxUint32), uint32(math.MaxUint32))
	f.Add(uint32(math.MaxUint32), int64(1), uint32(1), uint32(1))
	f.Fuzz(func(t *testing.T, count uint32, interval int64, ppr, rpm uint32) {
		if interval <= 0 || ppr == 0 || rpm == 0 {
			return
		}
		mul := func(a, b uint64) *big.Int {
			return new(big.Int).Mul(new(big.Int).SetUint64(a), new(big.Int).SetUint64(b))
		}
		rhs := mul(uint64(ppr), uint64(rpm))
		rhs.Mul(rhs, big.NewInt(interval))
		for _, n := range []uint64{uint64(count), uint64(count) + 1} {
			want := mul(n, uint64(time.Minute)).Cmp(rhs)
			if got := compareRate(n, time.Duration(interval), ppr, rpm); got != want {
				t.Fatalf("rate comparison got %d want %d", got, want)
			}
		}
	})
}

func recordedTachSample(at time.Duration, sequence uint32) (Profile, Snapshot) {
	p, s := tachSample(at, 30)
	c := s.Tachometer
	c.LastPulse = nil
	c.SequenceBefore = sequence
	for i := 1; i <= 30; i++ {
		c.Edges = append(c.Edges, *windowAt(at - time.Second + time.Duration(i)*33*time.Millisecond))
	}
	return p, s
}

func TestFanTachometerRecordedInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*TachometerCapture)
	}{
		{"mixed reports", func(c *TachometerCapture) { c.LastPulse = windowAt(current) }},
		{"truncated", func(c *TachometerCapture) { c.Edges = c.Edges[:29] }},
		{"sequence wrap", func(c *TachometerCapture) { c.SequenceBefore = math.MaxUint32 - 10 }},
		{"overlapping edges", func(c *TachometerCapture) { c.Edges[1].Earliest = c.Edges[0].Latest }},
		{"invalid edge", func(c *TachometerCapture) { c.Edges[5].Earliest++ }},
		{"outside gate", func(c *TachometerCapture) { c.Edges[0].Earliest = c.Start.Earliest - 1 }},
		{"unverified", func(c *TachometerCapture) { c.Continuous = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, s := recordedTachSample(current, 1)
			tc.edit(s.Tachometer)
			requireDecision(t, Assess(p, Startup, current, s), Decision{Hold, FanUnavailable})
			requireDecision(t, Assess(p, Operating, current, s), Decision{ShutdownRequired, FanUnavailable})
		})
	}
}

func TestFanTachometerBoundaryIsOwned(t *testing.T) {
	p, first := recordedTachSample(current, 40)
	owner := createSupervisor(t, p)
	requireDecision(t, owner.Admit(current, first), Decision{Action: Ready})
	// Reusing the reader's buffers must not change the retained end or last edge.
	first.Tachometer.Edges[29] = *windowAt(current)
	first.Tachometer.End.Latest++
	_, next := recordedTachSample(current+time.Second, 70)
	for i := range next.Tachometer.Edges {
		next.Tachometer.Edges[i] = *windowAt(current + time.Duration(95+i*30)*time.Millisecond)
	}
	want := Decision{ShutdownRequired, FanTooSlow}
	requireDecision(t, owner.Observe(current+time.Second, next), want)
	if next.Tachometer.previous != nil || !next.Tachometer.Continuous {
		t.Fatal("supervisor modified caller input")
	}
	_, healthy := recordedTachSample(current+2*time.Second, 100)
	requireDecision(t, owner.Admit(current+2*time.Second, healthy), want)
}
