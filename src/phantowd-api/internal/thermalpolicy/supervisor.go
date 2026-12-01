// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"errors"
	"maps"
	"sync"
	"time"
)

// Supervisor owns one qualified profile and its decisions for a single
// supervision lifetime. It must not be copied after first use. Callers must
// supply observations and elapsed time from the same boot.
type Supervisor struct {
	mu             sync.Mutex
	profile        Profile
	phase          Phase
	lastAssessment time.Duration
	shutdownIssues Issue
}

func NewSupervisor(profile Profile) (*Supervisor, error) {
	if !profile.valid() {
		return nil, errors.New("invalid thermal profile")
	}
	profile.Temperatures = maps.Clone(profile.Temperatures)
	return &Supervisor{profile: profile, phase: Startup}, nil
}

// Observe assesses current evidence without admitting workload. The caller
// retains ownership of the snapshot and must keep it stable during the call.
func (s *Supervisor) Observe(now time.Duration, snapshot Snapshot) Decision {
	return s.evaluate(now, snapshot, false)
}

// Admit enters Operating only when this assessment is Ready. An earlier
// observation is never reused as authorization to start workload.
func (s *Supervisor) Admit(now time.Duration, snapshot Snapshot) Decision {
	return s.evaluate(now, snapshot, true)
}

func (s *Supervisor) evaluate(now time.Duration, snapshot Snapshot, admit bool) Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shutdownIssues != 0 {
		return Decision{Action: ShutdownRequired, Issues: s.shutdownIssues}
	}

	var decision Decision
	if now < s.lastAssessment {
		decision = decide(s.phase, InvalidInput)
	} else {
		s.lastAssessment = now
		decision = Assess(s.profile, s.phase, now, snapshot)
	}
	switch {
	case decision.Action == ShutdownRequired:
		s.shutdownIssues = decision.Issues
	case admit && decision.Action == Ready:
		s.phase = Operating
	}
	return decision
}
