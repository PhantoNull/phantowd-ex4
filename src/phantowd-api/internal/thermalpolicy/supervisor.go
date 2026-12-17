// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"errors"
	"maps"
	"math"
	"sync"
	"time"
)

// Supervisor owns one qualified profile and its decisions for a single
// supervision lifetime. It must not be copied after first use. Callers must
// supply observations and elapsed time from the same boot.
type Supervisor struct {
	mu                  sync.Mutex
	profile             Profile
	phase               Phase
	lastCheck           time.Duration
	observationDeadline time.Duration
	warningSince        time.Duration
	warningActive       bool
	shutdownIssues      Issue
	lastFanGate         *fanBoundary
}

func NewSupervisor(profile Profile) (*Supervisor, error) {
	if !profile.valid() || profile.MaximumWarningDuration <= 0 {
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

// AssessmentDeadline returns the latest time to supply fresh evidence or
// check for expiry. A runtime can schedule this independently of its reader.
func (s *Supervisor) AssessmentDeadline() (time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.phase != Operating || s.shutdownIssues != 0 {
		return 0, false
	}
	return s.nextDeadline(), true
}

// nextDeadline is called with the mutex held and an operating workload.
func (s *Supervisor) nextDeadline() time.Duration {
	deadline := s.observationDeadline
	if s.warningActive {
		deadline = min(deadline, deadlineAfter(s.warningSince, s.profile.MaximumWarningDuration))
	}
	return deadline
}

// CheckAssessmentDeadline latches a shutdown when new evidence has not
// arrived by the operating deadline. Submit an available assessment before
// checking its deadline. A false result grants no workload admission.
func (s *Supervisor) CheckAssessmentDeadline(now time.Duration) (Decision, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkAssessmentDeadline(now)
}

func (s *Supervisor) checkAssessmentDeadline(now time.Duration) (Decision, bool) {
	if s.shutdownIssues != 0 {
		return Decision{ShutdownRequired, s.shutdownIssues}, true
	}
	if s.phase != Operating {
		return Decision{}, false
	}
	if now < s.lastCheck {
		s.shutdownIssues = InvalidInput
	} else {
		s.lastCheck = now
		if now >= s.observationDeadline {
			s.shutdownIssues |= ObservationDeadlineExpired
		}
		if s.warningActive && now >= deadlineAfter(s.warningSince, s.profile.MaximumWarningDuration) {
			s.shutdownIssues |= CoolingRecoveryExpired
		}
	}
	if s.shutdownIssues == 0 {
		return Decision{}, false
	}
	return Decision{ShutdownRequired, s.shutdownIssues}, true
}

func deadlineAfter(start, duration time.Duration) time.Duration {
	return start + min(duration, time.Duration(math.MaxInt64)-start)
}

func (s *Supervisor) evaluate(now time.Duration, snapshot Snapshot, admit bool) Decision {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shutdownIssues != 0 {
		return Decision{Action: ShutdownRequired, Issues: s.shutdownIssues}
	}
	// A later sample cannot cover the unobserved part of an operating
	// interval. At the deadline itself a fresh assessment may renew admission.
	if s.phase == Operating && now > s.nextDeadline() {
		decision, _ := s.checkAssessmentDeadline(now)
		return decision
	}

	var decision Decision
	var oldest time.Duration
	if now < s.lastCheck {
		decision = decide(s.phase, InvalidInput)
	} else {
		s.lastCheck = now
		snapshot.Tachometer = s.lastFanGate.join(snapshot.Tachometer)
		decision, oldest = assessSnapshot(s.profile, s.phase, now, snapshot)
	}
	observationDeadline := deadlineAfter(oldest, s.profile.MaximumAge)
	observationExpired := observationDeadline <= now
	if admit && s.phase == Startup && decision.Action == Ready && observationExpired {
		return Decision{Action: Hold, Issues: ObservationDeadlineExpired}
	}
	if s.phase == Operating && decision.Action != ShutdownRequired {
		if s.warningActive && decision.Action == Ready && oldest <= s.warningSince {
			// An acceptable snapshot taken before the warning cannot establish recovery.
			decision = decide(Operating, TemperatureWarning)
		}
		if observationExpired {
			decision.Issues |= ObservationDeadlineExpired
		}
		if s.warningActive && now == deadlineAfter(s.warningSince, s.profile.MaximumWarningDuration) &&
			(observationExpired || decision.Action != Ready) {
			decision.Issues |= CoolingRecoveryExpired
		}
		decision = decide(Operating, decision.Issues)
		switch {
		case decision.Action == CoolingRequired && !s.warningActive:
			s.warningSince, s.warningActive = now, true
		case decision.Action == Ready:
			s.warningActive = false
		}
	}
	switch {
	case decision.Action == ShutdownRequired:
		s.shutdownIssues = decision.Issues
	case admit && decision.Action == Ready:
		s.phase = Operating
	}
	if s.phase == Operating && (decision.Action == Ready || decision.Action == CoolingRequired) {
		s.observationDeadline = observationDeadline
		s.lastFanGate = snapshot.Tachometer.boundary()
	}
	return decision
}
