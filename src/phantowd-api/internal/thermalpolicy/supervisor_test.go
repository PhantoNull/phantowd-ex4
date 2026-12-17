// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"sync"
	"testing"
	"time"
)

func createSupervisor(t *testing.T, profile Profile) *Supervisor {
	t.Helper()
	supervisor, err := NewSupervisor(profile)
	if err != nil {
		t.Fatal(err)
	}
	return supervisor
}

func requireDecision(t *testing.T, got, want Decision) {
	t.Helper()
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestThermalSupervisorRequiresAnExplicitCurrentAdmission(t *testing.T) {
	profile, snapshot := fixture()
	supervisor := createSupervisor(t, profile)
	ready := coolingSampleAt(current, profile.Temperatures[SoC].WarningMilliC-1)
	missing := ready
	missing.Fan = nil
	warm := coolingSampleAt(current, profile.Temperatures[SoC].WarningMilliC)

	requireDecision(t, supervisor.Observe(current, snapshot), Decision{Action: Ready})
	requireDecision(t, supervisor.Admit(current, warm), Decision{CoolingRequired, TemperatureWarning})
	requireDecision(t, supervisor.Admit(current, missing), Decision{Hold, FanUnavailable})
	requireDecision(t, supervisor.Admit(current, ready), Decision{Action: Ready})
	requireDecision(t, supervisor.Observe(current, warm), Decision{CoolingRequired, TemperatureWarning})
	later := current + time.Nanosecond
	recovered := coolingSampleAt(later, profile.Temperatures[SoC].WarningMilliC-1)
	requireDecision(t, supervisor.Observe(later, recovered), Decision{Action: Ready})
	recovered.Fan = nil
	requireDecision(t, supervisor.Observe(later, recovered), Decision{ShutdownRequired, FanUnavailable})
	requireDecision(t, supervisor.Admit(later, ready), Decision{ShutdownRequired, FanUnavailable})
}

func TestThermalSupervisorRetainsFirstShutdownDecision(t *testing.T) {
	profile, ready := fixture()
	supervisor := createSupervisor(t, profile)
	_, hot := fixture()
	hot.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: profile.Temperatures[SoC].ShutdownMilliC}
	want := Decision{ShutdownRequired, CriticalTemperature}
	requireDecision(t, supervisor.Observe(current, hot), want)

	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			requireDecision(t, supervisor.Admit(current, ready), want)
			requireDecision(t, supervisor.Observe(current, Snapshot{}), want)
		})
	}
	workers.Wait()
}

func TestThermalSupervisorRefusesRegressedTime(t *testing.T) {
	profile, _ := fixture()
	supervisor := createSupervisor(t, profile)
	normal := profile.Temperatures[SoC].WarningMilliC - 1
	ready := coolingSampleAt(current, normal)
	earlier := current - time.Nanosecond
	earlierSnapshot := coolingSampleAt(earlier, normal)

	requireDecision(t, supervisor.Observe(current, ready), Decision{Action: Ready})
	requireDecision(t, supervisor.Admit(earlier, earlierSnapshot), Decision{Hold, InvalidInput})
	requireDecision(t, supervisor.Admit(current, ready), Decision{Action: Ready})
	requireDecision(t, supervisor.Observe(earlier, earlierSnapshot), Decision{ShutdownRequired, InvalidInput})
	requireDecision(t, supervisor.Observe(current, ready), Decision{ShutdownRequired, InvalidInput})
}

func TestThermalSupervisorOwnsQualifiedProfile(t *testing.T) {
	if _, err := NewSupervisor(Profile{}); err == nil {
		t.Fatal("an unqualified default profile was accepted")
	}
	profile, sample := fixture()
	supervisor := createSupervisor(t, profile)
	delete(profile.Temperatures, Thermistor1)
	delete(sample.Temperatures, Thermistor1)
	requireDecision(t, supervisor.Admit(current, sample), Decision{Hold, TemperatureUnavailable})
}

func coolingSampleAt(at time.Duration, temperature int32) Snapshot {
	_, sample := fixture()
	for source, reading := range sample.Temperatures {
		reading.Window = windowAt(at)
		sample.Temperatures[source] = reading
	}
	sample.Temperatures[SoC] = Reading[int32]{Window: windowAt(at), Value: temperature}
	sample.Fan.Window = windowAt(at)
	sample.Controller.Window = windowAt(at)
	return sample
}

func TestThermalSupervisorBoundsOperatingCoolingRecovery(t *testing.T) {
	profile, _ := fixture()
	warm := profile.Temperatures[SoC].WarningMilliC
	normal := warm - 1
	warning := Decision{CoolingRequired, TemperatureWarning}
	deadline := profile.MaximumWarningDuration
	t.Run("startup withholds admission while cooling", func(t *testing.T) {
		supervisor := createSupervisor(t, profile)
		requireDecision(t, supervisor.Admit(0, coolingSampleAt(0, warm)), warning)
		requireDecision(t, supervisor.Admit(2*deadline, coolingSampleAt(2*deadline, warm)), warning)
		requireDecision(t, supervisor.Admit(2*deadline, coolingSampleAt(2*deadline, normal)), Decision{Action: Ready})
		requireDecision(t, supervisor.Observe(2*deadline, coolingSampleAt(2*deadline, warm)), warning)
	})
	t.Run("fresh snapshot from before the warning cannot clear it", func(t *testing.T) {
		supervisor := createSupervisor(t, profile)
		old := coolingSampleAt(current-time.Nanosecond, normal)
		requireDecision(t, supervisor.Admit(current, old), Decision{Action: Ready})
		requireDecision(t, supervisor.Observe(current, coolingSampleAt(current, warm)), warning)
		requireDecision(t, supervisor.Observe(current+time.Nanosecond, old), warning)
		later := current + time.Second
		recovered := coolingSampleAt(later, normal)
		recovered.Fan.Window = &AcquisitionWindow{Earliest: current, Latest: later}
		requireDecision(t, supervisor.Observe(later, recovered), warning)
		recovered.Fan.Window = windowAt(later)
		requireDecision(t, supervisor.Observe(later, recovered), Decision{Action: Ready})
	})
	for _, test := range []struct {
		name        string
		at          time.Duration
		temperature int32
		want        Decision
	}{
		{"persists at deadline", deadline, warm, Decision{ShutdownRequired, TemperatureWarning | CoolingRecoveryExpired}},
		{"clears at deadline", deadline, normal, Decision{Action: Ready}},
		{"cooling confirmed too late", deadline + time.Nanosecond, normal, Decision{ShutdownRequired, CoolingRecoveryExpired}},
	} {
		t.Run(test.name, func(t *testing.T) {
			supervisor := createSupervisor(t, profile)
			requireDecision(t, supervisor.Admit(0, coolingSampleAt(0, normal)), Decision{Action: Ready})
			requireDecision(t, supervisor.Observe(0, coolingSampleAt(0, warm)), warning)
			before := deadline - time.Nanosecond
			for at := profile.MaximumAge; at < before; at += profile.MaximumAge {
				requireDecision(t, supervisor.Observe(at, coolingSampleAt(at, warm)), warning)
			}
			requireDecision(t, supervisor.Observe(before, coolingSampleAt(before, warm)), warning)
			requireDecision(t, supervisor.Observe(test.at, coolingSampleAt(test.at, test.temperature)), test.want)
			if test.want.Action == Ready {
				requireDecision(t, supervisor.Observe(test.at, coolingSampleAt(test.at, warm)), warning)
			} else {
				requireDecision(t, supervisor.Observe(test.at+time.Second, coolingSampleAt(test.at+time.Second, normal)), test.want)
			}
		})
	}
}

func TestThermalSupervisorRequiresAQualifiedWarningDuration(t *testing.T) {
	profile, _ := fixture()
	for _, duration := range []time.Duration{0, -time.Nanosecond} {
		profile.MaximumWarningDuration = duration
		if _, err := NewSupervisor(profile); err == nil {
			t.Errorf("unqualified warning duration %s was accepted", duration)
		}
	}
}

func TestThermalSupervisorExpiresWhenAssessmentReaderStalls(t *testing.T) {
	profile, _ := fixture()
	normal := profile.Temperatures[SoC].WarningMilliC - 1
	supervisor := createSupervisor(t, profile)
	if _, scheduled := supervisor.AssessmentDeadline(); scheduled {
		t.Fatal("startup has no admitted workload deadline")
	}
	if _, expired := supervisor.CheckAssessmentDeadline(current); expired {
		t.Fatal("startup timer check reported an operating shutdown")
	}
	snapshot := coolingSampleAt(current, normal)
	snapshot.Fan.Window = &AcquisitionWindow{Earliest: current - time.Second, Latest: current}
	requireDecision(t, supervisor.Admit(current, snapshot), Decision{Action: Ready})
	deadline := current + time.Second
	if got, scheduled := supervisor.AssessmentDeadline(); !scheduled || got != deadline {
		t.Fatalf("deadline %s, scheduled %v, want earliest-sample limit %s", got, scheduled, deadline)
	}
	if _, expired := supervisor.CheckAssessmentDeadline(deadline - time.Nanosecond); expired {
		t.Fatal("the current evidence expired early")
	}
	want := Decision{ShutdownRequired, ObservationDeadlineExpired}
	got, expired := supervisor.CheckAssessmentDeadline(deadline)
	if !expired {
		t.Fatal("the reader stalled through the expiry without a shutdown decision")
	}
	requireDecision(t, got, want)
	requireDecision(t, supervisor.Observe(deadline+1, coolingSampleAt(deadline+1, normal)), want)
	if _, scheduled := supervisor.AssessmentDeadline(); scheduled {
		t.Fatal("terminal shutdown left a deadline scheduled")
	}
}

func TestThermalSupervisorTimerKeepsOriginalWarningDeadline(t *testing.T) {
	profile, _ := fixture()
	profile.MaximumWarningDuration = time.Second
	supervisor := createSupervisor(t, profile)
	warm := profile.Temperatures[SoC].WarningMilliC
	requireDecision(t, supervisor.Admit(0, coolingSampleAt(0, warm-1)), Decision{Action: Ready})
	requireDecision(t, supervisor.Observe(0, coolingSampleAt(0, warm)), Decision{CoolingRequired, TemperatureWarning})
	later := profile.MaximumWarningDuration / 2
	requireDecision(t, supervisor.Observe(later, coolingSampleAt(later, warm)), Decision{CoolingRequired, TemperatureWarning})
	got, scheduled := supervisor.AssessmentDeadline()
	if !scheduled || got != profile.MaximumWarningDuration {
		t.Fatalf("fresh warning extended its deadline to %s", got)
	}
	stop, expired := supervisor.CheckAssessmentDeadline(got)
	if !expired {
		t.Fatal("the timer did not report expired cooling recovery")
	}
	requireDecision(t, stop, Decision{ShutdownRequired, CoolingRecoveryExpired})
}

func TestThermalSupervisorTimerRefreshAndClockRegression(t *testing.T) {
	profile, _ := fixture()
	normal := profile.Temperatures[SoC].WarningMilliC - 1
	supervisor := createSupervisor(t, profile)
	requireDecision(t, supervisor.Admit(0, coolingSampleAt(0, normal)), Decision{Action: Ready})
	deadline := profile.MaximumAge
	requireDecision(t, supervisor.Observe(deadline, coolingSampleAt(deadline, normal)), Decision{Action: Ready})
	if _, expired := supervisor.CheckAssessmentDeadline(deadline); expired {
		t.Fatal("the timer rejected the fresh assessment at the old deadline")
	}
	got, expired := supervisor.CheckAssessmentDeadline(deadline - 1)
	if !expired {
		t.Fatal("the timer accepted a regressed elapsed clock")
	}
	requireDecision(t, got, Decision{ShutdownRequired, InvalidInput})
}

func TestThermalSupervisorLateReadingCannotExtendExpiredAdmission(t *testing.T) {
	profile, _ := fixture()
	normal := profile.Temperatures[SoC].WarningMilliC - 1
	late := profile.MaximumAge + time.Nanosecond
	want := Decision{ShutdownRequired, ObservationDeadlineExpired}
	for _, step := range []struct {
		name   string
		submit func(*Supervisor, time.Duration, Snapshot) Decision
	}{
		{"observe", (*Supervisor).Observe},
		{"admit again", (*Supervisor).Admit},
	} {
		t.Run(step.name, func(t *testing.T) {
			supervisor := createSupervisor(t, profile)
			requireDecision(t, supervisor.Admit(0, coolingSampleAt(0, normal)), Decision{Action: Ready})
			requireDecision(t, step.submit(supervisor, late, coolingSampleAt(late, normal)), want)
			requireDecision(t, supervisor.Observe(late+1, coolingSampleAt(late+1, normal)), want)
		})
	}
}

func TestThermalSupervisorRequiresFreshnessBeyondAdmission(t *testing.T) {
	profile, _ := fixture()
	normal := profile.Temperatures[SoC].WarningMilliC - 1
	deadline := profile.MaximumAge
	supervisor := createSupervisor(t, profile)

	requireDecision(t, supervisor.Admit(deadline, coolingSampleAt(0, normal)), Decision{Hold, ObservationDeadlineExpired})
	if _, scheduled := supervisor.AssessmentDeadline(); scheduled {
		t.Fatal("startup scheduled a deadline without fresh admission")
	}
	requireDecision(t, supervisor.Admit(deadline, coolingSampleAt(deadline, normal)), Decision{Action: Ready})
}

func TestThermalSupervisorPartialRefreshCannotExtendAdmission(t *testing.T) {
	profile, _ := fixture()
	deadline := profile.MaximumAge
	profile.MaximumSkew = deadline
	normal := profile.Temperatures[SoC].WarningMilliC - 1
	initial := coolingSampleAt(0, normal)
	partial := coolingSampleAt(deadline, normal)
	partial.Fan = initial.Fan
	want := Decision{ShutdownRequired, ObservationDeadlineExpired}

	for _, step := range []struct {
		name   string
		submit func(*Supervisor, time.Duration, Snapshot) Decision
	}{
		{"observe", (*Supervisor).Observe},
		{"admit again", (*Supervisor).Admit},
	} {
		t.Run(step.name, func(t *testing.T) {
			supervisor := createSupervisor(t, profile)
			requireDecision(t, supervisor.Admit(0, initial), Decision{Action: Ready})
			requireDecision(t, step.submit(supervisor, deadline, partial), want)
			requireDecision(t, supervisor.Observe(deadline, coolingSampleAt(deadline, normal)), want)
		})
	}
}

func TestThermalSupervisorRetainsBothSimultaneousExpiries(t *testing.T) {
	profile, _ := fixture()
	deadline := profile.MaximumAge
	profile.MaximumWarningDuration = deadline
	profile.MaximumSkew = deadline
	warm := profile.Temperatures[SoC].WarningMilliC
	supervisor := createSupervisor(t, profile)
	normal := coolingSampleAt(0, warm-1)
	requireDecision(t, supervisor.Admit(0, normal), Decision{Action: Ready})
	requireDecision(t, supervisor.Observe(0, coolingSampleAt(0, warm)), Decision{CoolingRequired, TemperatureWarning})

	partial := coolingSampleAt(deadline, warm-1)
	partial.Fan = normal.Fan
	want := Decision{ShutdownRequired, TemperatureWarning | ObservationDeadlineExpired | CoolingRecoveryExpired}
	requireDecision(t, supervisor.Observe(deadline, partial), want)
}
