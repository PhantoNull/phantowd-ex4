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
	profile, ready := fixture()
	supervisor := createSupervisor(t, profile)
	missing := ready
	missing.Fan = nil
	_, warm := fixture()
	warm.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: profile.Temperatures[SoC].WarningMilliC}

	requireDecision(t, supervisor.Observe(current, ready), Decision{Action: Ready})
	requireDecision(t, supervisor.Admit(current, warm), Decision{CoolingRequired, TemperatureWarning})
	requireDecision(t, supervisor.Admit(current, missing), Decision{Hold, FanUnavailable})
	requireDecision(t, supervisor.Admit(current, ready), Decision{Action: Ready})
	requireDecision(t, supervisor.Observe(current, warm), Decision{CoolingRequired, TemperatureWarning})
	requireDecision(t, supervisor.Observe(current, ready), Decision{Action: Ready})
	requireDecision(t, supervisor.Observe(current, missing), Decision{ShutdownRequired, FanUnavailable})
	requireDecision(t, supervisor.Admit(current, ready), Decision{ShutdownRequired, FanUnavailable})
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
	profile, ready := fixture()
	supervisor := createSupervisor(t, profile)
	earlier := current - time.Nanosecond
	_, earlierSnapshot := fixture()
	for source, reading := range earlierSnapshot.Temperatures {
		reading.Window = windowAt(earlier)
		earlierSnapshot.Temperatures[source] = reading
	}
	earlierSnapshot.Fan.Window = windowAt(earlier)
	earlierSnapshot.Controller.Window = windowAt(earlier)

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
