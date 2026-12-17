// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package thermalpolicy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

const restartFixtureEnv = "PHANTOWD_THERMAL_RESTART_FIXTURE"
const restartRecordEnv = "PHANTOWD_THERMAL_RESTART_RECORD"

func testRestartPath(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "guard")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func openTestRestartDirectory(t *testing.T, path string) *os.File {
	t.Helper()
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directory.Close() })
	return directory
}

func startTestRestartGuard(t *testing.T, directory *os.File, profile Profile) *RestartGuard {
	t.Helper()
	guard, err := StartRestartGuard(directory, profile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = guard.Close() })
	return guard
}

func TestThermalRestartRetainsExpiryAfterPartialRefresh(t *testing.T) {
	profile, _ := fixture()
	deadline := profile.MaximumAge
	profile.MaximumSkew = deadline
	directory := openTestRestartDirectory(t, testRestartPath(t))
	guard := startTestRestartGuard(t, directory, profile)
	normal := profile.Temperatures[SoC].WarningMilliC - 1
	initial := coolingSampleAt(0, normal)
	requireDecision(t, guard.Admit(0, initial), Decision{Action: Ready})
	partial := coolingSampleAt(deadline, normal)
	partial.Fan = initial.Fan
	want := Decision{ShutdownRequired, ObservationDeadlineExpired}
	requireDecision(t, guard.Observe(deadline, partial), want)
	if err := guard.RecordShutdown(); err != nil {
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := RecoverRestartDecision(directory)
	if err != nil {
		t.Fatal(err)
	}
	requireDecision(t, got, want)
}

// TestThermalRestartWriter is executed in a separate process by the SIGKILL
// rehearsal. The lock and the guard stay live until the process is killed.
func TestThermalRestartWriter(t *testing.T) {
	path := os.Getenv(restartFixtureEnv)
	if path == "" {
		return
	}
	directory := openTestRestartDirectory(t, path)
	profile, _ := fixture()
	ready := coolingSampleAt(current, profile.Temperatures[SoC].WarningMilliC-1)
	record := os.Getenv(restartRecordEnv)
	if record == "fan" {
		profile, ready = tachSample(current, 30)
	}
	guard := startTestRestartGuard(t, directory, profile)
	if err := guard.RecordShutdown(); !errors.Is(err, ErrShutdownNotRequired) {
		t.Fatalf("recorded a shutdown without a decision: %v", err)
	}
	if got := guard.Admit(current, ready); got.Action != Ready {
		t.Fatalf("complete startup evidence did not admit: %+v", got)
	}
	if record == "fan" {
		_, stopped := tachSample(current+time.Second, 30)
		stopped.Tachometer.LastPulse = windowAt(current + 800*time.Millisecond)
		requireDecision(t, guard.Observe(current+time.Second, stopped), Decision{ShutdownRequired, FanTooSlow})
	} else {
		ready.Temperatures[SoC] = Reading[int32]{Window: windowAt(current), Value: profile.Temperatures[SoC].ShutdownMilliC}
		requireDecision(t, guard.Observe(current, ready), Decision{ShutdownRequired, CriticalTemperature})
	}
	if record == "yes" || record == "fan" {
		if err := guard.RecordShutdown(); err != nil {
			t.Fatal(err)
		}
		if err := guard.RecordShutdown(); err != nil {
			t.Fatalf("repeated record returned a different result: %v", err)
		}
	}
	if _, err := os.Stdout.Write([]byte{'R'}); err != nil {
		t.Fatal(err)
	}
	var token [1]byte
	_, err := io.ReadFull(os.Stdin, token[:])
	t.Fatalf("the SIGKILL gate unexpectedly returned: %v", err)
}

func TestThermalRestartAfterOwnerSIGKILL(t *testing.T) {
	for _, test := range []struct {
		name   string
		record string
		issue  Issue
	}{
		{"before fault publication", "no", SupervisionInterrupted},
		{"after fault publication", "yes", CriticalTemperature},
		{"after late fan stop", "fan", FanTooSlow},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := testRestartPath(t)
			directory := openTestRestartDirectory(t, path)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestThermalRestartWriter$")
			cmd.Env = append(os.Environ(), restartFixtureEnv+"="+path, restartRecordEnv+"="+test.record)
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			var token [1]byte
			if _, err := io.ReadFull(out, token[:]); err != nil || token[0] != 'R' {
				t.Fatalf("writer did not reach its interruption gate: %v", err)
			}
			if _, err := RecoverRestartDecision(directory); !errors.Is(err, revisionstore.ErrBusy) {
				t.Fatalf("recovery read while the owner was live: %v", err)
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			var exit *exec.ExitError
			if err := cmd.Wait(); !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("writer was not killed: %v", err)
			}
			got, err := RecoverRestartDecision(directory)
			if want := (Decision{ShutdownRequired, test.issue}); err != nil || got != want {
				t.Fatalf("restart got %+v, %v, want %+v", got, err, want)
			}
			profile, _ := fixture()
			if replacement, err := StartRestartGuard(directory, profile); !errors.Is(err, revisionstore.ErrConflict) || replacement != nil {
				t.Fatalf("an existing record allowed a new guard: %v", err)
			}
			after, err := RecoverRestartDecision(directory)
			if err != nil || after != got {
				t.Fatalf("restart changed the retained decision: %+v, %v", after, err)
			}
		})
	}
}

func TestThermalRestartRetainsReviewAfterPublicationFailure(t *testing.T) {
	path := testRestartPath(t)
	directory := openTestRestartDirectory(t, path)
	profile, sample := fixture()
	guard := startTestRestartGuard(t, directory, profile)
	sample.Controller.Value = false
	want := Decision{ShutdownRequired, ControllerFault}
	requireDecision(t, guard.Observe(current, sample), want)
	stage := filepath.Join(path, restartPendingName)
	if err := os.WriteFile(stage, []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := guard.RecordShutdown(); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("publication with pending evidence: %v", err)
	}
	requireDecision(t, guard.Admit(current, Snapshot{}), want)
	if bytes, err := os.ReadFile(stage); err != nil || string(bytes) != "partial" {
		t.Fatalf("pending evidence changed: %v", err)
	}
	if err := os.Remove(stage); err != nil {
		t.Fatal(err)
	}
	if err := guard.RecordShutdown(); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("failed publication was retried after removing its obstruction: %v", err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := RecoverRestartDecision(directory)
	if err != nil || got != (Decision{ShutdownRequired, SupervisionInterrupted}) {
		t.Fatalf("unsaved evidence did not retain shutdown: %+v, %v", got, err)
	}
}

func TestThermalRestartRetainsExpiredCoolingDecision(t *testing.T) {
	directory := openTestRestartDirectory(t, testRestartPath(t))
	profile, _ := fixture()
	profile.MaximumAge = 2 * profile.MaximumWarningDuration
	guard := startTestRestartGuard(t, directory, profile)
	warm := profile.Temperatures[SoC].WarningMilliC
	requireDecision(t, guard.Admit(0, coolingSampleAt(0, warm-1)), Decision{Action: Ready})
	requireDecision(t, guard.Observe(0, coolingSampleAt(0, warm)), Decision{CoolingRequired, TemperatureWarning})
	deadline := profile.MaximumWarningDuration
	want := Decision{ShutdownRequired, TemperatureWarning | CoolingRecoveryExpired}
	requireDecision(t, guard.Observe(deadline, coolingSampleAt(deadline, warm)), want)
	if err := guard.RecordShutdown(); err != nil {
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := RecoverRestartDecision(directory); err != nil || got != want {
		t.Fatalf("restart got %+v, %v, want %+v", got, err, want)
	}
}

func TestThermalRestartRetainsTimerDecision(t *testing.T) {
	directory := openTestRestartDirectory(t, testRestartPath(t))
	profile, _ := fixture()
	profile.MaximumWarningDuration = profile.MaximumAge
	guard := startTestRestartGuard(t, directory, profile)
	warm := profile.Temperatures[SoC].WarningMilliC
	requireDecision(t, guard.Admit(0, coolingSampleAt(0, warm-1)), Decision{Action: Ready})
	requireDecision(t, guard.Observe(0, coolingSampleAt(0, warm)), Decision{CoolingRequired, TemperatureWarning})
	deadline, scheduled := guard.AssessmentDeadline()
	if !scheduled || deadline != profile.MaximumAge {
		t.Fatalf("guard deadline %s, scheduled %v", deadline, scheduled)
	}
	got, expired := guard.CheckAssessmentDeadline(deadline)
	if !expired {
		t.Fatal("guard did not stop on the operating deadline")
	}
	want := Decision{ShutdownRequired, CoolingRecoveryExpired | ObservationDeadlineExpired}
	requireDecision(t, got, want)
	if err := guard.RecordShutdown(); err != nil {
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if retained, err := RecoverRestartDecision(directory); err != nil || retained != want {
		t.Fatalf("restart got %+v, %v, want %+v", retained, err, want)
	}
}

func TestThermalRestartLateReadingCannotExtendExpiredAdmission(t *testing.T) {
	directory := openTestRestartDirectory(t, testRestartPath(t))
	profile, _ := fixture()
	guard := startTestRestartGuard(t, directory, profile)
	normal := profile.Temperatures[SoC].WarningMilliC - 1
	requireDecision(t, guard.Admit(0, coolingSampleAt(0, normal)), Decision{Action: Ready})
	deadline := profile.MaximumAge
	requireDecision(t, guard.Observe(deadline, coolingSampleAt(deadline, normal)), Decision{Action: Ready})
	late := 2*deadline + time.Nanosecond
	want := Decision{ShutdownRequired, ObservationDeadlineExpired}
	requireDecision(t, guard.Observe(late, coolingSampleAt(late, normal)), want)
	if got, expired := guard.CheckAssessmentDeadline(late); !expired || got != want {
		t.Fatalf("timer got %+v, expired %v, want %+v", got, expired, want)
	}
	if err := guard.RecordShutdown(); err != nil {
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	if retained, err := RecoverRestartDecision(directory); err != nil || retained != want {
		t.Fatalf("restart got %+v, %v, want %+v", retained, err, want)
	}
}

func TestThermalRestartRejectsDifferentBootAndInvalidRecord(t *testing.T) {
	boot, err := bootidentity.Read()
	if err != nil {
		t.Fatal(err)
	}
	otherBoot := "12345678-1234-1234-1234-123456789abc"
	if boot == otherBoot {
		otherBoot = "23456789-2345-2345-2345-23456789abcd"
	}
	for _, test := range []struct {
		name string
		json string
		want error
	}{
		{"empty", "", revisionstore.ErrNotInitialized},
		{"different boot", fmt.Sprintf(`{"revision":2,"boot_id":%q,"shutdown_issues":32}`, otherBoot), ErrRestartBootMismatch},
		{"missing issue flags", fmt.Sprintf(`{"revision":1,"boot_id":%q}`, boot), revisionstore.ErrInvalid},
		{"unknown flags", fmt.Sprintf(`{"revision":2,"boot_id":%q,"shutdown_issues":4096}`, boot), revisionstore.ErrInvalid},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := testRestartPath(t)
			directory := openTestRestartDirectory(t, path)
			if test.json != "" {
				if err := os.WriteFile(filepath.Join(path, restartCurrentName), []byte(test.json), 0600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := RecoverRestartDecision(directory)
			if !errors.Is(err, test.want) || got != (Decision{ShutdownRequired, SupervisionInterrupted}) {
				t.Fatalf("got %+v, %v, want conservative shutdown and %v", got, err, test.want)
			}
		})
	}
}

func TestThermalRestartRetainsTachometerStall(t *testing.T) {
	profile, normal := tachSample(current, 30)
	directory := openTestRestartDirectory(t, testRestartPath(t))
	guard := startTestRestartGuard(t, directory, profile)
	requireDecision(t, guard.Admit(current, normal), Decision{Action: Ready})
	_, stopped := tachSample(current+time.Second, 0)
	want := Decision{ShutdownRequired, FanTooSlow}
	requireDecision(t, guard.Observe(current+time.Second, stopped), want)
	_, restored := tachSample(current+2*time.Second, 30)
	requireDecision(t, guard.Admit(current+2*time.Second, restored), want)
	if err := guard.RecordShutdown(); err != nil {
		t.Fatal(err)
	}
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	recovered, err := RecoverRestartDecision(directory)
	if err != nil {
		t.Fatal(err)
	}
	requireDecision(t, recovered, want)
}
