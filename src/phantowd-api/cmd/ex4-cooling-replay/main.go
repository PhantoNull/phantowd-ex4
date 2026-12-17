// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Command ex4-cooling-replay checks a single-boot trace against RC0's cooling policy.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/configjson"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/thermalpolicy"
)

const maxTraceBytes = 1 << 20

var traceKeys = map[string]bool{
	"gpio_line_offset": true, "gpio_timestamp_error_ns": true,
	"start_seqno": true, "end_seqno": true, "gpio_v2_events_base64": true,
	"format": true, "profile": true, "steps": true,
	"temperatures": true, "soc": true, "thermistor_1": true, "thermistor_2": true,
	"minimum_millicelsius": true, "warning_millicelsius": true,
	"shutdown_millicelsius": true, "maximum_millicelsius": true,
	"minimum_fan_rpm": true, "maximum_fan_rpm": true, "fan_pulses_per_revolution": true,
	"maximum_fan_pulse_silence_ns": true, "last_pulse_earliest_ns": true, "last_pulse_latest_ns": true,
	"tachometer": true, "continuous": true, "pulses": true,
	"start_earliest_ns": true, "start_latest_ns": true, "end_earliest_ns": true, "end_latest_ns": true,
	"maximum_age_ns": true, "maximum_skew_ns": true, "maximum_warning_duration_ns": true,
	"at_ns": true, "operation": true, "fan": true, "controller": true,
	"earliest_ns": true, "latest_ns": true, "value": true,
	"expected": true, "action": true, "issues": true,
}

var sources = map[string]thermalpolicy.TemperatureSource{
	"soc": thermalpolicy.SoC, "thermistor_1": thermalpolicy.Thermistor1, "thermistor_2": thermalpolicy.Thermistor2,
}

type limits struct {
	Minimum  *int32 `json:"minimum_millicelsius"`
	Warning  *int32 `json:"warning_millicelsius"`
	Shutdown *int32 `json:"shutdown_millicelsius"`
	Maximum  *int32 `json:"maximum_millicelsius"`
}

type profile struct {
	GPIOLine            *uint32           `json:"gpio_line_offset"`
	GPIOErrorNS         *time.Duration    `json:"gpio_timestamp_error_ns"`
	MaximumSilenceNS    *time.Duration    `json:"maximum_fan_pulse_silence_ns"`
	PulsesPerRevolution *uint32           `json:"fan_pulses_per_revolution"`
	Temperatures        map[string]limits `json:"temperatures"`
	MinimumFanRPM       uint32            `json:"minimum_fan_rpm"`
	MaximumFanRPM       uint32            `json:"maximum_fan_rpm"`
	MaximumAgeNS        time.Duration     `json:"maximum_age_ns"`
	MaximumSkewNS       time.Duration     `json:"maximum_skew_ns"`
	MaximumWarningNS    time.Duration     `json:"maximum_warning_duration_ns"`
}

func (p profile) supervisor() (*thermalpolicy.Supervisor, error) {
	policy := thermalpolicy.Profile{
		Temperatures:  make(map[thermalpolicy.TemperatureSource]thermalpolicy.TemperatureLimits),
		MinimumFanRPM: p.MinimumFanRPM, MaximumFanRPM: p.MaximumFanRPM,
		MaximumAge: p.MaximumAgeNS, MaximumSkew: p.MaximumSkewNS, MaximumWarningDuration: p.MaximumWarningNS,
	}
	if p.GPIOLine != nil || p.GPIOErrorNS != nil {
		if p.PulsesPerRevolution == nil || p.GPIOLine == nil || p.GPIOErrorNS == nil || *p.GPIOErrorNS < 0 || *p.GPIOErrorNS > p.MaximumAgeNS {
			return nil, errors.New("GPIO replay requires a calibrated line and time uncertainty")
		}
	}
	if p.PulsesPerRevolution != nil || p.MaximumSilenceNS != nil {
		if p.PulsesPerRevolution == nil || *p.PulsesPerRevolution == 0 || p.MaximumSilenceNS == nil || *p.MaximumSilenceNS <= 0 {
			return nil, errors.New("tachometer requires positive pulses per revolution and silence limit")
		}
		policy.FanPulsesPerRevolution = *p.PulsesPerRevolution
		policy.MaximumFanPulseSilence = *p.MaximumSilenceNS
	}
	for name, limit := range p.Temperatures {
		source, ok := sources[name]
		if !ok || limit.Minimum == nil || limit.Warning == nil || limit.Shutdown == nil || limit.Maximum == nil {
			return nil, errors.New("incomplete or unknown temperature profile")
		}
		policy.Temperatures[source] = thermalpolicy.TemperatureLimits{
			MinimumMilliC: *limit.Minimum, WarningMilliC: *limit.Warning,
			ShutdownMilliC: *limit.Shutdown, MaximumMilliC: *limit.Maximum,
		}
	}
	return thermalpolicy.NewSupervisor(policy)
}

type reading[T any] struct {
	EarliestNS *time.Duration `json:"earliest_ns"`
	LatestNS   *time.Duration `json:"latest_ns"`
	Value      *T             `json:"value"`
}

func (r *reading[T]) observation() (*thermalpolicy.Reading[T], error) {
	if r == nil {
		return nil, nil
	}
	if r.EarliestNS == nil || r.LatestNS == nil || r.Value == nil {
		return nil, errors.New("an observation requires a value and both acquisition bounds")
	}
	return &thermalpolicy.Reading[T]{
		Window: &thermalpolicy.AcquisitionWindow{Earliest: *r.EarliestNS, Latest: *r.LatestNS},
		Value:  *r.Value,
	}, nil
}

type outcome struct {
	Action string   `json:"action"`
	Issues []string `json:"issues"`
}

type tachometer struct {
	Events        *string        `json:"gpio_v2_events_base64"`
	StartSequence *uint32        `json:"start_seqno"`
	EndSequence   *uint32        `json:"end_seqno"`
	LastEarliest  *time.Duration `json:"last_pulse_earliest_ns"`
	LastLatest    *time.Duration `json:"last_pulse_latest_ns"`
	StartEarliest *time.Duration `json:"start_earliest_ns"`
	StartLatest   *time.Duration `json:"start_latest_ns"`
	EndEarliest   *time.Duration `json:"end_earliest_ns"`
	EndLatest     *time.Duration `json:"end_latest_ns"`
	Pulses        *uint32        `json:"pulses"`
	Continuous    *bool          `json:"continuous"`
}

type step struct {
	Tachometer   *tachometer               `json:"tachometer"`
	AtNS         *time.Duration            `json:"at_ns"`
	Operation    string                    `json:"operation"`
	Temperatures map[string]reading[int32] `json:"temperatures"`
	Fan          *reading[uint32]          `json:"fan"`
	Controller   *reading[bool]            `json:"controller"`
	Expected     outcome                   `json:"expected"`
}

func (s step) observations(profile profile) (thermalpolicy.Snapshot, error) {
	var snapshot thermalpolicy.Snapshot
	var err error
	if (s.Fan != nil && profile.PulsesPerRevolution != nil) || (s.Tachometer != nil && profile.PulsesPerRevolution == nil) {
		return snapshot, errors.New("fan observation conflicts with the selected source")
	}
	if t := s.Tachometer; t != nil {
		if t.StartEarliest == nil || t.StartLatest == nil || t.EndEarliest == nil || t.EndLatest == nil || t.Continuous == nil {
			return snapshot, errors.New("tachometer requires continuity and both time windows")
		}
		snapshot.Tachometer = &thermalpolicy.TachometerCapture{
			Start:      &thermalpolicy.AcquisitionWindow{Earliest: *t.StartEarliest, Latest: *t.StartLatest},
			End:        &thermalpolicy.AcquisitionWindow{Earliest: *t.EndEarliest, Latest: *t.EndLatest},
			Continuous: *t.Continuous,
		}
		if profile.GPIOLine != nil {
			if err := t.recordedGPIO(profile, snapshot.Tachometer); err != nil {
				return snapshot, err
			}
		} else {
			if t.Pulses == nil || t.Events != nil || t.StartSequence != nil || t.EndSequence != nil {
				return snapshot, errors.New("expected only a tachometer count and last edge bounds")
			}
			snapshot.Tachometer.Pulses = *t.Pulses
			if *t.Pulses > 0 {
				if t.LastEarliest == nil || t.LastLatest == nil {
					return snapshot, errors.New("positive count requires the last pulse window")
				}
				snapshot.Tachometer.LastPulse = &thermalpolicy.AcquisitionWindow{Earliest: *t.LastEarliest, Latest: *t.LastLatest}
			} else if t.LastEarliest != nil || t.LastLatest != nil {
				return snapshot, errors.New("zero count conflicts with a last pulse")
			}
		}
	}
	snapshot.Fan, err = s.Fan.observation()
	if err != nil {
		return snapshot, err
	}
	snapshot.Controller, err = s.Controller.observation()
	if err != nil {
		return snapshot, err
	}
	snapshot.Temperatures = make(map[thermalpolicy.TemperatureSource]thermalpolicy.Reading[int32])
	for name, value := range s.Temperatures {
		if _, selected := profile.Temperatures[name]; !selected {
			return snapshot, errors.New("temperature observation is outside the profile")
		}
		sample, err := value.observation()
		if err != nil {
			return snapshot, err
		}
		snapshot.Temperatures[sources[name]] = *sample
	}
	return snapshot, nil
}

var actions = [...]string{
	thermalpolicy.Hold: "hold", thermalpolicy.Ready: "ready",
	thermalpolicy.CoolingRequired: "cooling_required", thermalpolicy.ShutdownRequired: "shutdown_required",
}

var issues = []struct {
	flag thermalpolicy.Issue
	name string
}{
	{thermalpolicy.InvalidInput, "invalid_input"},
	{thermalpolicy.TemperatureUnavailable, "temperature_unavailable"},
	{thermalpolicy.ControllerUnavailable, "controller_unavailable"},
	{thermalpolicy.FanUnavailable, "fan_unavailable"},
	{thermalpolicy.TemperatureWarning, "temperature_warning"},
	{thermalpolicy.CriticalTemperature, "critical_temperature"},
	{thermalpolicy.ControllerFault, "controller_fault"},
	{thermalpolicy.FanTooSlow, "fan_too_slow"},
	{thermalpolicy.ObservationsSeparated, "observations_separated"},
	{thermalpolicy.SupervisionInterrupted, "supervision_interrupted"},
	{thermalpolicy.CoolingRecoveryExpired, "cooling_recovery_expired"},
	{thermalpolicy.ObservationDeadlineExpired, "observation_deadline_expired"},
}

func describe(decision thermalpolicy.Decision) (outcome, error) {
	if int(decision.Action) >= len(actions) || actions[decision.Action] == "" {
		return outcome{}, errors.New("unknown cooling decision")
	}
	result := outcome{Action: actions[decision.Action], Issues: []string{}}
	for _, issue := range issues {
		if decision.Issues&issue.flag != 0 {
			result.Issues = append(result.Issues, issue.name)
			decision.Issues &^= issue.flag
		}
	}
	if decision.Issues != 0 {
		return outcome{}, errors.New("unknown cooling issue")
	}
	slices.Sort(result.Issues)
	return result, nil
}

type result struct {
	Step    int             `json:"step"`
	Outcome outcome         `json:"outcome"`
	Matched bool            `json:"matched"`
	Expiry  *deadlineExpiry `json:"expiry,omitempty"`
}

type deadlineExpiry struct {
	DeadlineNS time.Duration `json:"deadline_ns"`
	DispatchNS time.Duration `json:"dispatch_ns"`
}

func replay(input io.Reader, output io.Writer) (bool, error) {
	data, err := io.ReadAll(io.LimitReader(input, maxTraceBytes+1))
	if err != nil || len(data) > maxTraceBytes {
		return false, errors.New("cannot read bounded cooling trace")
	}
	var trace struct {
		Format  string  `json:"format"`
		Profile profile `json:"profile"`
		Steps   []step  `json:"steps"`
	}
	if err := configjson.Decode(bytes.NewReader(data), &trace, maxTraceBytes, 8, traceKeys); err != nil {
		return false, err
	}
	if trace.Format != "phantowd-ex4-cooling-trace-v1" || len(trace.Steps) == 0 {
		return false, errors.New("expected a version 1 cooling trace with explicit steps")
	}
	supervisor, err := trace.Profile.supervisor()
	if err != nil {
		return false, err
	}
	results := make([]result, 0, len(trace.Steps))
	matched := true
	for i, step := range trace.Steps {
		if step.AtNS == nil || step.Expected.Issues == nil || !slices.Contains(actions[:], step.Expected.Action) {
			return false, fmt.Errorf("step %d requires an assessment time and expected outcome", i+1)
		}
		snapshot, err := step.observations(trace.Profile)
		if err != nil {
			return false, fmt.Errorf("step %d: %w", i+1, err)
		}
		var decision thermalpolicy.Decision
		var expiry *deadlineExpiry
		switch step.Operation {
		case "observe":
			decision = supervisor.Observe(*step.AtNS, snapshot)
		case "admit":
			decision = supervisor.Admit(*step.AtNS, snapshot)
		case "expire":
			if len(snapshot.Temperatures) != 0 || snapshot.Fan != nil || snapshot.Tachometer != nil || snapshot.Controller != nil {
				return false, fmt.Errorf("step %d cannot supply observations during a deadline check", i+1)
			}
			deadline, scheduled := supervisor.AssessmentDeadline()
			if !scheduled || *step.AtNS < deadline {
				return false, fmt.Errorf("step %d does not reach a pending operating deadline", i+1)
			}
			var expired bool
			decision, expired = supervisor.CheckAssessmentDeadline(*step.AtNS)
			if !expired {
				return false, fmt.Errorf("step %d does not reach an operating shutdown decision", i+1)
			}
			expiry = &deadlineExpiry{DeadlineNS: deadline, DispatchNS: *step.AtNS}
		default:
			return false, fmt.Errorf("step %d requires observe, admit or expire", i+1)
		}
		got, err := describe(decision)
		if err != nil {
			return false, err
		}
		slices.Sort(step.Expected.Issues)
		agreed := got.Action == step.Expected.Action && slices.Equal(got.Issues, step.Expected.Issues)
		matched = matched && agreed
		results = append(results, result{Step: i + 1, Outcome: got, Matched: agreed, Expiry: expiry})
	}
	return matched, json.NewEncoder(output).Encode(struct {
		Format            string   `json:"format"`
		TraceSHA256       string   `json:"trace_sha256"`
		Matched           bool     `json:"matched"`
		HardwareQualified bool     `json:"hardware_qualified"`
		Results           []result `json:"results"`
	}{
		Format: "phantowd-ex4-cooling-replay-v1", TraceSHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
		Matched: matched, HardwareQualified: false, Results: results,
	})
}

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: ex4-cooling-replay < trace.json")
		os.Exit(2)
	}
	matched, err := replay(os.Stdin, os.Stdout)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if !matched {
		os.Exit(1)
	}
}
