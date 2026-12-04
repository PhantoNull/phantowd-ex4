// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func syntheticTrace(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/synthetic-warning.json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestReplayWarningRecoveryAndLatchedShutdown(t *testing.T) {
	trace := syntheticTrace(t)
	var output bytes.Buffer
	ok, err := replay(bytes.NewReader(trace), &output)
	if err != nil || !ok {
		t.Fatalf("replay did not match: %v, %s", err, output.Bytes())
	}
	var report struct {
		TraceSHA256       string   `json:"trace_sha256"`
		HardwareQualified bool     `json:"hardware_qualified"`
		Results           []result `json:"results"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.TraceSHA256 != fmt.Sprintf("%x", sha256.Sum256(trace)) || report.HardwareQualified || len(report.Results) != 8 {
		t.Fatalf("wrong replay scope or provenance: %+v", report)
	}
	results := report.Results
	if results[3].Outcome.Action != "cooling_required" || results[4].Outcome.Action != "ready" ||
		results[6].Outcome.Action != "shutdown_required" || results[7].Outcome.Action != "shutdown_required" {
		t.Fatalf("wrong recovery or shutdown sequence: %+v", results)
	}
}

func TestReplaySeparatesMismatchesFromInvalidRecords(t *testing.T) {
	trace := string(syntheticTrace(t))
	for _, tc := range []struct {
		name, input string
		malformed   bool
	}{
		{"wrong expected issue", strings.Replace(trace, "fan_unavailable", "fan_too_slow", 1), false},
		{"unknown sampling field", strings.Replace(trace, "\"latest_ns\"", "\"last_ns\"", 1), true},
		{"missing window bound", strings.Replace(trace, "\"latest_ns\": 10000000000, ", "", 1), true},
		{"duplicate assessment time", strings.Replace(trace, "\"at_ns\": 0", "\"at_ns\": 1, \"at_ns\": 0", 1), true},
		{"unselected temperature", strings.Replace(trace, "\"soc\": {\n", "\"thermistor_1\": {\n", 1), true},
		{"missing calibration", strings.Replace(trace, "\"minimum_millicelsius\": -10000,", "", 1), true},
		{"excess input", strings.Repeat(" ", maxTraceBytes+1), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			ok, err := replay(strings.NewReader(tc.input), &output)
			if ok || (err != nil) != tc.malformed || (output.Len() == 0) != tc.malformed {
				t.Fatalf("wrong failure class: %v, %v, %s", ok, err, output.Bytes())
			}
			if !tc.malformed && !bytes.Contains(output.Bytes(), []byte(`"matched":false`)) {
				t.Fatalf("missing mismatch evidence: %s", output.Bytes())
			}
		})
	}
}

func TestReplayCanCheckAnOperatingDeadlineWithoutNewReadings(t *testing.T) {
	var trace struct {
		Format  string            `json:"format"`
		Profile json.RawMessage   `json:"profile"`
		Steps   []json.RawMessage `json:"steps"`
	}
	if err := json.Unmarshal(syntheticTrace(t), &trace); err != nil {
		t.Fatal(err)
	}
	deadline := 11500 * time.Millisecond
	expected := outcome{Action: "shutdown_required", Issues: []string{"observation_deadline_expired"}}
	expiry := map[string]any{"at_ns": deadline, "operation": "expire", "expected": expected}
	var fresh map[string]any
	if err := json.Unmarshal(trace.Steps[2], &fresh); err != nil {
		t.Fatal(err)
	}
	fresh["at_ns"] = 12 * time.Second
	fresh["expected"] = expected
	rawFresh, err := json.Marshal(fresh)
	if err != nil {
		t.Fatal(err)
	}
	trace.Steps = append(trace.Steps[:2], nil, rawFresh)
	check := func(wantError bool) {
		t.Helper()
		rawExpiry, err := json.Marshal(expiry)
		if err != nil {
			t.Fatal(err)
		}
		trace.Steps[2] = rawExpiry
		data, err := json.Marshal(trace)
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		ok, err := replay(bytes.NewReader(data), &output)
		if ok == wantError || (err != nil) != wantError {
			t.Fatalf("unexpected deadline replay outcome: %v, %v, %s", ok, err, output.Bytes())
		}
		if !wantError {
			var report struct {
				Results []result `json:"results"`
			}
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			want := deadlineExpiry{DeadlineNS: deadline, DispatchNS: expiry["at_ns"].(time.Duration)}
			if len(report.Results) != 4 || report.Results[2].Expiry == nil || *report.Results[2].Expiry != want || report.Results[3].Expiry != nil {
				t.Fatalf("unexpected expiry timing evidence: %s", output.Bytes())
			}
		}
	}
	check(false)
	expiry["at_ns"] = deadline + time.Nanosecond
	check(false)
	expiry["at_ns"] = deadline - time.Nanosecond
	check(true)
	expiry["at_ns"] = deadline
	expiry["fan"] = fresh["fan"]
	check(true)
}

func TestReplayRejectsALateAssessmentWithoutAnExplicitExpiryStep(t *testing.T) {
	var trace struct {
		Format  string            `json:"format"`
		Profile json.RawMessage   `json:"profile"`
		Steps   []json.RawMessage `json:"steps"`
	}
	if err := json.Unmarshal(syntheticTrace(t), &trace); err != nil {
		t.Fatal(err)
	}
	// All these readings are individually current when assessed. They arrive
	// after the previous admitted snapshot's 11.5 s freshness limit.
	trace.Steps = append(trace.Steps[:2], json.RawMessage(`{
		"at_ns": 11500000001,
		"operation": "observe",
		"temperatures": {"soc": {"earliest_ns": 11500000001, "latest_ns": 11500000001, "value": 40000}},
		"fan": {"earliest_ns": 11500000001, "latest_ns": 11500000001, "value": 1500},
		"controller": {"earliest_ns": 11500000001, "latest_ns": 11500000001, "value": true},
		"expected": {"action": "shutdown_required", "issues": ["observation_deadline_expired"]}
	}`))
	data, err := json.Marshal(trace)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if ok, err := replay(bytes.NewReader(data), &output); err != nil || !ok {
		t.Fatalf("replay did not report the missed deadline: %v, %v, %s", ok, err, output.Bytes())
	}
}

func TestReplayDoesNotCountLatchedShutdownAsAnotherExpiry(t *testing.T) {
	var trace struct {
		Format  string            `json:"format"`
		Profile json.RawMessage   `json:"profile"`
		Steps   []json.RawMessage `json:"steps"`
	}
	if err := json.Unmarshal(syntheticTrace(t), &trace); err != nil {
		t.Fatal(err)
	}
	trace.Steps = append(trace.Steps, json.RawMessage(`{
		"at_ns": 16000000000,
		"operation": "expire",
		"expected": {"action": "shutdown_required", "issues": ["temperature_warning", "cooling_recovery_expired"]}
	}`))
	data, err := json.Marshal(trace)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if ok, err := replay(bytes.NewReader(data), &output); ok || err == nil || output.Len() != 0 {
		t.Fatalf("latched shutdown was reported as another expiry: %v, %v, %s", ok, err, output.Bytes())
	}
}
