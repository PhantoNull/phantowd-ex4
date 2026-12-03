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
