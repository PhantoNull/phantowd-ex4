// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestReplayGPIOEvents(t *testing.T) {
	raw, err := os.ReadFile("testdata/synthetic-fan.json")
	if err != nil {
		t.Fatal(err)
	}
	// One synthetic single-line request, capture already running at sequence 40.
	header, _, ok := strings.Cut(string(raw), `"steps": [`)
	if !ok {
		t.Fatal("missing example header")
	}
	header = strings.Replace(header, `"profile": {`, `"profile": {"gpio_line_offset":7,"gpio_timestamp_error_ns":1000,`, 1)
	events := func(start uint64, prior uint32) []byte {
		var buf bytes.Buffer
		for i := uint32(1); i <= 30; i++ {
			for _, v := range []any{start + uint64(i)*33000000, uint32(1), uint32(7), prior + i, prior + i, [6]uint32{}} {
				if err := binary.Write(&buf, binary.LittleEndian, v); err != nil {
					t.Fatal(err)
				}
			}
		}
		return buf.Bytes()
	}
	step := func(op string, start int, prior, end uint32, data []byte, action, issues string) string {
		return fmt.Sprintf(`{"at_ns":%[1]d,"operation":"%[2]s",
  "temperatures":{"soc":{"earliest_ns":%[1]d,"latest_ns":%[1]d,"value":40000}},
  "controller":{"earliest_ns":%[1]d,"latest_ns":%[1]d,"value":true},
  "tachometer":{"start_earliest_ns":%[3]d,"start_latest_ns":%[3]d,"end_earliest_ns":%[1]d,"end_latest_ns":%[1]d,
  "continuous":true,"start_seqno":%[4]d,"end_seqno":%[5]d,"gpio_v2_events_base64":"%[6]s"},
  "expected":{"action":"%[7]s","issues":[%[8]s]}}`, start+1000000000, op, start, prior, end, base64.StdEncoding.EncodeToString(data), action, issues)
	}
	first := step("admit", 0, 40, 70, events(0, 40), "ready", "")
	for _, tc := range []struct {
		name  string
		edit  func([]byte) []byte
		end   uint32
		issue string
	}{
		{"healthy", nil, 100, ""},
		{"verified empty", func([]byte) []byte { return nil }, 70, "fan_too_slow"},
		{"missing first", func(b []byte) []byte { return b[48:] }, 100, "fan_unavailable"},
		{"missing last", func(b []byte) []byte { return b[:len(b)-48] }, 100, "fan_unavailable"},
		{"missing middle", func(b []byte) []byte { return append(b[:48], b[96:]...) }, 100, "fan_unavailable"},
		{"duplicate", func(b []byte) []byte { copy(b[48:96], b[:48]); return b }, 100, "fan_unavailable"},
		{"backwards time", func(b []byte) []byte { copy(b[48:56], b[:8]); return b }, 100, "fan_unavailable"},
		{"wrong line", func(b []byte) []byte { b[12]++; return b }, 100, "fan_unavailable"},
		{"falling", func(b []byte) []byte { b[8] = 2; return b }, 100, "fan_unavailable"},
		{"line sequence mismatch", func(b []byte) []byte { b[20]++; return b }, 100, "fan_unavailable"},
		{"nonzero reserved", func(b []byte) []byte { b[47] = 1; return b }, 100, "fan_unavailable"},
		{"timestamp overflow", func(b []byte) []byte { b[7] = 255; return b }, 100, "fan_unavailable"},
		{"underrun", func(b []byte) []byte { clear(b[:8]); return b }, 100, "fan_unavailable"},
		{"partial record", func(b []byte) []byte { return b[:len(b)-1] }, 100, "fan_unavailable"},
		{"sequence regressed", nil, 69, "fan_unavailable"},
		{"stopped then recovered", func(b []byte) []byte {
			for i := 0; i < 10; i++ {
				binary.LittleEndian.PutUint64(b[i*48:], 1000000000+uint64(i+1)*20000000)
			}
			return b
		}, 100, "fan_too_slow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := events(1000000000, 70)
			if tc.edit != nil {
				data = tc.edit(data)
			}
			action, issues := "ready", ""
			if tc.issue != "" {
				action = "shutdown_required"
				issues = fmt.Sprintf("%q", tc.issue)
			}
			trace := header + `"steps":[` + first + "," + step("observe", 1000000000, 70, tc.end, data, action, issues) + "]}"
			var out bytes.Buffer
			if ok, err := replay(strings.NewReader(trace), &out); err != nil || !ok || !strings.Contains(out.String(), `"hardware_qualified":false`) {
				t.Fatalf("replay: %v %s", err, out.Bytes())
			}
		})
	}
	for _, tc := range []struct {
		name   string
		offset int
		seq    uint32
		delay  uint64
		issue  string
	}{
		{"split stop", 0, 70, 95000000, "fan_too_slow"},
		{"split uncertain", 0, 70, 90000000, "fan_unavailable"},
		{"unobserved gap", 1, 70, 95000000, "fan_unavailable"},
		{"lost boundary event", 0, 71, 33000000, "fan_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := events(1000000000, tc.seq)
			for i := 0; i < 30; i++ {
				binary.LittleEndian.PutUint64(data[i*48:], 1000000000+tc.delay+uint64(i)*30000000)
			}
			next := step("observe", 1000000000+tc.offset, tc.seq, tc.seq+30, data, "shutdown_required", fmt.Sprintf("%q", tc.issue))
			trace := header + `"steps":[` + first + "," + next + "]}"
			var out bytes.Buffer
			if ok, err := replay(strings.NewReader(trace), &out); err != nil || !ok {
				t.Fatalf("replay: %v %s", err, out.Bytes())
			}
		})
	}
	valid := header + `"steps":[` + first + "]}"
	for _, tc := range []struct{ name, old, new string }{
		{"no line", `"gpio_line_offset":7,`, ""},
		{"no error bound", `"gpio_timestamp_error_ns":1000,`, ""},
		{"no opening sequence", `"start_seqno":40,`, ""},
		{"negative error", `"gpio_timestamp_error_ns":1000`, `"gpio_timestamp_error_ns":-1`},
		{"mixed sources", `"continuous":true`, `"continuous":true,"pulses":30`},
		{"missing recorded data", `"gpio_v2_events_base64":"`, `"gpio_v2_events_base64":"!`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			modified := strings.Replace(valid, tc.old, tc.new, 1)
			if ok, err := replay(strings.NewReader(modified), &out); modified == valid || ok || err == nil || out.Len() != 0 {
				t.Fatal("malformed trace accepted")
			}
		})
	}
}
