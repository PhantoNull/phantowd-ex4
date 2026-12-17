// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"strings"
	"testing"
)

func TestFixtureSocketTable(t *testing.T) {
	const (
		header = "  sl  local_address rem_address st\n"
		listen = "   0: 0100007F:480B 00000000:0000 0A\n"
		closed = "   1: 0100007F:480B 0100007F:CD28 06\n"
		wild   = "   2: 00000000:480B 00000000:0000 0A\n"
		ipv6   = "   3: 00000000000000000000000001000000:480B 00000000000000000000000000000000:0000 0A\n"
		udp    = "   4: 00000000:006F 00000000:0000 07\n"
		udp6   = "   5: 00000000000000000000000000000000:006F 00000000000000000000000000000000:0000 07\n"
	)
	for _, trial := range []struct {
		name  string
		table string
		tcp   bool
		want  string
		ok    bool
	}{
		{"loopback listener with closed connection", header + listen + closed, true, coolingHTTPSProcEndpoint, true},
		{"closed connections only", header + closed, true, "", true},
		{"empty UDP table", header, false, "", true},
		{"missing required HTTPS", header + closed, true, coolingHTTPSProcEndpoint, false},
		{"duplicate listener", header + listen + listen, true, coolingHTTPSProcEndpoint, false},
		{"wildcard instead of loopback", header + wild, true, coolingHTTPSProcEndpoint, false},
		{"unexpected IPv6 HTTPS", header + ipv6, true, "", false},
		{"unexpected UDP port", header + udp, false, "", false},
		{"unexpected IPv6 UDP port", header + udp6, false, "", false},
		{"missing table header", "", true, "", false},
		{"truncated row", header + "0: 0100007F:480B\n", true, "", false},
		{"malformed socket state", header + "0: 0100007F:480B 00000000:0000 YY\n", true, "", false},
		{"too many rows", header + strings.Repeat(closed, 8193), true, "", false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			if err := checkFixtureSocketTable(strings.NewReader(trial.table), trial.tcp, trial.want); (err == nil) != trial.ok {
				t.Fatalf("census success = %t, want %t (error: %v)", err == nil, trial.ok, err)
			}
		})
	}
}
