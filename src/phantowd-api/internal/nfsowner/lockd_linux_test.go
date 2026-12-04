// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestScanLockdSocket(t *testing.T) {
	const header = "sl local_address rem_address st\n"
	const tcp = "0: 00000000:4E51 00000000:0000 0A\n"
	const udp = "0: 00000000000000000000000000000000:4E51 00000000000000000000000000000000:0000 07\n"
	for _, trial := range []struct {
		name        string
		rows        string
		addressSize int
		udp         bool
		valid       bool
	}{
		{"wildcard TCP with old connection", tcp + "1: 010200C0:4E51 020200C0:4321 06\n", 8, false, true},
		{"wildcard IPv6 UDP", udp, 32, true, true},
		{"configured port absent", strings.Replace(tcp, "4E51", "B042", 1), 8, false, false},
		{"duplicate listener", tcp + tcp, 8, false, false},
		{"wrong address scope", strings.Replace(tcp, "00000000:4E51", "010200C0:4E51", 1), 8, false, false},
		{"connected UDP", strings.Replace(udp, " 07", " 01", 1), 32, true, false},
		{"truncated entry", tcp + "1: 00000000:4E51\n", 8, false, false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			err := scanLockdSocket(t.Context(), strings.NewReader(header+trial.rows), trial.addressSize, trial.udp)
			if (err == nil) != trial.valid {
				t.Fatalf("socket check = %v, want valid=%t", err, trial.valid)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := scanLockdSocket(ctx, strings.NewReader(header+tcp), 8, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled socket check = %v", err)
	}
}

func TestLockdFirewallPortSet(t *testing.T) {
	guarded := nfsFirewallRules{guardLockd: true}
	if got := nfsPortSet(guarded.peerPorts()); got != "{111, 2049, 20048, 20049}" {
		t.Fatalf("guarded NFS peer ports = %s", got)
	}
	if got := nfsPortSet(guarded.ports()); got != "{111, 2049, 20048, 20049, 20050}" {
		t.Fatalf("guarded NFS reserved ports = %s", got)
	}
	legacy := nfsFirewallRules{}
	if got := nfsPortSet(legacy.ports()); got != "{111, 2049, 20048}" {
		t.Fatalf("legacy NFS ports = %s", got)
	}
}

func TestCheckLockdRegistration(t *testing.T) {
	const header = "program vers proto port service\n"
	const tcp = "100021  3  tcp  20049  nlockmgr\n"
	const udp = "100021  3  udp  20049  nlockmgr\n"
	for _, trial := range []struct {
		name  string
		rows  string
		valid bool
	}{
		{"both transports and unrelated RPC", tcp + "100000  4  tcp  111  portmapper\n" + udp, true},
		{"one transport missing", tcp, false},
		{"other program on the port", "100003  3  tcp  20049  nfs\n" + udp, false},
		{"additional unguarded port", tcp + udp + "100021  4  tcp  30049  nlockmgr\n", false},
		{"incomplete entry", tcp + udp + "100021  4  tcp\n", false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			err := checkLockdRegistration(strings.NewReader(header + trial.rows))
			if (err == nil) != trial.valid {
				t.Fatalf("registration check = %v, want valid=%t", err, trial.valid)
			}
		})
	}
}
