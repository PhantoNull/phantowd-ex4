// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"testing"
	"time"
)

func TestAdditiveIPv4AliasRequiresOnlyOneSameSubnetChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Policy)
		accept bool
	}{
		{"one additional address", func(*Policy) {}, true},
		{"rename peer", func(p *Policy) { p.Hostname = "changed" }, false},
		{"address replacement", func(p *Policy) { p.Interfaces[0].IPv4.Addresses = []string{"192.0.2.11/16"} }, false},
		{"different subnet", func(p *Policy) { p.Interfaces[0].IPv4.Addresses[1] = "198.51.100.20/16" }, false},
		{"different prefix", func(p *Policy) { p.Interfaces[0].IPv4.Addresses[1] = "192.0.2.11/24" }, false},
		{"route change", func(p *Policy) { p.Routes[0].Metric++ }, false},
		{"different DNS", func(p *Policy) { p.DNS.Servers[0] = "192.0.2.54" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			previous, candidate := fixture(), fixture()
			candidate.Revision++
			candidate.Interfaces[0].IPv4.Addresses = append(candidate.Interfaces[0].IPv4.Addresses, "192.0.2.11/16")
			tc.mutate(&candidate)
			trial, err := NewTrial(previous, candidate, TrialClock{trialBoot, time.Second}, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			alias, err := trial.AdditiveIPv4Alias()
			if (err == nil) != tc.accept {
				t.Fatalf("unexpected alias decision: %+v %v", alias, err)
			}
			if tc.accept && (alias.Slot != "lan-1" || alias.Previous.String() != "192.0.2.10/16" || alias.Added.String() != "192.0.2.11/16") {
				t.Fatalf("incorrect planned alias: %+v", alias)
			}
		})
	}
}
