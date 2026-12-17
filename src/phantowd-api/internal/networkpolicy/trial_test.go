// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

const trialBoot = "12de4e93-5b76-4041-9821-6a9cb21556b7"
const otherTrialBoot = "ad87f184-dd48-4a0b-a9d4-13cd57835daf"

func trialPolicies() (Policy, Policy) {
	previous, candidate := fixture(), fixture()
	candidate.Revision++
	candidate.Interfaces[0].IPv4.Addresses[0] = "192.0.2.20/16"
	return previous, candidate
}

func TestTrialRequiresExactCandidateAndCurrentBootWithinDeadline(t *testing.T) {
	previous, candidate := trialPolicies()
	start := TrialClock{trialBoot, 10 * time.Second}
	pending, err := NewTrial(previous, candidate, start, 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	previous.Interfaces[0].IPv4.Addresses[0] = "invalid"
	candidate.Interfaces[0].IPv4.Addresses[0] = "invalid"
	base, err := pending.BootPolicy()
	if err != nil || base.Interfaces[0].IPv4.Addresses[0] != "192.0.2.10/16" {
		t.Fatal("trial failed to retain the exact original policy", err)
	}
	base.Interfaces[0].IPv4.Addresses[0] = "invalid"
	proposed, digest, err := pending.Candidate()
	if err != nil || proposed.Interfaces[0].IPv4.Addresses[0] != "192.0.2.20/16" {
		t.Fatal("trial failed to retain the exact candidate", err)
	}
	if _, err := pending.Confirm(start, digest); err == nil {
		t.Fatal("confirmation before observing the candidate was accepted")
	}
	if _, err := pending.ObserveApplied(start, [32]byte{}); err == nil {
		t.Fatal("wrong candidate accepted")
	}
	applied, err := pending.ObserveApplied(TrialClock{trialBoot, 12 * time.Second}, digest)
	if err != nil || applied.Phase() != TrialApplied {
		t.Fatal("candidate observation failed", err)
	}
	for _, now := range []TrialClock{{otherTrialBoot, 12 * time.Second}, {trialBoot, 11 * time.Second}, {trialBoot, 25 * time.Second}} {
		if _, err := applied.Confirm(now, digest); err == nil {
			t.Fatalf("confirmation accepted for invalid observation %+v", now)
		}
		if now.BootID != trialBoot || now.Elapsed == 25*time.Second {
			fallback, err := applied.CheckRecovery(now)
			resolved, policyErr := fallback.BootPolicy()
			if err != nil || policyErr != nil || fallback.Phase() != TrialUsePrevious || resolved.Revision != 1 {
				t.Fatalf("restart or expiry did not select previous policy: %v %v", err, policyErr)
			}
		}
	}
	confirmed, err := applied.Confirm(TrialClock{trialBoot, 25*time.Second - time.Nanosecond}, digest)
	resolved, policyErr := confirmed.BootPolicy()
	if err != nil || policyErr != nil || confirmed.Phase() != TrialConfirmed || resolved.Revision != 2 {
		t.Fatalf("valid confirmation did not select candidate: %v %v", err, policyErr)
	}
	if _, err := confirmed.CheckRecovery(TrialClock{otherTrialBoot, 1}); err == nil {
		t.Fatal("terminal confirmation was mutable")
	}
}

func TestTrialEnvelopeAndDeadlineRefuseCorruption(t *testing.T) {
	previous, candidate := trialPolicies()
	if _, err := NewTrial(previous, candidate, TrialClock{trialBoot, math.MaxInt64 - 1}, 2); err == nil {
		t.Fatal("deadline overflow accepted")
	}
	ticket, err := NewTrial(previous, candidate, TrialClock{trialBoot, 1}, 2)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(ticket)
	if err != nil {
		t.Fatal(err)
	}
	for _, corrupted := range []string{
		strings.Replace(string(encoded), `"phase":"pending"`, `"phase":"confirmed"`, 1),
		strings.Replace(string(encoded), `"phase":"pending"`, `"phase":"pending","phase":"pending"`, 1),
		strings.Replace(string(encoded), `"hostname":"nas-test"`, `"Hostname":"nas-test"`, 1),
		strings.Replace(string(encoded), `"deadline_ns":3`, `"deadline_ns":0`, 1),
		strings.Replace(string(encoded), `"started_ns":1,`, ``, 1),
		strings.Replace(string(encoded), `"applied_ns":0,`, ``, 1),
		string(encoded) + `{}`,
	} {
		if _, err := decodeTrial(strings.NewReader(corrupted)); err == nil {
			t.Fatal("corrupted trial admitted")
		}
	}
}
