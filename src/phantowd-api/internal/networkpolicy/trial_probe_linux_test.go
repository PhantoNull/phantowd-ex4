// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import "testing"

func TestARPProbeRecognizesOnlyTheCandidateConflict(t *testing.T) {
	local := [6]byte{2, 0, 0, 0, 0, 1}
	otherPort := [6]byte{2, 0, 0, 0, 0, 2}
	remote := [6]byte{2, 0, 0, 0, 0, 3}
	target := [4]byte{192, 0, 2, 11}
	macs := map[[6]byte]bool{local: true, otherPort: true}
	for _, mac := range [][6]byte{local, otherPort} {
		probe := arpProbe(mac, target)
		if arpConflicts(probe[:], macs, target) {
			t.Fatal("an echoed local probe was treated as a conflict")
		}
	}
	probe := arpProbe(remote, target)
	if !arpConflicts(probe[:], macs, target) {
		t.Fatal("a simultaneous probe by the peer was ignored")
	}
	reply := probe
	reply[7] = 2
	copy(reply[14:18], target[:])
	if !arpConflicts(reply[:], macs, target) {
		t.Fatal("an ARP reply claiming the candidate was ignored")
	}
	for _, invalid := range [][]byte{reply[:27], {0, 0, 8, 0, 6, 4, 0, 1}} {
		if arpConflicts(invalid, macs, target) {
			t.Fatal("a malformed frame was treated as a conflict")
		}
	}
	if arpConflicts(probe[:], macs, [4]byte{192, 0, 2, 12}) {
		t.Fatal("a probe for an unrelated address was treated as a conflict")
	}
}
