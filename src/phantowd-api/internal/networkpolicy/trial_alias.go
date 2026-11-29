// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"net/netip"
	"reflect"
	"slices"
)

// IPv4Alias identifies an additive trial change. The original address remains
// configured throughout. The slot requires an independent interface binding.
type IPv4Alias struct {
	Slot     string
	Previous netip.Prefix
	Added    netip.Prefix
}

// AdditiveIPv4Alias accepts one static alias on the original IPv4 subnet,
// with all other policy fields preserved.
func (t Trial) AdditiveIPv4Alias() (IPv4Alias, error) {
	if t.validate() != nil || t.Phase() != TrialPending && t.Phase() != TrialApplied {
		return IPv4Alias{}, ErrTrial
	}
	return t.additiveIPv4Alias()
}

func (t Trial) additiveIPv4Alias() (IPv4Alias, error) {
	previous := t.doc.Previous
	for i, port := range t.doc.Candidate.Interfaces {
		old := previous.Interfaces[i]
		if old.Slot != port.Slot || old.IPv4.Mode != "static" || len(old.IPv4.Addresses) != 1 ||
			len(port.IPv4.Addresses) != 2 || port.IPv4.Addresses[0] != old.IPv4.Addresses[0] {
			continue
		}
		original, _ := netip.ParsePrefix(old.IPv4.Addresses[0])
		added, _ := netip.ParsePrefix(port.IPv4.Addresses[1])
		if original.Masked() != added.Masked() {
			continue
		}
		candidate := t.doc.Candidate
		candidate.Revision = previous.Revision
		candidate.Interfaces = slices.Clone(candidate.Interfaces)
		candidate.Interfaces[i].IPv4.Addresses = old.IPv4.Addresses
		if reflect.DeepEqual(previous, candidate) {
			return IPv4Alias{Slot: old.Slot, Previous: original, Added: added}, nil
		}
	}
	return IPv4Alias{}, ErrTrial
}
