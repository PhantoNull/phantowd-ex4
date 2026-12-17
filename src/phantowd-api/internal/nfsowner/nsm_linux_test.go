// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"strings"
	"testing"
)

func TestNSMCredentialAdmission(t *testing.T) {
	const valid = "Uid:\t465\t465\t465\t465\nGid:\t465\t465\t465\t465\nGroups:\t\n" +
		"CapInh:\t0000000000000000\nCapPrm:\t0000000000000400\nCapEff:\t0000000000000400\n" +
		"CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\n"
	if err := checkNSMCredentials(strings.NewReader(valid), 465); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{
		strings.Replace(valid, "CapPrm:\t0000000000000400", "CapPrm:\t000001ffffffffff", 1),
		strings.Replace(valid, "CapEff:\t0000000000000400", "CapEff:\t0000000000000000", 1),
		strings.Replace(valid, "CapBnd:\t0000000000000000", "CapBnd:\t000001ffffffffff", 1),
		strings.Replace(valid, "Groups:\t\n", "Groups:\t465\n", 1),
		strings.Replace(valid, "Uid:\t465", "Uid:\t0", 1),
		valid + "CapAmb:\t0000000000000000\n",
	} {
		if err := checkNSMCredentials(strings.NewReader(status), 465); err == nil {
			t.Fatalf("admitted unexpected monitor credentials %q", status)
		}
	}
}

func TestNSMTransportAdmission(t *testing.T) {
	const header = "sl local_address rem_address st tx_queue rx tr tm->when retrnsmt uid timeout inode\n"
	const tcp = "0: 00000000:4E52 00000000:0000 0A 0:0 00:0 00000000 465 0 42\n"
	const udp = "0: 00000000:4E52 00000000:0000 07 0:0 00:0 00000000 465 0 42\n"
	const loopback = "1: 0100007F:0291 00000000:0000 07 0:0 00:0 00000000 0 0 43\n"
	for _, c := range []struct {
		name, rows string
		udp, valid bool
	}{
		{"owned TCP listener", tcp, false, true},
		{"owned UDP listener and callback", udp + loopback, true, true},
		{"missing callback", udp, true, false},
		{"callback on wildcard", udp + strings.Replace(loopback, "0100007F", "00000000", 1), true, false},
		{"foreign listener", strings.Replace(tcp, " 42\n", " 99\n", 1), false, false},
		{"duplicate listeners", tcp + tcp, false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := scanMonitorTransport(t.Context(), strings.NewReader(header+c.rows), map[uint64]struct{}{42: {}, 43: {}}, c.udp, false)
			if (err == nil) != c.valid {
				t.Fatalf("transport proof = %v, want valid=%t", err, c.valid)
			}
		})
	}
}
