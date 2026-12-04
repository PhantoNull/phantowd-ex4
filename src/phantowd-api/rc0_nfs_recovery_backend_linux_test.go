// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestRC0NFSRecoveryRequiresOnLinkUnicast(t *testing.T) {
	backend := rc0NFSRecoveryBackend{
		endpoint: rc0NFSApproval{Address: netip.MustParseAddr("192.0.2.1")},
		prefix:   netip.MustParsePrefix("192.0.2.1/29"),
	}
	for _, denied := range []string{"192.0.2.0", "192.0.2.1", "192.0.2.7", "192.0.2.8", "::ffff:192.0.2.2", "224.0.0.1"} {
		if backend.admits(netip.MustParseAddr(denied)) {
			t.Errorf("admitted %s", denied)
		}
	}
	for _, allowed := range []string{"192.0.2.2", "192.0.2.6"} {
		if !backend.admits(netip.MustParseAddr(allowed)) {
			t.Errorf("refused %s", allowed)
		}
	}
}

func TestRC0NFSRecoveryReplyRequiresExactAcceptedResult(t *testing.T) {
	var reply [28]byte
	binary.BigEndian.PutUint32(reply[0:4], 42)
	binary.BigEndian.PutUint32(reply[4:8], 1)
	binary.BigEndian.PutUint32(reply[24:28], 20050)
	if port, err := decodeRC0NFSRecoveryReply(reply[:], true); err != nil || port != 20050 {
		t.Fatalf("GETPORT reply: port=%d, error=%v", port, err)
	}
	if _, err := decodeRC0NFSRecoveryReply(reply[:24], false); err != nil {
		t.Fatalf("void NOTIFY reply: %v", err)
	}
	if _, err := decodeRC0NFSRecoveryReply(reply[:], false); err == nil {
		t.Fatal("accepted trailing result in a NOTIFY acknowledgement")
	}
	if _, err := decodeRC0NFSRecoveryReply(reply[:24], true); err == nil {
		t.Fatal("accepted GETPORT without its result")
	}
	for _, offset := range []int{4, 8, 12, 16, 20} {
		bad := reply
		binary.BigEndian.PutUint32(bad[offset:offset+4], 2)
		if _, err := decodeRC0NFSRecoveryReply(bad[:], true); err == nil {
			t.Errorf("accepted altered RPC reply header at byte %d", offset)
		}
	}
}
