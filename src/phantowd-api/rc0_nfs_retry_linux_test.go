// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
)

func TestRC0NFSRetryRetainsUnionAndAdvancesReservedCounter(t *testing.T) {
	one := netip.MustParseAddr("192.0.2.2")
	two := netip.MustParseAddr("192.0.2.10")
	three := netip.MustParseAddr("192.0.2.20")
	previous := nfsowner.RecoveryIntent{
		Format: nfsowner.RecoveryIntentFormat, Installation: "00112233445566778899aabbccddeeff",
		PolicyRevision: 7, PolicyDigest: strings.Repeat("a", 64), Evidence: strings.Repeat("b", 64),
		Counter: 3, NextCounter: 5, Peers: []nfsowner.RecoveryIntentPeer{
			{Address: one, Record: []byte("original-only")},
			{Address: two, Record: []byte("original-overlap")},
		},
	}
	shadow := []rc0NFSObservedPeer{
		{peer: two, contents: []byte("fresh-overlap")},
		{peer: three, contents: []byte("fresh-only")},
	}
	successor, err := makeRC0NFSRetrySuccessor(previous, shadow)
	if err != nil {
		t.Fatal(err)
	}
	if successor.Counter != 5 || successor.NextCounter != 7 || len(successor.Peers) != 3 ||
		successor.Peers[0].Address != two || successor.Peers[1].Address != one || successor.Peers[2].Address != three {
		t.Fatalf("wrong successor generation or census order: %+v", successor)
	}
	if string(successor.Peers[0].Record) != "fresh-overlap" || string(successor.Peers[1].Record) != "original-only" ||
		string(successor.Peers[2].Record) != "fresh-only" {
		t.Fatal("successor failed to keep the unique and newest records")
	}
	census := []rc0NFSObservedPeer{
		{role: "sm", peer: two, digest: sha256.Sum256([]byte("fresh-overlap"))},
		{role: "sm", peer: one, digest: sha256.Sum256([]byte("original-only"))},
		{role: "sm", peer: three, digest: sha256.Sum256([]byte("fresh-only"))},
	}
	next := rc0NFSRecoveryReview{Counter: 5, PolicyRevision: previous.PolicyRevision, PolicyDigest: previous.PolicyDigest}
	if successor.Evidence != rc0NFSRecoveryEvidence(previous.Installation, next, census) {
		t.Fatal("successor evidence did not match a normally rendered monitor census")
	}
	clearRC0NFSRetryPeers(successor.Peers)
	if string(previous.Peers[0].Record) != "original-only" || string(shadow[0].contents) != "fresh-overlap" {
		t.Fatal("successor reused the original record buffers")
	}
	previous.NextCounter = 0x7ffffffd
	if _, err := makeRC0NFSRetrySuccessor(previous, shadow); err == nil {
		t.Fatal("successor accepted an exhausted counter")
	}
}
