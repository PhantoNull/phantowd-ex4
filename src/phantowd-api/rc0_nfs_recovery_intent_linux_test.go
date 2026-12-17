// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
)

func TestRC0NFSRecoveryIntentPublication(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to link an unnamed ext4 inode")
	}
	state := t.TempDir()
	root, err := os.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx := context.Background()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := nfsowner.PublishRecoveryIntent(cancelled, root, []byte("cancelled")); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled publication returned %v", err)
	}
	if !rc0AbsentRole(root, rc0NFSRecoveryIntentRole) {
		t.Fatal("cancellation left a visible intent")
	}

	digest := strings.Repeat("a", 64)
	report := rc0NFSRecoveryReview{
		SchemaVersion: 1, State: "recovery-required", PolicyRevision: 7,
		PolicyDigest: strings.Repeat("f", 64), Counter: 3, NextCounter: 5, Active: 1, Evidence: digest,
	}
	records := []rc0NFSObservedPeer{
		{peer: netip.MustParseAddr(nfsReviewTestPeer), contents: []byte(nfsReviewTestRecord())},
	}
	const installation = "00112233445566778899aabbccddeeff"
	prepare := func(expected string) (rc0NFSRecoveryReview, error) {
		observed := report
		err := reconcileRC0NFSRecoveryIntent(ctx, root, installation, expected, &observed, records)
		return observed, err
	}
	if _, err := prepare(strings.Repeat("b", 64)); err == nil || !rc0AbsentRole(root, rc0NFSRecoveryIntentRole) {
		t.Fatal("wrong evidence was allowed to publish")
	}
	intentPath := filepath.Join(state, rc0NFSRecoveryIntentRole)
	prepared, err := prepare(digest)
	if err != nil || prepared.State != "recovery-prepared" {
		t.Fatalf("initial publication = %q, %v", prepared.State, err)
	}
	first, err := os.Stat(intentPath)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(intentPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"", digest} {
		repeated, err := prepare(expected)
		if err != nil || repeated != prepared {
			t.Fatalf("reopened publication = %v, %v", repeated, err)
		}
	}
	last, err := os.Stat(intentPath)
	if err != nil || !os.SameFile(first, last) {
		t.Fatalf("replayed preparation replaced the original: %v", err)
	}
	if err := nfsowner.PublishRecoveryIntent(ctx, root, []byte("replace")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("competing no-replacement link = %v", err)
	}
	unchanged, err := os.ReadFile(intentPath)
	if err != nil || !bytes.Equal(raw, unchanged) {
		t.Fatalf("competing link changed intent bytes: %v", err)
	}

	alias := filepath.Join(state, "alias")
	if err := os.Link(intentPath, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(digest); err == nil {
		t.Fatal("accepted a hard-linked intent")
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	conflict := append(raw, '\n')
	if err := os.WriteFile(intentPath, conflict, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := prepare(digest); err == nil {
		t.Fatal("accepted modified intent bytes")
	}
	retained, err := os.ReadFile(intentPath)
	if err != nil || !bytes.Equal(conflict, retained) {
		t.Fatalf("replayed preparation overwrote a conflicting intent: %v", err)
	}
}
