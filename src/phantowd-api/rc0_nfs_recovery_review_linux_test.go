// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const nfsReviewTestPeer = "192.0.2.2"

func nfsReviewTestRecord() string {
	return fmt.Sprintf("%08x 000186b5 00000003 00000010 0102030405060708090a0b0c0d0e0f10 %s (none)\n",
		binary.NativeEndian.Uint32([]byte{127, 0, 0, 1}), nfsReviewTestPeer)
}

func TestRC0NFSRecoveryPeerRecord(t *testing.T) {
	valid := nfsReviewTestRecord()
	if !validRC0NFSRecoveryPeer([]byte(valid), nfsReviewTestPeer, "(none)") {
		t.Fatal("canonical NSM record was refused")
	}
	cases := map[string]string{
		"wrong-callback":   strings.Replace(valid, "00000010", "00000011", 1),
		"wrong-endpoint":   "00000000" + valid[8:],
		"opaque-malformed": strings.Replace(valid, "0b0c", "zzzz", 1),
		"wrong-local-name": strings.Replace(valid, "(none)", "other-server", 1),
		"wrong-peer":       strings.Replace(valid, nfsReviewTestPeer, "192.0.2.3", 1),
		"dns-peer":         strings.Replace(valid, nfsReviewTestPeer, "client.example", 1),
		"extra-separator":  strings.Replace(valid, " ", "  ", 1),
		"extra-record":     valid + valid,
		"partial-record":   strings.TrimSuffix(valid, "\n"),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			if validRC0NFSRecoveryPeer([]byte(payload), nfsReviewTestPeer, "(none)") {
				t.Fatal("changed NSM record was accepted")
			}
		})
	}
}

func TestReadRC0NFSRecoveryPeerConfinement(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to assign the dedicated monitor UID and GID")
	}
	root := t.TempDir()
	path := filepath.Join(root, nfsReviewTestPeer)
	if err := os.WriteFile(path, []byte(nfsReviewTestRecord()), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, rc0NFSMonitorOwner, rc0NFSMonitorOwner); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	permitted := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/28")}
	read := func() error {
		_, err := readRC0NFSRecoveryPeer(dir, "sm", nfsReviewTestPeer, "(none)", permitted)
		return err
	}
	if err := read(); err != nil {
		t.Fatalf("owned regular record was refused: %v", err)
	}
	if _, err := readRC0NFSRecoveryPeer(dir, "sm", nfsReviewTestPeer, "(none)", nil); err == nil {
		t.Fatal("unapproved peer was accepted")
	}
	if err := os.Chown(path, rc0NFSMonitorOwner, 0); err != nil {
		t.Fatal(err)
	}
	if err := read(); err == nil {
		t.Fatal("foreign group was accepted")
	}
	if err := os.Chown(path, rc0NFSMonitorOwner, rc0NFSMonitorOwner); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "alias")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	if err := read(); err == nil {
		t.Fatal("hard-linked record was accepted")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("alias", path); err != nil {
		t.Fatal(err)
	}
	if err := read(); err == nil {
		t.Fatal("redirected record was accepted")
	}
}
