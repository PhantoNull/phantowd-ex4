// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRC0BootStartupStageRequiresPrivateMarker(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the init marker must be owned by root")
	}
	dir := t.TempDir()
	control, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	expect := func(want rc0StartupStage) {
		t.Helper()
		if got := readRC0BootStartupStage(control); got != want {
			t.Fatalf("boot startup stage = %q, want %q", got, want)
		}
	}
	expect("")
	if err := writeRC0BootRole(control, rc0BootStartupStageRole, []byte("nfs-recovery\n")); err != nil {
		t.Fatal(err)
	}
	expect(rc0StartupNFSRecover)
	if err := writeRC0BootRole(control, rc0BootStartupStageRole, []byte("nfs-start\n")); err == nil {
		t.Fatal("an existing startup stage was replaced")
	}
	expect(rc0StartupNFSRecover)

	path := filepath.Join(dir, rc0BootStartupStageRole)
	if err := os.Chmod(path, 0640); err != nil {
		t.Fatal(err)
	}
	expect("")
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Link(path, alias); err != nil {
		t.Fatal(err)
	}
	expect("")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(alias, path); err != nil {
		t.Fatal(err)
	}
	expect("")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{"nfs-recovery", "nfs-recovery\n\n", "unrecognized\n", strings.Repeat("x", 32) + "\n"} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		expect("")
	}
}
