// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestArchivedISCSILUNsRequireExactPriorBytes(t *testing.T) {
	backing := t.TempDir()
	priorWrite := [...]byte{'U', 'V'}
	for index, lun := range restoredFixtureLUNs {
		data := lun.backupContents()
		for offset := lun.block; offset < 2*lun.block; offset++ {
			data[offset] = priorWrite[index]
		}
		if err := os.WriteFile(filepath.Join(backing, lun.name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkArchivedFixtureISCSILUNs(backing, 2); err != nil {
		t.Fatal(err)
	}
	if err := checkArchivedFixtureISCSILUNs(backing, 1); err == nil {
		t.Fatal("accepted a different checkpoint generation")
	}
	first := filepath.Join(backing, restoredFixtureLUNs[0].name)
	file, err := os.OpenFile(first, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.WriteAt([]byte{'!'}, 3*int64(restoredFixtureLUNs[0].block))
	if err := file.Close(); err != nil || writeErr != nil {
		t.Fatalf("mutate an untouched block: write=%v close=%v", writeErr, err)
	}
	if err := checkArchivedFixtureISCSILUNs(backing, 2); err == nil {
		t.Fatal("accepted drift outside the written checkpoint")
	}
}
