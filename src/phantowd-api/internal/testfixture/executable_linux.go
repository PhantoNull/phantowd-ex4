// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package testfixture provides fixtures for Linux host tests.
package testfixture

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// Executable copies the current test executable to a private fixture with an
// explicit mode. Tests can pass it to the same executable checks as production.
func Executable(t testing.TB) string {
	t.Helper()
	source, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatalf("open running test executable: %v", err)
	}
	defer source.Close()

	path := filepath.Join(t.TempDir(), "executable")
	fixture, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatalf("create test executable fixture: %v", err)
	}
	_, copyErr := io.Copy(fixture, source)
	modeErr := fixture.Chmod(0700)
	if err := errors.Join(copyErr, modeErr, fixture.Close()); err != nil {
		t.Fatalf("prepare test executable fixture: %v", err)
	}
	return path
}
