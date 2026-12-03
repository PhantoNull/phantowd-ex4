// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux || windows

package releaseverify

import (
	"math"
	"path/filepath"
	"testing"
)

func TestStagingSpaceReportsUnavailableFilesystemAndInsufficientBytes(t *testing.T) {
	stage := t.TempDir()
	if finding := checkStagingSpace(stage, 1); finding != "" {
		t.Fatalf("available staging filesystem was refused: %s", finding)
	}
	if finding := checkStagingSpace(stage, math.MaxInt64); finding != stagingSpaceFinding {
		t.Fatalf("oversized staging request got %q; want %q", finding, stagingSpaceFinding)
	}
	if finding := checkStagingSpace(filepath.Join(stage, "missing"), 1); finding != stagingSpaceUnknownFinding {
		t.Fatalf("unavailable staging filesystem got %q; want %q", finding, stagingSpaceUnknownFinding)
	}
}
