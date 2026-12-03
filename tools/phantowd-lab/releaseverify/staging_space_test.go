// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build darwin || linux || windows

package releaseverify

import (
	"math"
	"path/filepath"
	"testing"
)

func TestStagingSpaceReportsUnavailableFilesystemAndInsufficientBytes(t *testing.T) {
	stage := t.TempDir()
	candidate := &VerifiedManifest{manifest: Manifest{Artifacts: []Artifact{{SizeBytes: 1}}}}
	fallback := &VerifiedManifest{manifest: Manifest{Artifacts: []Artifact{{SizeBytes: math.MaxInt64}}}}
	if finding := checkStagingSpace(stage, candidate, nil); finding != "" {
		t.Fatalf("available staging filesystem was refused: %s", finding)
	}
	if finding := checkStagingSpace(stage, candidate, fallback); finding != stagingSpaceFinding {
		t.Fatalf("oversized staging request got %q; want %q", finding, stagingSpaceFinding)
	}
	if finding := checkStagingSpace(filepath.Join(stage, "missing"), candidate, nil); finding != stagingSpaceUnknownFinding {
		t.Fatalf("unavailable staging filesystem got %q; want %q", finding, stagingSpaceUnknownFinding)
	}
}

func TestStagingPayloadsFitIndividuallyRoundedBlocksWithoutOverflow(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sizes      []uint64
		blockBytes uint64
		available  uint64
		fits       bool
	}{
		{"single-exact", []uint64{8192}, 4096, 2, true},
		{"two-partial-blocks", []uint64{1, 4095}, 4096, 1, false},
		{"each-tail-fits", []uint64{4097, 8191}, 4096, 4, true},
		{"one-tail-misses", []uint64{4097, 8191}, 4096, 3, false},
		{"max-fits-exactly", []uint64{math.MaxUint64 - 1, 1}, 1, math.MaxUint64, true},
		{"sum-overflow", []uint64{math.MaxUint64, 1}, 1, math.MaxUint64, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := stagingPayloadsFitBlocks(tc.sizes, tc.blockBytes, tc.available); got != tc.fits {
				t.Fatalf("got fit=%v, want %v", got, tc.fits)
			}
		})
	}
}
