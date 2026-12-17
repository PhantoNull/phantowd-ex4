// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func stagingTempDir(t *testing.T, directory string) {
	t.Helper()
	for _, name := range []string{"TMPDIR", "TEMP", "TMP"} {
		t.Setenv(name, directory)
	}
}

func TestCanceledPreviewsLeaveManifestAndScratchUntouched(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	const model, revision, channel = "wd-my-cloud-ex4", "board-r1", "nightly"
	prerequisites := InspectionPrerequisites{InstallerVersion: "v1.0.0", UpgradeFrom: "v1.0.0"}
	scratch := t.TempDir()
	stagingTempDir(t, scratch)
	unread := &previewUnread{}
	if plan, err := PreviewInstallationContext(ctx, unread, unread, nil, scratch, model, revision, channel, prerequisites, true); !errors.Is(err, context.Canceled) || plan.Format != "" {
		t.Fatalf("canceled preview returned %+v, %v", plan, err)
	}
	if plan, err := PreviewUpgradeWithFallbackContext(ctx, unread, unread, nil, scratch, model, revision, channel, prerequisites, FallbackInput{}); !errors.Is(err, context.Canceled) || plan.Format != "" {
		t.Fatalf("canceled fallback preview returned %+v, %v", plan, err)
	}
	if entries, err := os.ReadDir(scratch); unread.reads != 0 || err != nil || len(entries) != 0 {
		t.Fatalf("canceled previews read %d manifest chunks or created scratch files: %v, %v", unread.reads, entries, err)
	}
}

func TestPairedStageKeepsCandidateAndFallbackTogether(t *testing.T) {
	candidateContent := []byte("candidate bytes")
	fallbackContent := []byte("fallback bytes")
	candidate := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, candidateContent)
	fallback := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, fallbackContent)
	admit := func(manifest, signature []byte, key ed25519.PublicKey) *VerifiedManifest {
		t.Helper()
		verified, _, err := InspectManifestWithPrerequisites(bytes.NewReader(manifest), bytes.NewReader(signature), key,
			"wd-my-cloud-ex4", "board-r1", "nightly", InspectionPrerequisites{InstallerVersion: "v0.1.0"})
		if err != nil || verified == nil {
			t.Fatalf("test bundle was refused: %v", err)
		}
		return verified
	}
	newer := admit(candidate.manifest, candidate.signature, candidate.publicKey)
	retained := admit(fallback.manifest, fallback.signature, fallback.publicKey)
	for _, candidatePlacementFails := range []bool{false, true} {
		stage := t.TempDir()
		if candidatePlacementFails {
			if err := os.WriteFile(filepath.Join(stage, "candidate"), []byte("block stage directory"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		candidateReport, fallbackReport := verifyPairedStage(context.Background(), newer, retained, candidate.directory, fallback.directory, stage)
		if candidateReport.Valid == candidatePlacementFails || !fallbackReport.Valid {
			t.Fatalf("pair staging result with placement failure=%v: candidate %+v, fallback %+v", candidatePlacementFails, candidateReport, fallbackReport)
		}
		got, err := os.ReadFile(filepath.Join(stage, "fallback", "rootfs.swu"))
		if err != nil || !bytes.Equal(got, fallbackContent) {
			t.Fatalf("fallback bytes were lost while staging the candidate: %q, %v", got, err)
		}
		if !candidatePlacementFails {
			got, err := os.ReadFile(filepath.Join(stage, "candidate", "rootfs.swu"))
			if err != nil || !bytes.Equal(got, candidateContent) {
				t.Fatalf("candidate bytes were lost while retaining the fallback: %q, %v", got, err)
			}
		}
	}
}

func TestStagingRehearsalCleansVerifiedAndIncompleteBundles(t *testing.T) {
	payload := []byte("synthetic stage")
	f := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, payload)
	temp := t.TempDir()
	stagingTempDir(t, temp)
	var manifest Manifest
	if err := json.Unmarshal(f.manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	second := manifest.Artifacts[0]
	second.Name = "second.swu"
	manifest.Artifacts = append(manifest.Artifacts, second)
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(f.privateKey, data)
	secondPath := filepath.Join(f.directory, second.Name)
	for _, test := range []struct {
		name          string
		secondContent []byte
		valid         bool
	}{
		{"verified copies", payload, true},
		{"same-size corrupted second artifact", bytes.Repeat([]byte("x"), len(payload)), false},
		{"truncated second artifact", payload[:len(payload)-1], false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := os.WriteFile(secondPath, test.secondContent, 0600); err != nil {
				t.Fatal(err)
			}
			plan, err := PreviewInstallationWithStaging(bytes.NewReader(data), bytes.NewReader(signature), f.publicKey,
				f.directory, "wd-my-cloud-ex4", "board-r1", "nightly", "v0.1.0", "v0.0.9")
			if err != nil || plan.StagingVerified == nil || *plan.StagingVerified != test.valid ||
				plan.Verification.Valid != test.valid || !plan.Verification.ArtifactsChecked ||
				plan.InstallationAuthorized || len(plan.WriteOperations) != 0 {
				t.Fatalf("unexpected staging result: %+v; %v", plan, err)
			}
			if test.valid && (plan.Status != "refused" || len(plan.LogicalPayloads) != 2 ||
				!slices.Contains(plan.Blockers, "g8_target_qualification_deferred")) {
				t.Fatalf("successful staging changed the G8 outcome: %+v", plan)
			}
			if !test.valid && (plan.Status != "verification-failed" || len(plan.LogicalPayloads) != 0 ||
				!slices.Contains(plan.Verification.Findings, "could not stage and verify signed artifact second.swu")) {
				t.Fatalf("partial staging produced a usable result: %+v", plan)
			}
			entries, err := os.ReadDir(temp)
			if err != nil || len(entries) != 0 {
				t.Fatalf("temporary staging was not removed: %v, %v", entries, err)
			}
			original, err := os.ReadFile(filepath.Join(f.directory, "rootfs.swu"))
			if err != nil || !bytes.Equal(original, payload) {
				t.Fatal("first source changed", err)
			}
			original, err = os.ReadFile(secondPath)
			if err != nil || !bytes.Equal(original, test.secondContent) {
				t.Fatal("second source changed", err)
			}
		})
	}
}

func TestStagingRequiresPreflightBeforeScratchIO(t *testing.T) {
	f := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("signed payload"))
	unavailable := filepath.Join(t.TempDir(), "unused")
	stagingTempDir(t, unavailable)
	badSignature := bytes.Clone(f.signature)
	badSignature[0] ^= 1
	const unavailableFinding = "temporary staging directory could not be created"
	for _, test := range []struct {
		name, target, channel, installer, current string
		signature                                 []byte
		attempted                                 bool
	}{
		{"signature", "board-r1", "nightly", "v0.1.0", "v0.0.9", badSignature, false},
		{"target", "board-r2", "nightly", "v0.1.0", "v0.0.9", f.signature, false},
		{"channel", "board-r1", "stable", "v0.1.0", "v0.0.9", f.signature, false},
		{"installer", "board-r1", "nightly", "v0.0.9", "v0.0.9", f.signature, false},
		{"current version", "board-r1", "nightly", "v0.1.0", "v0.1.0", f.signature, false},
		{"matching signed input", "board-r1", "nightly", "v0.1.0", "v0.0.9", f.signature, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			plan, err := PreviewInstallationWithStaging(bytes.NewReader(f.manifest), bytes.NewReader(test.signature),
				f.publicKey, f.directory, "wd-my-cloud-ex4", test.target, test.channel, test.installer, test.current)
			if err != nil || plan.Status != "verification-failed" || plan.Verification.ArtifactsChecked ||
				plan.StagingVerified == nil || *plan.StagingVerified ||
				slices.Contains(plan.Verification.Findings, unavailableFinding) != test.attempted {
				t.Fatalf("incorrect staging admission: %+v; %v", plan, err)
			}
			if _, err := os.Stat(unavailable); !os.IsNotExist(err) {
				t.Fatalf("failed rehearsal created an unexpected directory: %v", err)
			}
		})
	}
}
