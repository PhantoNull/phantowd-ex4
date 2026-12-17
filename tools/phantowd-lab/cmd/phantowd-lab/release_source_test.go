// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/releaseverify"
)

func TestExpectedManifestSHA256ChecksExactSignedBytesBeforePayloads(t *testing.T) {
	seed := sha256.Sum256([]byte("synthetic candidate manifest pin fixture"))
	key := ed25519.NewKeyFromSeed(seed[:])
	fixture := makeSignedResearchFixtureWithKey(t, "v0.1.0", key)
	manifestPath := filepath.Join(fixture.dir, "manifest.json")
	manifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	pin := fmt.Sprintf("%x", sha256.Sum256(manifest))
	other := append(bytes.Clone(manifest), '\n')
	otherPin := fmt.Sprintf("%x", sha256.Sum256(other))
	for _, command := range []string{"inspect-release", "plan-install"} {
		t.Run(command, func(t *testing.T) {
			args := append(fixture.args(command, fixture), "--expected-manifest-sha256", pin)
			if command == "plan-install" {
				args = append(args, "--installer-version", "v0.1.0", "--verify-staging")
			}
			for _, test := range []struct {
				manifest []byte
				digest   string
				matched  bool
			}{
				{manifest, pin, true},
				{other, otherPin, false},
			} {
				if err := os.WriteFile(manifestPath, test.manifest, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(fixture.dir, "manifest.sig"), ed25519.Sign(key, test.manifest), 0o600); err != nil {
					t.Fatal(err)
				}
				caseArgs := slices.Clone(args)
				status, wantCode := "matched", 0
				if command == "plan-install" {
					wantCode = 3
				}
				if !test.matched {
					caseArgs[slices.Index(caseArgs, "--artifacts")+1] = filepath.Join(fixture.dir, "absent")
					status, wantCode = "mismatch", 2
				}
				var output bytes.Buffer
				if code, err := run(caseArgs, &output); code != wantCode || err != nil {
					t.Fatalf("exit=%d err=%v output=%s", code, err, &output)
				}
				var report releaseverify.Report
				if command == "plan-install" {
					var plan releaseverify.InstallationPreview
					if err := json.Unmarshal(output.Bytes(), &plan); err != nil || plan.StagingVerified == nil ||
						*plan.StagingVerified != test.matched || plan.InstallationAuthorized || len(plan.WriteOperations) != 0 {
						t.Fatalf("unexpected staging preview: %+v, %v", plan, err)
					}
					report = plan.Verification
				} else if err := json.Unmarshal(output.Bytes(), &report); err != nil {
					t.Fatal(err)
				}
				if !report.SignatureValid || report.ArtifactsChecked != test.matched || report.Valid != test.matched ||
					report.ManifestSHA256 != test.digest || report.ExpectedManifestSHA256 != pin || report.ManifestSHA256Status != status {
					t.Fatalf("unexpected manifest pin result: %+v", report)
				}
			}
		})
	}
}

func TestMalformedManifestSHA256RejectedBeforeLocalInput(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.0")
	for _, pins := range [][]string{{""}, {strings.Repeat("B", 64)}, {strings.Repeat("a", 63)}, {strings.Repeat("a", 64), strings.Repeat("b", 64)}} {
		args := fixture.args("inspect-release", fixture)
		args[slices.Index(args, "--manifest")+1] = filepath.Join(fixture.dir, "absent")
		for _, pin := range pins {
			args = append(args, "--expected-manifest-sha256", pin)
		}
		var output bytes.Buffer
		if code, err := run(args, &output); code != 1 || err == nil || !strings.HasPrefix(err.Error(), "usage:") || output.Len() != 0 {
			t.Fatalf("malformed manifest pin reached the filesystem: exit=%d err=%v output=%s", code, err, &output)
		}
	}
}

func TestExpectedReleaseSourceBeforePayloadAccess(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.0")
	signed := strings.Repeat("1", 40)
	other := strings.Repeat("2", 40)
	for _, test := range []struct {
		name, pin, sourceStatus string
		exit                    int
	}{
		{"inspect-match", signed, "matched", 0},
		{"inspect-mismatch", other, "mismatch", 2},
		{"plan-match", signed, "matched", 3},
		{"plan-mismatch", other, "mismatch", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			planMode := strings.HasPrefix(test.name, "plan")
			command := "inspect-release"
			if planMode {
				command = "plan-install"
			}
			args := append(fixture.args(command, fixture), "--expected-source-commit", test.pin)
			if planMode {
				args = append(args, "--installer-version", "v0.1.0", "--verify-staging")
			}
			matched := test.pin == signed
			if !matched {
				args[slices.Index(args, "--artifacts")+1] = filepath.Join(fixture.dir, "missing")
			}
			var output bytes.Buffer
			code, err := run(args, &output)
			if err != nil || code != test.exit {
				t.Fatalf("code=%d err=%v output=%s", code, err, output.String())
			}
			var report releaseverify.Report
			if planMode {
				var plan releaseverify.InstallationPreview
				if err := json.Unmarshal(output.Bytes(), &plan); err != nil || plan.StagingVerified == nil ||
					*plan.StagingVerified != matched || plan.InstallationAuthorized || len(plan.WriteOperations) != 0 {
					t.Fatalf("unexpected plan: %+v, %v", plan, err)
				}
				report = plan.Verification
			} else if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.SourceCommit != signed || report.ExpectedSourceCommit != test.pin ||
				report.SourceCommitStatus != test.sourceStatus || report.ArtifactsChecked != matched ||
				report.Valid != matched || !report.SignatureValid || report.InstallationAuthorized {
				t.Fatalf("unexpected verification: %+v", report)
			}
		})
	}
}

func TestExpectedReleaseSourceRejectsMalformedOrRepeatedPin(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.0")
	full := strings.Repeat("1", 40)
	for _, flags := range [][]string{
		{"--expected-source-commit", ""},
		{"--expected-source-commit", full[:12]},
		{"--expected-source-commit", strings.Repeat("A", 40)},
		{"--expected-source-commit", full, "--expected-source-commit", full},
	} {
		args := append(fixture.args("inspect-release", fixture), flags...)
		args[slices.Index(args, "--manifest")+1] = filepath.Join(fixture.dir, "missing")
		var output bytes.Buffer
		code, err := run(args, &output)
		if code != 1 || err == nil || !strings.HasPrefix(err.Error(), "usage:") || output.Len() != 0 {
			t.Fatalf("malformed host pin reached manifest: exit=%d err=%v output=%s", code, err, output.String())
		}
	}
}

func TestExpectedArtifactChecksumsBeforePayloadAccess(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.0")
	payload, err := os.ReadFile(filepath.Join(fixture.dir, "payload.bin"))
	if err != nil {
		t.Fatal(err)
	}
	matching := fmt.Sprintf("%x  payload.bin\n", sha256.Sum256(payload))
	wrong := fmt.Sprintf("%x  payload.bin\n", sha256.Sum256([]byte("other payload")))
	for _, test := range []struct {
		name, command, checksums string
		exit                     int
	}{
		{"inspect-match", "inspect-release", matching, 0},
		{"inspect-mismatch", "inspect-release", wrong, 2},
		{"inspect-extra", "inspect-release", matching + strings.ReplaceAll(wrong, "payload.bin", "extra.bin"), 2},
		{"inspect-substituted-name", "inspect-release", strings.ReplaceAll(matching, "payload.bin", "other.bin"), 2},
		{"plan-match", "plan-install", matching, 3},
		{"plan-mismatch", "plan-install", wrong, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			pin := filepath.Join(t.TempDir(), "SHA256SUMS")
			if err := os.WriteFile(pin, []byte(test.checksums), 0o600); err != nil {
				t.Fatal(err)
			}
			args := append(fixture.args(test.command, fixture), "--expected-artifact-checksums", pin)
			match := test.exit != 2
			if !match {
				args[slices.Index(args, "--artifacts")+1] = filepath.Join(fixture.dir, "missing")
			}
			if test.command == "plan-install" {
				args = append(args, "--installer-version", "v0.1.0", "--verify-staging")
			}
			var output bytes.Buffer
			code, err := run(args, &output)
			if err != nil || code != test.exit {
				t.Fatalf("code=%d err=%v output=%s", code, err, output.String())
			}
			var report releaseverify.Report
			if test.command == "plan-install" {
				var plan releaseverify.InstallationPreview
				if err := json.Unmarshal(output.Bytes(), &plan); err != nil || plan.StagingVerified == nil ||
					*plan.StagingVerified != match || plan.InstallationAuthorized {
					t.Fatalf("unexpected plan: %+v, %v", plan, err)
				}
				report = plan.Verification
			} else if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			status := "mismatch"
			if match {
				status = "matched"
			}
			if !report.SignatureValid || report.ArtifactChecksumsStatus != status ||
				report.ExpectedArtifactChecksumsSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(test.checksums))) ||
				report.ArtifactsChecked != match || report.Valid != match || report.InstallationAuthorized {
				t.Fatalf("unexpected verification: %+v", report)
			}
		})
	}
}

func TestInspectGitHubReleaseRejectsUnreadableOrMalformedChecksumInput(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.0")
	directory := t.TempDir()
	path := filepath.Join(directory, "bad.sha256")
	if err := os.WriteFile(path, []byte("not a checksum roster\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, finding string
		missing       bool
	}{
		{path, "invalid expected artifact checksum row", false},
		{filepath.Join(directory, "absent"), "", true},
	} {
		var output bytes.Buffer
		code, err := run([]string{"inspect-github-release", "--tag", "v0.1.0", "--public-key", fixture.publicKey,
			"--model", "wd-my-cloud-ex4", "--revision", "board-r1", "--channel", "nightly",
			"--expected-artifact-checksums", test.path}, &output)
		if code != 1 || err == nil || output.Len() != 0 ||
			errors.Is(err, os.ErrNotExist) != test.missing || !strings.Contains(err.Error(), test.finding) {
			t.Fatalf("invalid checksum input reached GitHub: exit=%d err=%v output=%s", code, err, output.String())
		}
	}
}
