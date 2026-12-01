// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/releaseverify"
)

func TestPlanInstallFallbackRehearsal(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const installed = "v0.1.0"
	for _, test := range []struct {
		name, current, corrupt, blocker string
		differentKey, trustFallbackKey  bool
		wrongPin                        bool
		fallbackRead, candidateRead     bool
	}{
		{name: "pair", current: installed, fallbackRead: true, candidateRead: true},
		{name: "same-key-wrong-exact-manifest", current: installed, wrongPin: true, blocker: "fallback_verification_failed"},
		{name: "wrong-exact-version", current: "v0.0.9", blocker: "fallback_verification_failed"},
		{name: "untrusted-fallback", current: installed, differentKey: true, blocker: "fallback_verification_failed"},
		{name: "approved-rotation", current: installed, differentKey: true, trustFallbackKey: true, fallbackRead: true, candidateRead: true},
		{name: "rotated-fallback-still-needs-exact-manifest", current: installed, differentKey: true, trustFallbackKey: true, wrongPin: true, blocker: "fallback_verification_failed"},
		{name: "wrong-approved-fallback-key", current: installed, blocker: "fallback_verification_failed"},
		{name: "wrong-hardware", current: installed, blocker: "fallback_verification_failed"},
		{name: "incompatible-fallback-installer", current: installed, blocker: "fallback_verification_failed"},
		{name: "corrupt-fallback", current: installed, corrupt: "fallback", fallbackRead: true, blocker: "fallback_verification_failed"},
		{name: "corrupt-candidate", current: installed, corrupt: "candidate", fallbackRead: true, candidateRead: true, blocker: "bundle_verification_failed"},
		{name: "candidate-is-not-newer", current: "v0.1.1", blocker: "bundle_verification_failed"},
	} {
		t.Run(test.name, func(t *testing.T) {
			scratch := t.TempDir()
			for _, variable := range []string{"TMPDIR", "TMP", "TEMP"} {
				t.Setenv(variable, scratch)
			}
			candidate := makeSignedResearchFixtureWithKey(t, "v0.1.1", key)
			fallback := makeSignedResearchFixtureWithKey(t, installed, key)
			if test.differentKey {
				fallback = makeSignedResearchFixture(t, installed)
			}
			switch test.name {
			case "wrong-hardware":
				changeFallbackManifest(t, fallback, key, func(manifest *releaseverify.Manifest) {
					manifest.HardwareRevisions = []string{"other-board"}
				})
			case "incompatible-fallback-installer":
				changeFallbackManifest(t, fallback, key, func(manifest *releaseverify.Manifest) {
					manifest.MinimumInstaller = "v0.1.1"
				})
			}
			pin := fallbackManifestPin(t, fallback)
			if test.wrongPin {
				pin = fallbackManifestPin(t, candidate)
			}
			fixtures := map[string]signedResearchFixture{"candidate": candidate, "fallback": fallback}
			before := make(map[string][]byte, len(fixtures))
			for name, fixture := range fixtures {
				path := filepath.Join(fixture.dir, "payload.bin")
				payload, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if name == test.corrupt {
					payload[0] ^= 1
					if err := os.WriteFile(path, payload, 0o600); err != nil {
						t.Fatal(err)
					}
				}
				before[path] = payload
			}
			args := append(candidate.args("plan-install", candidate), "--installer-version", "v0.1.0", "--current-version", test.current,
				"--verify-staging", "--fallback-bundle", fallback.dir, "--expected-fallback-manifest", pin)
			signatureValid := !test.differentKey || test.trustFallbackKey
			if test.trustFallbackKey {
				args = append(args, "--fallback-public-key", fallback.publicKey, "--expected-fallback-key-id", fallback.keyID)
			}
			if test.name == "wrong-approved-fallback-key" {
				wrongKey := makeSignedResearchFixture(t, installed)
				args = append(args, "--fallback-public-key", wrongKey.publicKey, "--expected-fallback-key-id", wrongKey.keyID)
				signatureValid = false
			}
			var output bytes.Buffer
			code, err := run(args, &output)
			var plan releaseverify.InstallationPreview
			if err != nil || json.Unmarshal(output.Bytes(), &plan) != nil || plan.Fallback == nil || plan.Fallback.ExpectedManifestSHA256 != pin ||
				plan.InstallationAuthorized || plan.WriteOperations == nil || len(plan.WriteOperations) != 0 ||
				plan.StagingVerified == nil || plan.Verification.ArtifactsChecked != test.candidateRead {
				t.Fatalf("unexpected plan, code=%d err=%v: %s", code, err, &output)
			}
			retained := plan.Fallback.Verification
			if test.name == "candidate-is-not-newer" {
				if retained != nil || plan.Verification.UpgradePrerequisite == nil || plan.Verification.UpgradePrerequisite.StrictlyNewer {
					t.Fatal("ineligible candidate reached fallback verification")
				}
			} else if retained == nil || retained.ArtifactsChecked != test.fallbackRead ||
				retained.Valid != (test.fallbackRead && test.corrupt != "fallback") || retained.SignatureValid != signatureValid {
				t.Fatalf("unexpected fallback report: %+v", retained)
			}
			if test.trustFallbackKey && retained.SigningKeyID != fallback.keyID {
				t.Fatal("fallback report did not identify the independently approved signing key")
			}
			if test.name == "wrong-hardware" && retained.TargetMatched {
				t.Fatal("unmatched fallback reported exact hardware")
			}
			if test.name == "incompatible-fallback-installer" && (retained.InstallerPolicy == nil || retained.InstallerPolicy.Compatible) {
				t.Fatal("fallback did not enforce its signed minimum")
			}
			if test.blocker == "" {
				if code != 3 || plan.Status != "refused" || !*plan.StagingVerified || !plan.Verification.Valid || len(plan.LogicalPayloads) != 1 ||
					plan.LogicalPayloads[0].Destination != "unassigned" {
					t.Fatalf("verified pair did not preserve G8 refusal: code=%d report=%s", code, &output)
				}
			} else if code != 2 || plan.Status != "verification-failed" || *plan.StagingVerified || plan.Verification.Valid ||
				len(plan.LogicalPayloads) != 0 || !slices.Contains(plan.Blockers, test.blocker) {
				t.Fatalf("ineligible pair reached the plan: code=%d report=%s", code, &output)
			}
			for path, payload := range before {
				after, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(after, payload) {
					t.Fatalf("input payload changed: %v", err)
				}
			}
			entries, err := os.ReadDir(scratch)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "phantowd-install-preview-") {
					t.Fatalf("staging directory survived: %s", entry.Name())
				}
			}
		})
	}
}

func TestPlanInstallFallbackFlagsBeforeOpeningFiles(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.1")
	pin := fallbackManifestPin(t, fixture)
	base := append(fixture.args("plan-install", fixture), "--installer-version", "v0.1.0")
	base[slices.Index(base, "--manifest")+1] = "not-opened"
	pair := []string{"--fallback-bundle", fixture.dir, "--expected-fallback-manifest", pin, "--current-version", "v0.1.0", "--verify-staging"}
	for _, flags := range [][]string{
		{"--fallback-bundle", ""},
		{"--fallback-bundle", fixture.dir},
		{"--expected-fallback-manifest", pin},
		{"--fallback-bundle", fixture.dir, "--expected-fallback-manifest", pin},
		{"--fallback-bundle", fixture.dir, "--expected-fallback-manifest", pin, "--verify-staging"},
		{"--fallback-bundle", fixture.dir, "--expected-fallback-manifest", pin, "--current-version", "v0.1.0"},
		{"--fallback-bundle", fixture.dir, "--expected-fallback-manifest", pin[:12], "--current-version", "v0.1.0", "--verify-staging"},
		{"--fallback-bundle", fixture.dir, "--expected-fallback-manifest", pin, "--expected-fallback-manifest", pin, "--current-version", "v0.1.0", "--verify-staging"},
		{"--fallback-public-key", fixture.publicKey, "--expected-fallback-key-id", fixture.keyID},
		append(slices.Clone(pair), "--fallback-public-key", fixture.publicKey),
		append(slices.Clone(pair), "--expected-fallback-key-id", fixture.keyID),
		append(slices.Clone(pair), "--fallback-public-key", fixture.publicKey, "--expected-fallback-key-id", "invalid"),
		append(slices.Clone(pair), "--fallback-public-key", fixture.publicKey, "--expected-fallback-key-id", fixture.keyID, "--expected-fallback-key-id", fixture.keyID),
	} {
		var output bytes.Buffer
		code, err := run(append(slices.Clone(base), flags...), &output)
		if code != 1 || err == nil || strings.Contains(err.Error(), "not-opened") || output.Len() != 0 {
			t.Fatalf("incomplete fallback preflight reached file opening: code=%d err=%v output=%s", code, err, &output)
		}
	}
	wrongID := makeSignedResearchFixture(t, "v0.1.0")
	args := append(append(base, pair...), "--fallback-public-key", fixture.publicKey, "--expected-fallback-key-id", wrongID.keyID)
	var output bytes.Buffer
	code, err := run(args, &output)
	if code != 1 || err == nil || !strings.Contains(err.Error(), "does not match --expected-fallback-key-id") || output.Len() != 0 {
		t.Fatalf("fallback fingerprint was not checked before metadata: code=%d err=%v output=%s", code, err, &output)
	}
}

func fallbackManifestPin(t *testing.T, fixture signedResearchFixture) string {
	t.Helper()
	manifest, err := os.ReadFile(filepath.Join(fixture.dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(manifest))
}

func changeFallbackManifest(t *testing.T, fixture signedResearchFixture, key ed25519.PrivateKey, change func(*releaseverify.Manifest)) {
	t.Helper()
	manifestPath := filepath.Join(fixture.dir, "manifest.json")
	original, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	var manifest releaseverify.Manifest
	if err := json.Unmarshal(original, &manifest); err != nil {
		t.Fatal(err)
	}
	change(&manifest)
	updated, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, updated, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fixture.dir, "manifest.sig"), ed25519.Sign(key, updated), 0o600); err != nil {
		t.Fatal(err)
	}
}
