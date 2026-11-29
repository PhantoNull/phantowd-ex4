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

type signedResearchFixture struct {
	dir, publicKey, keyID string
}

func makeSignedResearchFixture(t *testing.T, version string) signedResearchFixture {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return makeSignedResearchFixtureWithKey(t, version, private)
}

func makeSignedResearchFixtureWithKey(t *testing.T, version string, private ed25519.PrivateKey) signedResearchFixture {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	public := private.Public().(ed25519.PublicKey)
	write("release.pub", public)
	write("payload.bin", []byte("synthetic research release "+version))
	manifest, err := releaseverify.BuildUnsignedManifest(releaseverify.BuildSpec{
		ReleaseVersion: version, Channel: "nightly", ModelID: "phantowd-ex4-research",
		HardwareRevisions: []string{"qemu-armv5-only"}, SourceCommit: strings.Repeat("1", 40),
		BuildrootVersion: "2025.02.18", KernelVersion: "6.18.55", MinimumInstaller: "v0.1.0",
	}, []releaseverify.PayloadSpec{{Name: "payload.bin", Role: "test-payload"}}, dir, public)
	if err != nil {
		t.Fatal(err)
	}
	write("manifest.json", manifest)
	write("manifest.sig", ed25519.Sign(private, manifest))
	return signedResearchFixture{dir, filepath.Join(dir, "release.pub"), fmt.Sprintf("sha256:%x", sha256.Sum256(public))}
}

func (fixture signedResearchFixture) args(command string, key signedResearchFixture) []string {
	return append([]string{command, "--manifest", filepath.Join(fixture.dir, "manifest.json"),
		"--signature", filepath.Join(fixture.dir, "manifest.sig"), "--artifacts", fixture.dir}, researchTrustArgs(key)...)
}

func researchTrustArgs(key signedResearchFixture) []string {
	return []string{"--model", "phantowd-ex4-research", "--revision", "qemu-armv5-only", "--channel", "nightly",
		"--public-key", key.publicKey, "--expected-key-id", key.keyID}
}

func TestReleaseTrustReplacementOffline(t *testing.T) {
	original := makeSignedResearchFixture(t, "v0.1.0")
	replacement := makeSignedResearchFixture(t, "v0.1.1")
	for _, key := range []signedResearchFixture{original, replacement} {
		var output bytes.Buffer
		code, err := run(key.args("inspect-release", key), &output)
		var report releaseverify.Report
		if err != nil || code != 0 || json.Unmarshal(output.Bytes(), &report) != nil ||
			!report.Valid || !report.ArtifactsValid || report.SigningKeyID != key.keyID {
			t.Fatalf("matching signing key failed, code=%d err=%v output=%s", code, err, &output)
		}
	}

	t.Run("prior release refused before payload access", func(t *testing.T) {
		args := original.args("inspect-release", replacement)
		args[slices.Index(args, "--artifacts")+1] = filepath.Join(original.dir, "missing")
		var output bytes.Buffer
		code, err := run(args, &output)
		var report releaseverify.Report
		if err != nil || code != 2 || json.Unmarshal(output.Bytes(), &report) != nil ||
			report.Valid || report.SignatureValid || report.ArtifactsChecked {
			t.Fatalf("prior signature reached payload verification, code=%d err=%v output=%s", code, err, &output)
		}
	})

	t.Run("replacement can stage", func(t *testing.T) {
		args := append(replacement.args("plan-install", replacement), "--installer-version", "v0.1.0", "--verify-staging")
		var output bytes.Buffer
		code, err := run(args, &output)
		var plan releaseverify.InstallationPreview
		if err != nil || code != 3 || json.Unmarshal(output.Bytes(), &plan) != nil ||
			!plan.Verification.Valid || plan.StagingVerified == nil || !*plan.StagingVerified ||
			plan.InstallationAuthorized || len(plan.WriteOperations) != 0 {
			t.Fatalf("replacement staging failed, code=%d err=%v output=%s", code, err, &output)
		}
	})
}

func TestReleaseFingerprintCheckedBeforeManifestOrNetwork(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	for _, command := range []string{"inspect-release", "plan-install", "inspect-github-release"} {
		t.Run(command, func(t *testing.T) {
			args := append([]string{command, "--tag", "v0.1.1"}, researchTrustArgs(fixture)...)
			if command != "inspect-github-release" {
				args = fixture.args(command, fixture)
				args[slices.Index(args, "--manifest")+1] = filepath.Join(fixture.dir, "missing")
			}
			if command == "plan-install" {
				args = append(args, "--installer-version", "v0.1.0")
			}
			idIndex := slices.Index(args, "--expected-key-id") + 1
			args[idIndex] = "sha256:" + strings.Repeat("0", 64)
			var output bytes.Buffer
			code, err := run(args, &output)
			if code != 1 || err == nil || !strings.Contains(err.Error(), "does not match --expected-key-id") || output.Len() != 0 {
				t.Fatalf("wrong key reached release inputs, code=%d err=%v output=%s", code, err, &output)
			}
			for _, invalid := range []string{"", "sha256:" + strings.Repeat("A", 64), "sha256:" + strings.Repeat("g", 64), "sha256:fade"} {
				args[idIndex] = invalid
				code, err := run(args, &output)
				if code != 1 || err == nil || !strings.HasPrefix(err.Error(), "usage:") || output.Len() != 0 {
					t.Fatalf("invalid key ID accepted, code=%d err=%v output=%s", code, err, &output)
				}
			}
			args[idIndex] = fixture.keyID
			code, err = run(append(args, "--expected-key-id", fixture.keyID), &output)
			if code != 1 || err == nil || !strings.HasPrefix(err.Error(), "usage:") || output.Len() != 0 {
				t.Fatalf("duplicate key ID accepted, code=%d err=%v output=%s", code, err, &output)
			}
		})
	}
}
