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
	"strconv"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/releaseverify"
)

func TestPlanInstallStagingByteLimit(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	candidate := makeSignedResearchFixtureWithKey(t, "v0.1.1", key)
	fallback := makeSignedResearchFixtureWithKey(t, "v0.1.0", key)
	sizeOf := func(fixture signedResearchFixture) int64 {
		info, err := os.Stat(filepath.Join(fixture.dir, "payload.bin"))
		if err != nil {
			t.Fatal(err)
		}
		return info.Size()
	}
	candidateBytes, fallbackBytes := sizeOf(candidate), sizeOf(fallback)
	for _, test := range []struct {
		name     string
		fallback bool
		limit    int64
		fits     bool
	}{
		{"single exceeds", false, candidateBytes - 1, false},
		{"single exact", false, candidateBytes, true},
		{"pair exceeds", true, candidateBytes + fallbackBytes - 1, false},
		{"pair exact", true, candidateBytes + fallbackBytes, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			scratch := t.TempDir()
			temp := scratch
			if !test.fits {
				temp = filepath.Join(scratch, "absent")
			}
			for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
				t.Setenv(name, temp)
			}
			args := append(candidate.args("plan-install", candidate), "--installer-version", "v0.1.0",
				"--current-version", "v0.1.0", "--verify-staging", "--staging-limit-bytes", strconv.FormatInt(test.limit, 10))
			retained := int64(0)
			if test.fallback {
				args = append(args, "--fallback-bundle", fallback.dir, "--expected-fallback-manifest", fallbackManifestPin(t, fallback))
				retained = fallbackBytes
			}
			want := releaseverify.StagingBudget{CandidatePayloadBytes: candidateBytes, FallbackPayloadBytes: retained,
				RequiredPayloadBytes: candidateBytes + retained, LimitBytes: test.limit, Fits: test.fits}
			var output bytes.Buffer
			code, err := run(args, &output)
			var plan releaseverify.InstallationPreview
			if err != nil || json.Unmarshal(output.Bytes(), &plan) != nil || plan.StagingBudget == nil || *plan.StagingBudget != want ||
				plan.InstallationAuthorized || len(plan.WriteOperations) != 0 || !plan.Verification.SignatureValid {
				t.Fatalf("unexpected limit report, code=%d err=%v: %s", code, err, &output)
			}
			if test.fallback && (plan.Fallback == nil || plan.Fallback.Verification == nil ||
				!plan.Fallback.Verification.SignatureValid || plan.Fallback.Verification.ArtifactsChecked != test.fits) {
				t.Fatalf("unexpected fallback coverage: %s", &output)
			}
			if test.fits && (code != 3 || !plan.Verification.Valid || plan.StagingVerified == nil || !*plan.StagingVerified) {
				t.Fatalf("exact limit did not stage verified bytes: %s", &output)
			}
			if !test.fits && (code != 2 || plan.Verification.ArtifactsChecked || plan.StagingVerified == nil || *plan.StagingVerified ||
				len(plan.LogicalPayloads) != 0 || !slices.Contains(plan.Blockers, "staging_byte_limit_exceeded") ||
				slices.Contains(plan.Verification.Findings, "temporary staging directory could not be created")) {
				t.Fatalf("byte refusal reached payload or scratch I/O: %s", &output)
			}
			entries, err := os.ReadDir(scratch)
			if err != nil || len(entries) != 0 {
				t.Fatal("staging left temporary files", entries, err)
			}
		})
	}
	args := append(candidate.args("plan-install", candidate), "--installer-version", "v0.1.0")
	for _, flags := range [][]string{
		{"--staging-limit-bytes", "1"},
		{"--verify-staging", "--staging-limit-bytes", "0"},
		{"--verify-staging", "--staging-limit-bytes", "1", "--staging-limit-bytes", "2"},
	} {
		var output bytes.Buffer
		if code, err := run(append(slices.Clone(args), flags...), &output); code != 1 || err == nil || output.Len() != 0 {
			t.Fatalf("invalid staging flags produced a plan: %v, %d, %v", flags, code, err)
		}
	}
}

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

func TestPlanInstallFallbackRC0Comparison(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const installed = "v0.1.0"
	const first = "bd63a9efdbbb1e067f3815317db0c888ed09803e"
	const second = "d386c2c5f81f1bcc1ebc76f98c7409c3fb6752fc"
	fallback, fallbackRecord := makeComparedResearchFixture(t, installed, first, installed, key)
	candidate, candidateRecord := makeComparedResearchFixture(t, "v0.1.1", second, "v0.1.1", key)
	sameRoot, sameRootRecord := makeComparedResearchFixture(t, installed, first, "v0.1.1", key)
	recordPath := filepath.Join(t.TempDir(), "fallback-receipt.txt")
	candidatePath := filepath.Join(t.TempDir(), "candidate-receipt.txt")
	if err := os.WriteFile(candidatePath, []byte(candidateRecord), 0600); err != nil {
		t.Fatal(err)
	}
	common := append(candidate.args("plan-install", candidate), "--installer-version", installed,
		"--current-version", installed, "--verify-staging", "--rc0-comparison-receipt", candidatePath,
		"--fallback-rc0-comparison-receipt", recordPath)
	start := strings.Index(fallbackRecord, "sha256sums=\n") + len("sha256sums=\n")
	bootSet := func(record string) string {
		rows := strings.Split(record[start:], "\n")
		return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.Join(rows[:3], "\n")+"\n")))
	}
	expected := releaseverify.RC0TrialImages{CandidateSHA256: bootSet(candidateRecord), FallbackSHA256: bootSet(fallbackRecord)}
	for _, trial := range []struct {
		name, record, sourceStatus, artifactStatus string
		fallback                                   signedResearchFixture
		code                                       int
	}{
		{"matching", fallbackRecord, "matched", "matched", fallback, 3},
		{"swapped receipt", candidateRecord, "mismatch", "", fallback, 2},
		{"wrong hashes", fallbackRecord[:start] + strings.Repeat("f", 64) + fallbackRecord[start+64:], "matched", "mismatch", fallback, 2},
		{"same root", sameRootRecord, "matched", "matched", sameRoot, 2},
	} {
		t.Run(trial.name, func(t *testing.T) {
			if err := os.WriteFile(recordPath, []byte(trial.record), 0600); err != nil {
				t.Fatal(err)
			}
			args := append(slices.Clone(common), "--fallback-bundle", trial.fallback.dir,
				"--expected-fallback-manifest", fallbackManifestPin(t, trial.fallback))
			if trial.name == "matching" {
				args = append(args, "--rc0-comparison-receipt-sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(candidateRecord))),
					"--fallback-rc0-comparison-receipt-sha256", fmt.Sprintf("%x", sha256.Sum256([]byte(fallbackRecord))))
			}
			var output bytes.Buffer
			code, err := run(args, &output)
			var plan releaseverify.InstallationPreview
			if code != trial.code || err != nil || json.Unmarshal(output.Bytes(), &plan) != nil ||
				plan.Fallback == nil || plan.Fallback.Verification == nil || plan.StagingVerified == nil {
				t.Fatalf("unexpected paired plan, code=%d err=%v output=%s", code, err, &output)
			}
			retained := plan.Fallback.Verification
			staged := trial.code == 3
			if !retained.SignatureValid || retained.SourceCommitStatus != trial.sourceStatus ||
				retained.ArtifactChecksumsStatus != trial.artifactStatus ||
				retained.ExpectedRC0ComparisonSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(trial.record))) ||
				plan.Verification.ExpectedRC0ComparisonSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(candidateRecord))) ||
				retained.ArtifactsChecked != staged || plan.Verification.ArtifactsChecked != staged ||
				*plan.StagingVerified != staged || plan.InstallationAuthorized || len(plan.WriteOperations) != 0 {
				t.Fatalf("unexpected source and staging evidence: %s", &output)
			}
			if staged {
				if plan.SchemaVersion != 2 || plan.RC0TrialImages == nil || *plan.RC0TrialImages != expected {
					t.Fatalf("verified staging lacks exact ordered boot set digests: %s", &output)
				}
			} else if plan.SchemaVersion != 1 || plan.RC0TrialImages != nil {
				t.Fatalf("refused staging declared a boot set binding: %s", &output)
			}
			if trial.name == "same root" && !slices.Contains(retained.Findings, "RC0 candidate and fallback must have different root filesystems") {
				t.Fatalf("same root did not report its staging refusal: %s", &output)
			}
			if trial.name == "matching" {
				altered := strings.Replace(fallbackRecord, "run_attempt=1", "run_attempt=2", 1)
				if altered == fallbackRecord {
					t.Fatal("fallback fixture is missing its original attempt")
				}
				if err := os.WriteFile(recordPath, []byte(altered), 0600); err != nil {
					t.Fatal(err)
				}
				output.Reset()
				code, err := run(args, &output)
				if code != 1 || err == nil || !strings.Contains(err.Error(), "--fallback-rc0-comparison-receipt differs") || output.Len() != 0 {
					t.Fatalf("expected the changed fallback receipt to be refused before staging: %d %v %s", code, err, &output)
				}
			}
		})
	}
}

func makeComparedResearchFixture(t *testing.T, version, commit, rootSeed string, key ed25519.PrivateKey) (signedResearchFixture, string) {
	t.Helper()
	fixture := makeSignedResearchFixtureWithKey(t, version, key)
	var receipt strings.Builder
	fmt.Fprintf(&receipt, "format=phantowd-rc0-reproducibility-v2\ncommit=%s\ntree=%s\n", commit, strings.Repeat("a", 40))
	receipt.WriteString("run_id=1\nrun_attempt=1\nlanes=one,two\nflashable=no\ninstallable=no\ncomparison=byte-for-byte\nsha256sums=\n")
	var artifacts []releaseverify.Artifact
	for _, name := range []string{"zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
		"buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv", "host-license-manifest.csv", "legal-files.sha256"} {
		seed := version
		if name == "rootfs.ext2" {
			seed = rootSeed
		}
		payload := []byte(seed + "/" + name)
		if err := os.WriteFile(filepath.Join(fixture.dir, name), payload, 0600); err != nil {
			t.Fatal(err)
		}
		sum := fmt.Sprintf("%x", sha256.Sum256(payload))
		fmt.Fprintf(&receipt, "%s  %s\n", sum, name)
		artifacts = append(artifacts, releaseverify.Artifact{Name: name, Role: "research", SizeBytes: int64(len(payload)), SHA256: sum})
	}
	changeFallbackManifest(t, fixture, key, func(manifest *releaseverify.Manifest) {
		manifest.SourceCommit = commit
		manifest.Artifacts = artifacts
	})
	return fixture, receipt.String()
}

func TestPlanInstallFallbackFlagsBeforeOpeningFiles(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.1")
	pin := fallbackManifestPin(t, fixture)
	base := append(fixture.args("plan-install", fixture), "--installer-version", "v0.1.0")
	base[slices.Index(base, "--manifest")+1] = "not-opened"
	pair := []string{"--fallback-bundle", fixture.dir, "--expected-fallback-manifest", pin, "--current-version", "v0.1.0", "--verify-staging"}
	for _, flags := range [][]string{
		{"--native-fallback"},
		{"--fallback-bundle", ""},
		{"--fallback-rc0-comparison-receipt", fixture.publicKey},
		append(slices.Clone(pair), "--fallback-rc0-comparison-receipt", ""),
		append(slices.Clone(pair), "--fallback-rc0-comparison-receipt", fixture.publicKey, "--fallback-rc0-comparison-receipt", fixture.publicKey),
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
		append(slices.Clone(pair), "--native-fallback"),
		append(slices.Clone(pair), "--native-fallback", "--fallback-rc0-comparison-receipt", "not-opened"),
		append(slices.Clone(pair), "--native-fallback", "--fallback-rc0-comparison-receipt", "not-opened",
			"--fallback-rc0-comparison-receipt-sha256", pin),
	} {
		var output bytes.Buffer
		code, err := run(append(slices.Clone(base), flags...), &output)
		if code != 1 || err == nil || strings.Contains(err.Error(), "not-opened") || output.Len() != 0 {
			t.Fatalf("incomplete fallback preflight reached file opening: code=%d err=%v output=%s", code, err, &output)
		}
	}
	var invalidReceiptOutput bytes.Buffer
	invalidReceipt := append(append(slices.Clone(base), pair...), "--fallback-rc0-comparison-receipt", fixture.publicKey)
	if code, err := run(invalidReceipt, &invalidReceiptOutput); code != 1 || err == nil ||
		!strings.Contains(err.Error(), "full RC0 comparison receipt") || invalidReceiptOutput.Len() != 0 {
		t.Fatalf("invalid fallback receipt reached bundle metadata, code=%d err=%v", code, err)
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
