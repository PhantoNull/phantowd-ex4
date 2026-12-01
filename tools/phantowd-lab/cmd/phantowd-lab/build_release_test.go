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
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/releaseverify"
)

func TestBuildReleaseManifestWithExpectedArtifactChecksums(t *testing.T) {
	root := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	key := write("public-key", public)
	commit := strings.Repeat("d", 40)
	args := []string{"build-release-manifest", "--artifacts", root, "--public-key", key,
		"--release-version", "v0.1.0-alpha.1", "--channel", "nightly",
		"--model", "phantowd-ex4-research", "--revision", "qemu-armv5-only", "--source-commit", commit,
		"--buildroot-version", "2025.02.18", "--kernel-version", "6.18.55", "--minimum-installer", "v0.1.0"}
	var checksums strings.Builder
	for _, name := range []string{"rootfs.ext2", "rc0-source.tar.gz", "spdx.schema.json"} {
		data := []byte("synthetic " + name)
		write(name, data)
		fmt.Fprintf(&checksums, "%x  %s\n", sha256.Sum256(data), name)
		args = append(args, "--artifact", name+":research")
	}
	sums := write("release.sha256", []byte(checksums.String()))
	args = append(args, "--expected-artifact-checksums", sums)
	var output bytes.Buffer
	if code, err := run(args, &output); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	manifest := write("manifest.json", output.Bytes())
	signature := write("manifest.sig", ed25519.Sign(private, output.Bytes()))
	inspection := []string{"inspect-release", "--artifacts", root, "--public-key", key,
		"--manifest", manifest, "--signature", signature, "--channel", "nightly",
		"--model", "phantowd-ex4-research", "--revision", "qemu-armv5-only",
		"--expected-source-commit", commit, "--expected-artifact-checksums", sums}
	output.Reset()
	if code, err := run(inspection, &output); code != 0 || err != nil {
		t.Fatal(code, err, output.String())
	}
	var report releaseverify.Report
	if err := json.Unmarshal(output.Bytes(), &report); err != nil || !report.Valid ||
		report.InstallationAuthorized || report.ArtifactChecksumsStatus != "matched" || len(report.Artifacts) != 3 {
		t.Fatal("combined signed artifact check failed", err, report)
	}
	for _, invalid := range [][]string{
		{"--artifact", "other.tar.gz:research"},
		{"--rc0-comparison-receipt", sums},
	} {
		output.Reset()
		if code, err := run(append(append([]string(nil), args...), invalid...), &output); code != 1 || err == nil || output.Len() != 0 {
			t.Fatal("invalid checksum constraints emitted metadata", code, err)
		}
	}
	write("rc0-source.tar.gz", []byte("changed source"))
	output.Reset()
	if code, err := run(args, &output); code != 1 || err == nil || output.Len() != 0 {
		t.Fatal("incorrect source bytes emitted metadata", code, err)
	}
	if code, err := run(inspection, &output); code != 2 || err != nil {
		t.Fatal("signed source corruption passed verification", code, err)
	}
}

func TestBuildReleaseManifestCommandProducesUnsignedSchema1(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "test-payload.bin"), []byte("synthetic payload"), 0600); err != nil {
		t.Fatal(err)
	}
	// Test-only private key remains in memory; only the public fixture is a file.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "public-key")
	if err := os.WriteFile(keyPath, public, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"build-release-manifest", "--artifacts", root, "--public-key", keyPath,
		"--release-version", "v0.1.0-alpha.1", "--channel", "nightly", "--model", "wd-my-cloud-ex4",
		"--revision", "board-r2", "--revision", "board-r1", "--source-commit", strings.Repeat("1", 40),
		"--buildroot-version", "2025.02.18", "--kernel-version", "6.18.55", "--minimum-installer", "v0.1.0",
		"--artifact", "test-payload.bin:test-payload"}
	var output bytes.Buffer
	code, err := run(args, &output)
	if err != nil || code != 0 {
		t.Fatal("new release builder command unavailable", code, err)
	}
	var manifest releaseverify.Manifest
	if err := json.Unmarshal(output.Bytes(), &manifest); err != nil || len(manifest.Artifacts) != 1 {
		t.Fatal("invalid command output", err)
	}
	report, err := releaseverify.Inspect(bytes.NewReader(output.Bytes()), bytes.NewReader(ed25519.Sign(private, output.Bytes())),
		public, root, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || !report.Valid || report.InstallationAuthorized || report.HardwareQualified {
		t.Fatal("command/verifier mismatch", err)
	}
	before := append([]byte(nil), output.Bytes()...)
	output.Reset()
	code, err = run(args, &output)
	if err != nil || code != 0 || !bytes.Equal(before, output.Bytes()) {
		t.Fatal("nondeterministic command", code, err)
	}
	for _, extra := range [][]string{
		{"unexpected-positional"}, {"--private-key", "private-marker"}, {"--artifact", "../private-marker:test"},
		{"--artifact", "test-payload.bin:test-payload"}, {"--artifact", "ambiguous"},
		{"--revision", "all"}, {"--release-version", "invalid"},
	} {
		output.Reset()
		code, err := run(append(append([]string(nil), args...), extra...), &output)
		if err == nil || code != 1 || output.Len() != 0 {
			t.Fatal("invalid command emitted metadata", code, err)
		}
	}
}

func TestBuildReleaseManifestWithRC0Comparison(t *testing.T) {
	root := t.TempDir()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyPath, recordPath := filepath.Join(root, "public-key"), filepath.Join(root, "receipt.txt")
	if err := os.WriteFile(keyPath, public, 0600); err != nil {
		t.Fatal(err)
	}
	const commit = "bd63a9efdbbb1e067f3815317db0c888ed09803e"
	header := "format=phantowd-rc0-reproducibility-v2\ncommit=" + commit +
		"\ntree=9861836bb9b82b7c17e5a49ef31075a9d26b2793\nrun_id=46648892766\n" +
		"run_attempt=1\nlanes=one,two\nflashable=no\ninstallable=no\n" +
		"comparison=byte-for-byte\nsha256sums=\n"
	var checksumRows strings.Builder
	args := []string{"build-release-manifest", "--artifacts", root, "--public-key", keyPath,
		"--release-version", "v0.1.0-alpha.1", "--channel", "nightly",
		"--model", "phantowd-ex4-research", "--revision", "qemu-armv5-only",
		"--buildroot-version", "2025.02.18", "--kernel-version", "6.18.55",
		"--minimum-installer", "v0.1.0", "--rc0-comparison-receipt", recordPath}
	for _, name := range []string{
		"zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
		"buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv",
		"host-license-manifest.csv", "legal-files.sha256",
	} {
		payload := []byte("fixture-" + name)
		if err := os.WriteFile(filepath.Join(root, name), payload, 0600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&checksumRows, "%x  %s\n", sha256.Sum256(payload), name)
		args = append(args, "--artifact", name+":research")
	}
	record := header + checksumRows.String()
	putReceipt := func(content string) {
		t.Helper()
		if err := os.WriteFile(recordPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	putReceipt(record)
	var output bytes.Buffer
	if code, err := run(args, &output); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	var manifest releaseverify.Manifest
	if err := json.Unmarshal(output.Bytes(), &manifest); err != nil ||
		manifest.SourceCommit != commit || len(manifest.Artifacts) != 10 {
		t.Fatal("builder did not use the comparison commit and roster", err)
	}
	signed := append([]byte(nil), output.Bytes()...)
	manifestPath, signaturePath := filepath.Join(root, "manifest.json"), filepath.Join(root, "manifest.sig")
	if err := os.WriteFile(manifestPath, signed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, ed25519.Sign(private, signed), 0600); err != nil {
		t.Fatal(err)
	}
	inspection := []string{"inspect-release", "--artifacts", root, "--public-key", keyPath,
		"--manifest", manifestPath, "--signature", signaturePath, "--channel", "nightly",
		"--model", "phantowd-ex4-research", "--revision", "qemu-armv5-only",
		"--rc0-comparison-receipt", recordPath}
	readInspection := func(expectedCode int, arguments ...string) releaseverify.Report {
		t.Helper()
		output.Reset()
		code, err := run(arguments, &output)
		if code != expectedCode || err != nil {
			t.Fatal(code, err, output.String())
		}
		var report releaseverify.Report
		if err := json.Unmarshal(output.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		return report
	}
	report := readInspection(0, inspection...)
	recordSHA256 := fmt.Sprintf("%x", sha256.Sum256([]byte(record)))
	if !report.Valid || report.ExpectedRC0ComparisonSHA256 != recordSHA256 ||
		report.SourceCommitStatus != "matched" || report.ArtifactChecksumsStatus != "matched" ||
		report.InstallationAuthorized {
		t.Fatal("receipt did not bind verified source and artifacts", report)
	}
	planArgs := append([]string{"plan-install"}, inspection[1:]...)
	planArgs = append(planArgs, "--installer-version", "v0.1.0", "--verify-staging")
	output.Reset()
	if code, err := run(planArgs, &output); code != 3 || err != nil {
		t.Fatal(code, err)
	}
	var plan releaseverify.InstallationPreview
	if err := json.Unmarshal(output.Bytes(), &plan); err != nil || !plan.Verification.Valid ||
		plan.Verification.ExpectedRC0ComparisonSHA256 != recordSHA256 || plan.StagingVerified == nil ||
		!*plan.StagingVerified || plan.InstallationAuthorized || len(plan.WriteOperations) != 0 {
		t.Fatal("receipt-bound staging preview differed", err, plan)
	}

	absent := append(append([]string(nil), inspection...), "--artifacts", filepath.Join(root, "absent"))
	putReceipt(strings.Replace(record, commit, strings.Repeat("a", 40), 1))
	report = readInspection(2, absent...)
	if !report.SignatureValid || report.ArtifactsChecked || report.SourceCommitStatus != "mismatch" {
		t.Fatal("source mismatch reached payload access", report)
	}
	rows := checksumRows.String()
	putReceipt(header + strings.Repeat("f", 64) + rows[64:])
	report = readInspection(2, absent...)
	if !report.SignatureValid || report.ArtifactsChecked || report.ArtifactChecksumsStatus != "mismatch" {
		t.Fatal("checksum mismatch reached payload access", report)
	}
	putReceipt(record)

	refused := func(arguments []string, message string) {
		t.Helper()
		output.Reset()
		code, err := run(arguments, &output)
		if code != 1 || err == nil || !strings.Contains(err.Error(), message) || output.Len() != 0 {
			t.Fatal("expected refusal with no manifest", code, err)
		}
	}
	refused(append(append([]string(nil), inspection...), "--expected-source-commit", commit),
		"use either --rc0-comparison-receipt")
	refused(append(append([]string(nil), inspection...), "--expected-artifact-checksums", recordPath),
		"use either --rc0-comparison-receipt")
	refused(append(append([]string(nil), inspection...), "--channel", "stable"), "nightly QEMU")
	withoutLastPayload := args[:len(args)-2]
	refused(withoutLastPayload, "payload names differ")
	refused(append(append([]string(nil), args...), "--source-commit", strings.Repeat("a", 40)), "declared source differs")
	refused(append(append([]string(nil), args...), "--channel", "stable"), "nightly QEMU")
	refused(append(append([]string(nil), args...), "--rc0-comparison-receipt", recordPath), "usage:")
	for _, invalid := range []struct{ edit, replacement, message string }{
		{"comparison=byte-for-byte", "comparison=compiled-only", "full RC0 comparison receipt"},
		{"installable=no", "installable=yes", "full RC0 comparison receipt"},
		{"run_attempt=1", "run_attempt=01", "workflow identity"},
		{"  legal-files.sha256", "  incorrect.txt", "payload roster"},
	} {
		putReceipt(strings.Replace(record, invalid.edit, invalid.replacement, 1))
		refused(args, invalid.message)
	}

	var sourceRows strings.Builder
	withSource := append([]string(nil), args...)
	for _, name := range []string{"rc0-source.tar.gz", "spdx.schema.json"} {
		payload := []byte("fixture-" + name)
		if err := os.WriteFile(filepath.Join(root, name), payload, 0600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&sourceRows, "%x  %s\n", sha256.Sum256(payload), name)
		withSource = append(withSource, "--artifact", name+":research")
	}
	combined := fmt.Sprintf("format=phantowd-rc0-research-release-v1\nimage_comparison_sha256=%x\n",
		sha256.Sum256([]byte(record))) + record + "source_sha256sums=\n" + sourceRows.String()
	putReceipt(combined)
	output.Reset()
	if code, err := run(withSource, &output); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	signed = append([]byte(nil), output.Bytes()...)
	if err := json.Unmarshal(signed, &manifest); err != nil ||
		manifest.SourceCommit != commit || len(manifest.Artifacts) != 12 {
		t.Fatal("builder did not use the combined receipt identity and roster", err)
	}
	if err := os.WriteFile(manifestPath, signed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, ed25519.Sign(private, signed), 0600); err != nil {
		t.Fatal(err)
	}
	report = readInspection(0, inspection...)
	if !report.Valid || report.ExpectedRC0ComparisonSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(combined))) ||
		report.ExpectedArtifactChecksumsSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(rows+sourceRows.String()))) ||
		report.SourceCommitStatus != "matched" || report.ArtifactChecksumsStatus != "matched" ||
		report.InstallationAuthorized {
		t.Fatal("combined receipt did not bind verified source and artifacts", report)
	}
	putReceipt(strings.Replace(combined, commit, strings.Repeat("a", 40), 1))
	refused(withSource, "embedded RC0 image comparison digest")
	putReceipt(strings.Replace(combined, "spdx.schema.json", "other.schema.json", 1))
	refused(withSource, "research source payload roster")
	putReceipt(strings.TrimSuffix(combined, "\n"))
	refused(withSource, "research source payload roster")
	putReceipt(combined)
	refused(args, "payload names differ")
	if err := os.WriteFile(filepath.Join(root, "spdx.schema.json"), []byte("changed-spdx.schema.json"), 0600); err != nil {
		t.Fatal(err)
	}
	refused(withSource, "payload bytes differ")
	report = readInspection(2, inspection...)
	if !report.SignatureValid || !report.ArtifactsChecked || report.Valid {
		t.Fatal("changed source companion passed payload verification", report)
	}

	putReceipt(record)
	if err := os.WriteFile(filepath.Join(root, "sbom.cdx.json"), []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	refused(args, "payload bytes differ")
}
