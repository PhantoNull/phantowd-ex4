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
	recordSHA256 := fmt.Sprintf("%x", sha256.Sum256([]byte(record)))
	if err := json.Unmarshal(output.Bytes(), &manifest); err != nil ||
		manifest.SourceCommit != commit || len(manifest.Artifacts) != 10 ||
		manifest.SchemaVersion != 2 || manifest.RC0ComparisonSHA256 != recordSHA256 {
		t.Fatal("builder did not bind the exact build receipt", err)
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
	if !report.Valid || report.ExpectedRC0ComparisonSHA256 != recordSHA256 ||
		report.SignedRC0ComparisonSHA256 != recordSHA256 || report.RC0ComparisonStatus != "matched" ||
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
		plan.Verification.RC0ComparisonStatus != "matched" ||
		!*plan.StagingVerified || plan.InstallationAuthorized || len(plan.WriteOperations) != 0 {
		t.Fatal("receipt-bound staging preview differed", err, plan)
	}

	absent := append(append([]string(nil), inspection...), "--artifacts", filepath.Join(root, "absent"))
	withoutReceipt := append(append([]string(nil), inspection[:len(inspection)-2]...), "--artifacts", filepath.Join(root, "absent"))
	report = readInspection(2, withoutReceipt...)
	if !report.SignatureValid || report.ArtifactsChecked || report.RC0ComparisonStatus != "required" {
		t.Fatal("missing comparison receipt reached payload access", report)
	}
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
	const receiptPinFlag = "--rc0-comparison-receipt-sha256"
	pinnedBuild := append(append([]string(nil), args...), receiptPinFlag, recordSHA256)
	pinnedInspection := append(append([]string(nil), inspection...), receiptPinFlag, recordSHA256)
	output.Reset()
	if code, err := run(pinnedBuild, &output); code != 0 || err != nil || !bytes.Equal(output.Bytes(), signed) {
		t.Fatal("an independently pinned receipt changed the manifest bytes", code, err)
	}
	if report := readInspection(0, pinnedInspection...); !report.Valid || report.ExpectedRC0ComparisonSHA256 != recordSHA256 {
		t.Fatal("the signed inspection lost the receipt binding", report)
	}
	putReceipt(strings.Replace(record, "run_attempt=1", "run_attempt=2", 1))
	if report := readInspection(2, absent...); report.ArtifactsChecked ||
		report.ArtifactChecksumsStatus != "matched" || report.RC0ComparisonStatus != "mismatch" {
		t.Fatal("an alternate attempt reached payload access", report)
	}
	const mismatch = "--rc0-comparison-receipt differs from the independently recorded SHA-256"
	refused(pinnedBuild, mismatch)
	refused(pinnedInspection, mismatch)
	refused(append(append([]string(nil), planArgs...), receiptPinFlag, recordSHA256), mismatch)
	refused([]string{"inspect-github-release", "--tag", "v0.1.0-alpha.1", "--public-key", keyPath,
		"--model", "phantowd-ex4-research", "--revision", "qemu-armv5-only", "--channel", "nightly",
		"--rc0-comparison-receipt", recordPath, receiptPinFlag, recordSHA256}, mismatch)
	refused(append(pinnedBuild, receiptPinFlag, recordSHA256), "usage:")
	refused(append(append([]string(nil), args...), receiptPinFlag, strings.Repeat("A", 64)), "usage:")
	refused([]string{"inspect-github-release", "--tag", "v0.1.0-alpha.1", "--public-key", keyPath,
		"--model", "phantowd-ex4-research", "--revision", "qemu-armv5-only", "--channel", "nightly",
		receiptPinFlag, recordSHA256}, "requires --rc0-comparison-receipt")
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

	if err := os.WriteFile(filepath.Join(root, "spdx.schema.json"), []byte("fixture-spdx.schema.json"), 0600); err != nil {
		t.Fatal(err)
	}
	versioned := strings.Replace(combined, "release-v1", "release-v2", 1)
	versioned = strings.Replace(versioned, "\n"+header,
		"\nbuildroot_version=2025.02.18\nkernel_version=6.18.55\n"+header, 1)
	putReceipt(versioned)
	start := slices.Index(withSource, "--buildroot-version")
	versionlessArgs := slices.Delete(slices.Clone(withSource), start, start+4)
	output.Reset()
	expected := bytes.Replace(signed, []byte(fmt.Sprintf("%x", sha256.Sum256([]byte(combined)))),
		[]byte(fmt.Sprintf("%x", sha256.Sum256([]byte(versioned)))), 1)
	if code, err := run(versionlessArgs, &output); code != 0 || err != nil || !bytes.Equal(output.Bytes(), expected) {
		t.Fatal("builder did not derive both versions from the verified receipt", code, err)
	}
	signed = bytes.Clone(output.Bytes())
	if err := os.WriteFile(manifestPath, signed, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, ed25519.Sign(private, signed), 0600); err != nil {
		t.Fatal(err)
	}
	refused(append(slices.Clone(versionlessArgs), "--buildroot-version", "2025.02.19"), "declared component versions differ")
	refused(append(slices.Clone(versionlessArgs), "--kernel-version", "6.18.56"), "declared component versions differ")
	report = readInspection(0, inspection...)
	if !report.Valid || report.ComponentVersionsStatus != "matched" ||
		report.ExpectedComponentVersions == nil || report.ExpectedComponentVersions.Kernel != "6.18.55" {
		t.Fatal("signed component declarations did not match the retained versions", report)
	}
	for _, invalid := range []struct{ edit, replacement string }{
		{"buildroot_version=2025.02.18\n", ""},
		{"kernel_version=6.18.55", "kernel_version=v6.18.55"},
		{"kernel_version=6.18.55", "buildroot_version=6.18.55"},
	} {
		putReceipt(strings.Replace(versioned, invalid.edit, invalid.replacement, 1))
		refused(versionlessArgs, "invalid RC0 research component versions")
	}
	putReceipt(versioned)
	wrongKernel := bytes.Replace(signed, []byte("6.18.55"), []byte("6.18.56"), 1)
	if err := os.WriteFile(manifestPath, wrongKernel, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, ed25519.Sign(private, wrongKernel), 0600); err != nil {
		t.Fatal(err)
	}
	report = readInspection(2, absent...)
	if !report.SignatureValid || report.ArtifactsChecked || report.ComponentVersionsStatus != "mismatch" ||
		report.ComponentVersions == nil || report.ComponentVersions.Kernel != "6.18.56" {
		t.Fatal("signed kernel version mismatch reached payload access", report)
	}

	xzImage := []byte("native squashfs fixture")
	digest := func(value string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(value))) }
	identity := strings.Join(strings.Split(header, "\n")[1:5], "\n")
	xzRecord := "format=phantowd-rc0-native-xz-comparison-v3\n" +
		"squashfs_sha256=" + digest(string(xzImage)) + "\n" + fmt.Sprintf("squashfs_bytes=%d\n", len(xzImage)) +
		"ext2_sha256=" + digest("fixture-rootfs.ext2") + "\n" +
		"kernel_sha256=" + digest("fixture-zImage") + "\n" +
		"dtb_sha256=" + digest("fixture-versatile-pb.dtb") + "\n" +
		"packing_report_sha256=" + digest("packing evidence") + "\nverified_paths=42\n"
	for _, lane := range []string{"one", "two"} {
		source := "format=phantowd-rc0-research-source-v2\n" + identity + "\nlane=" + lane + "\nflashable=no\ninstallable=no\n"
		xzRecord += "lane_" + lane + "_source_sha256=" + digest(source) + "\n" +
			"lane_" + lane + "_serial_sha256=" + digest("serial "+lane) + "\n"
		for _, phase := range []string{"seed", "verify", "rotated"} {
			xzRecord += "lane_" + lane + "_persistence_" + phase + "_sha256=" + digest(lane+phase) + "\n"
		}
		for _, role := range []string{"server", "client"} {
			xzRecord += "lane_" + lane + "_mixed_" + role + "_sha256=" + digest(lane+role) + "\n"
		}
	}
	xzRecord += "comparison=byte-for-byte\nread_only_qemu_boots=2\nmanagement_qemu_boots=6\nmixed_qemu_boots=4\nflashable=no\ninstallable=no\n"
	nativeReceipt := func(xz string) string {
		return "format=phantowd-rc0-native-release-v1\nbase_receipt_sha256=" + digest(versioned) +
			"\nxz_comparison_sha256=" + digest(xz) + "\nbase_receipt=\n" + versioned + "xz_comparison=\n" + xz
	}
	putReceipt(nativeReceipt(strings.Replace(xzRecord, "lane_one_source_", "wrong_lane_source_", 1)))
	refused(versionlessArgs, "source lanes")
	putReceipt(nativeReceipt(strings.Replace(xzRecord, digest("fixture-rootfs.ext2"), digest("different ext2"), 1)))
	refused(versionlessArgs, "boot files")
	for _, logs := range [][2]string{{"serial one", "serial two"}, {"oneseed", "twoseed"},
		{"oneverify", "twoverify"}, {"onerotated", "tworotated"}, {"oneserver", "twoserver"}, {"oneclient", "twoclient"}} {
		putReceipt(nativeReceipt(strings.Replace(xzRecord, digest(logs[1]), digest(logs[0]), 1)))
		refused(versionlessArgs, "shares a guest log between lanes")
	}
	putReceipt(nativeReceipt(xzRecord))
	refused(versionlessArgs, "payload names differ")
	nativeArgs := append(slices.Clone(versionlessArgs), "--artifact", "rootfs.squashfs:research",
		"--artifact", "rc0-xz-comparison.txt:research")
	for name, payload := range map[string][]byte{"rootfs.squashfs": xzImage, "rc0-xz-comparison.txt": []byte(xzRecord)} {
		if err := os.WriteFile(filepath.Join(root, name), payload, 0600); err != nil {
			t.Fatal(err)
		}
	}
	sizeLine := fmt.Sprintf("squashfs_bytes=%d\n", len(xzImage))
	wrongSizeRecord := strings.Replace(xzRecord, sizeLine, fmt.Sprintf("squashfs_bytes=%d\n", len(xzImage)+1), 1)
	comparisonPath := filepath.Join(root, "rc0-xz-comparison.txt")
	if err := os.WriteFile(comparisonPath, []byte(wrongSizeRecord), 0600); err != nil {
		t.Fatal(err)
	}
	putReceipt(nativeReceipt(wrongSizeRecord))
	refused(nativeArgs, "payload size differs from the RC0 comparison receipt")
	putReceipt(nativeReceipt(strings.Replace(xzRecord, sizeLine, "squashfs_bytes=1073741825\n", 1)))
	refused(nativeArgs, "invalid native XZ image or packing evidence")
	if err := os.WriteFile(comparisonPath, []byte(xzRecord), 0600); err != nil {
		t.Fatal(err)
	}
	putReceipt(nativeReceipt(xzRecord))
	output.Reset()
	if code, err := run(nativeArgs, &output); code != 0 || err != nil {
		t.Fatal(code, err)
	}
	nativeManifest := bytes.Clone(output.Bytes())
	if err := os.WriteFile(manifestPath, nativeManifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, ed25519.Sign(private, nativeManifest), 0600); err != nil {
		t.Fatal(err)
	}
	report = readInspection(0, inspection...)
	if !report.Valid || len(report.Artifacts) != 14 || report.ComponentVersionsStatus != "matched" {
		t.Fatal("native receipt did not bind signed images, source and component versions", report)
	}
	for _, name := range []string{"rootfs.squashfs", "rc0-xz-comparison.txt"} {
		var changed releaseverify.Manifest
		if err := json.Unmarshal(nativeManifest, &changed); err != nil {
			t.Fatal(err)
		}
		for i := range changed.Artifacts {
			if changed.Artifacts[i].Name == name {
				changed.Artifacts[i].SizeBytes++
			}
		}
		raw, err := json.Marshal(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(signaturePath, ed25519.Sign(private, raw), 0600); err != nil {
			t.Fatal(err)
		}
		report = readInspection(2, absent...)
		if !report.SignatureValid || report.ArtifactsChecked || report.ArtifactChecksumsStatus != "mismatch" {
			t.Fatal("signed native size mismatch reached payload access", name, report)
		}
	}
	if err := os.WriteFile(manifestPath, nativeManifest, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, ed25519.Sign(private, nativeManifest), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "rootfs.squashfs"), bytes.Repeat([]byte{'x'}, len(xzImage)), 0600); err != nil {
		t.Fatal(err)
	}
	report = readInspection(2, inspection...)
	if !report.SignatureValid || !report.ArtifactsChecked || report.ArtifactsValid {
		t.Fatal("changed native root passed signed payload verification", report)
	}

	putReceipt(record)
	if err := os.WriteFile(filepath.Join(root, "sbom.cdx.json"), []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	refused(args, "payload bytes differ")
}
