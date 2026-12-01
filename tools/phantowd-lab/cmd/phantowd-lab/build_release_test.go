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
	public, _, err := ed25519.GenerateKey(rand.Reader)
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

	refused := func(arguments []string, message string) {
		t.Helper()
		output.Reset()
		code, err := run(arguments, &output)
		if code != 1 || err == nil || !strings.Contains(err.Error(), message) || output.Len() != 0 {
			t.Fatal("expected refusal with no manifest", code, err)
		}
	}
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
	putReceipt(record)
	if err := os.WriteFile(filepath.Join(root, "sbom.cdx.json"), []byte("altered"), 0600); err != nil {
		t.Fatal(err)
	}
	refused(args, "payload bytes differ")
}
