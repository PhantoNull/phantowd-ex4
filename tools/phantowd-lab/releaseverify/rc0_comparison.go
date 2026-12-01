// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"errors"
	"io"
	"strconv"
	"strings"
)

// RC0ComparisonReceipt carries the source commit and byte roster from a
// previously verified full comparison. Parsing does not establish its origin.
type RC0ComparisonReceipt struct {
	commit    string
	checksums *ArtifactChecksums
	sha256    string
}

func rc0ResearchTarget(modelID, revision, channel string) bool {
	return modelID == "phantowd-ex4-research" && revision == "qemu-armv5-only" && channel == "nightly"
}

var errRC0ResearchTarget = errors.New("RC0 comparison applies to the nightly QEMU research target")

// InspectionPrerequisites supplies both expected build inputs from one
// retained comparison. Callers must establish trust in the receipt separately.
func (r *RC0ComparisonReceipt) InspectionPrerequisites(modelID, revision, channel string) (InspectionPrerequisites, error) {
	if r == nil || r.checksums == nil || !rc0ResearchTarget(modelID, revision, channel) {
		return InspectionPrerequisites{}, errRC0ResearchTarget
	}
	return InspectionPrerequisites{ExpectedSourceCommit: r.commit, ExpectedArtifactChecksums: r.checksums}, nil
}

// SHA256 returns the digest of the complete retained comparison receipt bytes.
func (r *RC0ComparisonReceipt) SHA256() string { return r.sha256 }

func ReadRC0ComparisonReceipt(reader io.Reader) (*RC0ComparisonReceipt, error) {
	const maxReceiptBytes = 8192
	if reader == nil {
		return nil, errors.New("expected a full RC0 comparison receipt")
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxReceiptBytes+1))
	if err != nil || len(data) > maxReceiptBytes {
		return nil, errors.New("cannot read bounded RC0 comparison receipt")
	}
	lines := strings.SplitN(string(data), "\n", 11)
	if len(lines) != 11 || lines[0] != "format=phantowd-rc0-reproducibility-v2" ||
		lines[5] != "lanes=one,two" || lines[6] != "flashable=no" ||
		lines[7] != "installable=no" || lines[8] != "comparison=byte-for-byte" ||
		lines[9] != "sha256sums=" {
		return nil, errors.New("expected a full RC0 comparison receipt")
	}
	commit, hasCommit := strings.CutPrefix(lines[1], "commit=")
	tree, hasTree := strings.CutPrefix(lines[2], "tree=")
	if !hasCommit || !hasTree || len(commit) != 40 || len(tree) != 40 ||
		!commitPattern.MatchString(commit) || !commitPattern.MatchString(tree) ||
		!canonicalReceiptNumber(lines[3], "run_id=") ||
		!canonicalReceiptNumber(lines[4], "run_attempt=") {
		return nil, errors.New("invalid RC0 comparison source or workflow identity")
	}
	checksums, err := ReadArtifactChecksums(strings.NewReader(lines[10]))
	if err != nil {
		return nil, err
	}
	// The receipt's checksum rows follow the RC0 build artifact order.
	names := [...]string{
		"zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
		"buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv",
		"host-license-manifest.csv", "legal-files.sha256",
	}
	rows := strings.Split(strings.TrimSuffix(lines[10], "\n"), "\n")
	if len(rows) != len(names) {
		return nil, errors.New("unexpected RC0 comparison payload roster")
	}
	for i, row := range rows {
		_, name, _ := strings.Cut(row, "  ")
		if name != names[i] {
			return nil, errors.New("unexpected RC0 comparison payload roster")
		}
	}
	return &RC0ComparisonReceipt{commit: commit, checksums: checksums, sha256: digest(data)}, nil
}

func canonicalReceiptNumber(field, prefix string) bool {
	value, found := strings.CutPrefix(field, prefix)
	number, err := strconv.ParseUint(value, 10, 64)
	return found && err == nil && number > 0 && strconv.FormatUint(number, 10) == value
}
