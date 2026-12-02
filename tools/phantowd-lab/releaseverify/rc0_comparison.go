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
// full image comparison, optionally accompanied by verified source assets.
// Parsing does not establish its origin.
type RC0ComparisonReceipt struct {
	commit        string
	checksums     *ArtifactChecksums
	versions      *ComponentVersions
	sha256        string
	bootSetSHA256 string
}

// ComponentVersions are the Buildroot and kernel releases in the build evidence.
type ComponentVersions struct {
	Buildroot string `json:"buildroot"`
	Kernel    string `json:"kernel"`
}

const rc0ResearchModelID = "phantowd-ex4-research"

func rc0ResearchTarget(modelID, revision, channel string) bool {
	return modelID == rc0ResearchModelID && revision == "qemu-armv5-only" && channel == "nightly"
}

var errRC0ResearchTarget = errors.New("RC0 comparison applies to the nightly QEMU research target")

// InspectionPrerequisites supplies the expected build inputs from one
// retained comparison. Callers must establish trust in the receipt separately.
func (r *RC0ComparisonReceipt) InspectionPrerequisites(modelID, revision, channel string) (InspectionPrerequisites, error) {
	if r == nil || r.checksums == nil || !rc0ResearchTarget(modelID, revision, channel) {
		return InspectionPrerequisites{}, errRC0ResearchTarget
	}
	prerequisites := InspectionPrerequisites{ExpectedSourceCommit: r.commit, ExpectedArtifactChecksums: r.checksums, rc0Comparison: r}
	if r.versions != nil {
		versions := *r.versions
		prerequisites.ExpectedComponentVersions = &versions
	}
	return prerequisites, nil
}

// SHA256 returns the digest of the complete retained receipt bytes.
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
	imageReceipt := string(data)
	var sourceRows string
	var versions *ComponentVersions
	format, combined, _ := strings.Cut(imageReceipt, "\n")
	switch format {
	case "format=phantowd-rc0-research-release-v1", "format=phantowd-rc0-research-release-v2":
		pinLine, embedded, _ := strings.Cut(combined, "\n")
		pin, hasPin := strings.CutPrefix(pinLine, "image_comparison_sha256=")
		if format == "format=phantowd-rc0-research-release-v2" {
			header := strings.SplitN(embedded, "\n", 3)
			if len(header) != 3 {
				return nil, errors.New("invalid RC0 research component versions")
			}
			buildroot, hasBuildroot := strings.CutPrefix(header[0], "buildroot_version=")
			kernel, hasKernel := strings.CutPrefix(header[1], "kernel_version=")
			if !hasBuildroot || !hasKernel || !rc0ComponentVersion(buildroot) || !rc0ComponentVersion(kernel) {
				return nil, errors.New("invalid RC0 research component versions")
			}
			versions, embedded = &ComponentVersions{Buildroot: buildroot, Kernel: kernel}, header[2]
		}
		imageBody, source, hasSource := strings.Cut(embedded, "\nsource_sha256sums=\n")
		imageReceipt, sourceRows = imageBody+"\n", source
		if !hasPin || !hasSource || digest([]byte(imageReceipt)) != pin {
			return nil, errors.New("invalid embedded RC0 image comparison digest")
		}
		if !rc0ChecksumOrder(sourceRows, "rc0-source.tar.gz", "spdx.schema.json") {
			return nil, errors.New("unexpected RC0 research source payload roster")
		}
	}
	lines := strings.SplitN(imageReceipt, "\n", 11)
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
	// The receipt's checksum rows follow the RC0 build artifact order.
	if !rc0ChecksumOrder(lines[10],
		"zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
		"buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv",
		"host-license-manifest.csv", "legal-files.sha256",
	) {
		return nil, errors.New("unexpected RC0 comparison payload roster")
	}
	checksums, err := ReadArtifactChecksums(strings.NewReader(lines[10] + sourceRows))
	if err != nil {
		return nil, err
	}
	// The RC0 trial hashes the first three complete checksum rows in this order.
	bootRows := strings.SplitN(lines[10], "\n", 4)
	return &RC0ComparisonReceipt{
		commit: commit, checksums: checksums, versions: versions, sha256: digest(data),
		bootSetSHA256: digest([]byte(strings.Join(bootRows[:3], "\n") + "\n")),
	}, nil
}

func rc0ComponentVersion(version string) bool {
	return !strings.HasPrefix(version, "v") && componentVersionPattern.MatchString(version)
}

func rc0ChecksumOrder(data string, names ...string) bool {
	if !strings.HasSuffix(data, "\n") {
		return false
	}
	rows := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	if len(rows) != len(names) {
		return false
	}
	for i, row := range rows {
		_, name, _ := strings.Cut(row, "  ")
		if name != names[i] {
			return false
		}
	}
	return true
}

func canonicalReceiptNumber(field, prefix string) bool {
	value, found := strings.CutPrefix(field, prefix)
	number, err := strconv.ParseUint(value, 10, 64)
	return found && err == nil && number > 0 && strconv.FormatUint(number, 10) == value
}
