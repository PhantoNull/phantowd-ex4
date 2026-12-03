// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"errors"
	"io"
	"strings"
)

// ArtifactChecksums holds a bounded list of independently obtained payload
// names and SHA-256 digests in the ordinary sha256sum text format.
type ArtifactChecksums struct {
	hashes     map[string]string
	knownSizes map[string]int64
	digest     string
}

func ReadArtifactChecksums(r io.Reader) (*ArtifactChecksums, error) {
	const maxBytes = maxArtifacts * (64 + 2 + 128 + 1)
	if r == nil {
		return nil, errors.New("expected artifact checksums require an input")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, errors.New("could not read expected artifact checksums")
	}
	if len(data) == 0 || len(data) > maxBytes || data[len(data)-1] != '\n' {
		return nil, errors.New("expected artifact checksums must be a bounded, newline-terminated sha256sum file")
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	if len(lines) > maxArtifacts {
		return nil, errors.New("too many expected artifact checksums")
	}
	hashes := make(map[string]string, len(lines))
	seen := make(map[string]bool, len(lines))
	for _, line := range lines {
		checksum, name, found := strings.Cut(line, "  ")
		if !found || !digestPattern.MatchString(checksum) || !validArtifactName(name) {
			return nil, errors.New("invalid expected artifact checksum row")
		}
		folded := strings.ToLower(name)
		if seen[folded] {
			return nil, errors.New("duplicate name in expected artifact checksums")
		}
		seen[folded] = true
		hashes[name] = checksum
	}
	return &ArtifactChecksums{hashes: hashes, digest: digest(data)}, nil
}

func (c *ArtifactChecksums) matches(artifacts []Artifact) bool {
	if len(c.hashes) != len(artifacts) {
		return false
	}
	for _, artifact := range artifacts {
		if c.hashes[artifact.Name] != artifact.SHA256 || !c.matchesSize(artifact.Name, artifact.SizeBytes) {
			return false
		}
	}
	return true
}

func (c *ArtifactChecksums) matchesSize(name string, size int64) bool {
	expected, known := c.knownSizes[name]
	return !known || size == expected
}

// RequireArtifactChecksums binds an independently obtained artifact roster to
// an authenticated manifest, including sizes supplied by a build receipt. The
// bound manifest carries the match result into later artifact verification.
func (v *VerifiedManifest) RequireArtifactChecksums(checksums *ArtifactChecksums) (*VerifiedManifest, Report) {
	if v == nil {
		return nil, Report{}
	}
	report := v.report
	if checksums == nil {
		return v, report
	}
	report.ExpectedArtifactChecksumsSHA256 = checksums.digest
	if !checksums.matches(v.manifest.Artifacts) {
		report.ArtifactChecksumsStatus = "mismatch"
		report.Findings = append(report.Findings, "signed artifacts differ from the expected build checksums or sizes")
		return nil, report
	}
	report.ArtifactChecksumsStatus = "matched"
	bound := *v
	bound.report = report
	return &bound, report
}
