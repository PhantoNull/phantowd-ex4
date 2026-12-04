// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"os"
	"path/filepath"
)

const stagingLimitFinding = "signed payload lengths exceed the temporary staging byte limit"
const stagingSpaceFinding = "signed artifacts exceed the available capacity of the temporary staging filesystem"
const stagingSpaceUnknownFinding = "available space on the temporary staging filesystem could not be measured"

func stagingBudget(limit int64, candidate, fallback *VerifiedManifest) *StagingBudget {
	if limit == 0 {
		return nil
	}
	candidateBytes, fallbackBytes := signedPayloadBytes(candidate), signedPayloadBytes(fallback)
	required := candidateBytes + fallbackBytes
	return &StagingBudget{
		CandidatePayloadBytes: candidateBytes,
		FallbackPayloadBytes:  fallbackBytes,
		RequiredPayloadBytes:  required,
		LimitBytes:            limit,
		Fits:                  required <= limit,
	}
}

func signedPayloadBytes(manifest *VerifiedManifest) int64 {
	if manifest == nil {
		return 0
	}
	// Each admitted manifest already limits its entire roster to 2 GiB.
	var total int64
	for _, spec := range manifest.manifest.Artifacts {
		total += spec.SizeBytes
	}
	return total
}

// verifyTemporaryStage is called after all signed metadata checks. It exposes
// a report only. The same process owns and removes the temporary copy.
func (v *VerifiedManifest) verifyTemporaryStage(source string) (report Report) {
	report = v.report
	stage, err := os.MkdirTemp("", "phantowd-install-preview-")
	if err != nil {
		report.Findings = append(report.Findings, "temporary staging directory could not be created")
		return report
	}
	defer removeTemporaryStage(stage, &report)
	if finding := checkStagingSpace(stage, v, nil); finding != "" {
		report.Findings = append(report.Findings, finding)
		return report
	}
	return v.verifyStage(source, stage)
}

func verifyPairedTemporaryStage(candidate, fallback *VerifiedManifest, candidateSource, fallbackSource string) (report, fallbackReport Report) {
	stage, err := os.MkdirTemp("", "phantowd-install-preview-")
	if err != nil {
		fallbackReport = fallback.report
		fallbackReport.Findings = append(fallbackReport.Findings, "temporary staging directory could not be created")
		return candidate.report, fallbackReport
	}
	defer removeTemporaryStage(stage, &report, &fallbackReport)
	if finding := checkStagingSpace(stage, candidate, fallback); finding != "" {
		report = candidate.report
		report.Findings = append(report.Findings, finding)
		return report, fallback.report
	}
	return verifyPairedStage(candidate, fallback, candidateSource, fallbackSource, stage)
}

func checkStagingSpace(stage string, candidate, fallback *VerifiedManifest) string {
	var sizes []uint64
	for _, spec := range candidate.manifest.Artifacts {
		sizes = append(sizes, uint64(spec.SizeBytes))
	}
	var directories uint64
	if fallback != nil {
		directories = 2 // The candidate and fallback each need their own directory.
		for _, spec := range fallback.manifest.Artifacts {
			sizes = append(sizes, uint64(spec.SizeBytes))
		}
	}
	fits, err := stagingFilesystemCanFit(stage, sizes, directories)
	if err != nil {
		return stagingSpaceUnknownFinding
	}
	if !fits {
		return stagingSpaceFinding
	}
	return ""
}

// Each file occupies its own blocks. Compare in blocks to avoid overflowing
// byte counts and to avoid rounding multiple separate tail blocks as one.
func stagingPayloadsFitBlocks(sizes []uint64, blockBytes, available uint64) bool {
	for _, size := range sizes {
		if size == 0 {
			continue
		}
		blocks := 1 + (size-1)/blockBytes
		if blocks > available {
			return false
		}
		available -= blocks
	}
	return true
}

func verifyPairedStage(candidate, fallback *VerifiedManifest, candidateSource, fallbackSource, stage string) (Report, Report) {
	fallbackDirectory := filepath.Join(stage, "fallback")
	fallbackReport := fallback.verifyNewStage(fallbackSource, fallbackDirectory)
	if !fallbackReport.Valid {
		return candidate.report, fallbackReport
	}
	report := candidate.verifyNewStage(candidateSource, filepath.Join(stage, "candidate"))
	if !report.Valid {
		return report, fallbackReport
	}
	// Recheck the retained fallback after copying and verifying the candidate.
	// The two sets must coexist on the same scratch filesystem.
	fallbackReport = fallback.VerifyArtifacts(fallbackDirectory)
	if !fallbackReport.Valid {
		report.Valid = false
	}
	return report, fallbackReport
}

func (v *VerifiedManifest) verifyNewStage(source, directory string) Report {
	if err := os.Mkdir(directory, 0700); err != nil {
		report := v.report
		report.Findings = append(report.Findings, "temporary staging directory could not be created")
		return report
	}
	return v.verifyStage(source, directory)
}

func removeTemporaryStage(stage string, reports ...*Report) {
	if os.RemoveAll(stage) != nil {
		for _, report := range reports {
			report.Valid = false
			report.Findings = append(report.Findings, "temporary staging directory could not be removed")
		}
	}
}

func (v *VerifiedManifest) verifyStage(source, stage string) Report {
	report := v.report
	report.ArtifactsChecked = true
	observed := observeLocalArtifactSet(source, v.manifest.Artifacts)
	for _, spec := range v.manifest.Artifacts {
		if !stageArtifact(source, stage, spec, observed.members[spec.Name]) {
			report.Findings = append(report.Findings, "could not stage and verify signed artifact "+spec.Name)
			return report
		}
	}
	// Read the files back after closing every write descriptor. Reuse the
	// original verifier for this independent pass over the staged copies.
	return observed.confirm(v.VerifyArtifacts(stage))
}

func stageArtifact(source, stage string, spec Artifact, original os.FileInfo) bool {
	if !validArtifactName(spec.Name) || !filepath.IsLocal(spec.Name) {
		return false
	}
	destination, err := os.OpenFile(filepath.Join(stage, spec.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	size, sum, copyErr := hashRegularArtifactTo(source, spec.Name, spec.SizeBytes, original, destination)
	checked := copyErr == nil && size == spec.SizeBytes && sum == spec.SHA256
	if checked {
		checked = destination.Sync() == nil
	}
	closeErr := destination.Close()
	return checked && closeErr == nil
}
