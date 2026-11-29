// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"os"
	"path/filepath"
)

// verifyTemporaryStage is called after all signed metadata checks. It exposes
// a report only. The same process owns and removes the temporary copy.
func (v *VerifiedManifest) verifyTemporaryStage(source string) (report Report) {
	report = v.report
	stage, err := os.MkdirTemp("", "phantowd-install-preview-")
	if err != nil {
		report.Findings = append(report.Findings, "temporary staging directory could not be created")
		return report
	}
	defer func() {
		if os.RemoveAll(stage) != nil {
			report.Valid = false
			report.Findings = append(report.Findings, "temporary staging directory could not be removed")
		}
	}()

	report.ArtifactsChecked = true
	for _, spec := range v.manifest.Artifacts {
		if !stageArtifact(source, stage, spec) {
			report.Findings = append(report.Findings, "could not stage and verify signed artifact "+spec.Name)
			return report
		}
	}
	// Read the files back after closing every write descriptor. Reuse the
	// original verifier for this independent pass over the staged copies.
	return v.VerifyArtifacts(stage)
}

func stageArtifact(source, stage string, spec Artifact) bool {
	if !validArtifactName(spec.Name) || !filepath.IsLocal(spec.Name) {
		return false
	}
	destination, err := os.OpenFile(filepath.Join(stage, spec.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return false
	}
	size, sum, copyErr := hashRegularArtifactTo(source, spec.Name, spec.SizeBytes, destination)
	checked := copyErr == nil && size == spec.SizeBytes && sum == spec.SHA256
	if checked {
		checked = destination.Sync() == nil
	}
	closeErr := destination.Close()
	return checked && closeErr == nil
}
