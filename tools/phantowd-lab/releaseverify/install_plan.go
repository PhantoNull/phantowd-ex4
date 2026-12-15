// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"slices"
)

// InstallationPreview is informational, never an executable transaction or
// installation authority. No device destination or writer exists in this API.
type InstallationPreview struct {
	Format                 string             `json:"format"`
	SchemaVersion          int                `json:"schema_version"`
	Mode                   string             `json:"mode"`
	Status                 string             `json:"status"`
	Verification           Report             `json:"verification"`
	StagingVerified        *bool              `json:"staging_verified,omitempty"`
	StagingBudget          *StagingBudget     `json:"staging_budget,omitempty"`
	Fallback               *FallbackRehearsal `json:"fallback,omitempty"`
	RC0TrialImages         *RC0TrialImages    `json:"rc0_trial_images,omitempty"`
	RC0NativeTrialImages   *RC0TrialImages    `json:"rc0_native_trial_images,omitempty"`
	InstallationAuthorized bool               `json:"installation_authorized"`
	WriteOperations        []string           `json:"write_operations"`
	LogicalPayloads        []LogicalPayload   `json:"logical_payloads"`
	Blockers               []string           `json:"blockers"`
	LayoutReview           []string           `json:"required_layout_review"`
}

type LogicalPayload struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	SizeBytes   int64  `json:"size_bytes"`
	Destination string `json:"destination"`
}

// StagingBudget compares authenticated payload lengths with a caller's limit.
// Filesystem and transaction overhead need a separate allowance.
type StagingBudget struct {
	CandidatePayloadBytes int64 `json:"candidate_payload_bytes"`
	FallbackPayloadBytes  int64 `json:"fallback_payload_bytes"`
	RequiredPayloadBytes  int64 `json:"required_payload_bytes"`
	LimitBytes            int64 `json:"limit_bytes"`
	Fits                  bool  `json:"fits"`
}

// FallbackInput describes a separately selected signed bundle on the host.
type FallbackInput struct {
	Manifest, Signature    io.Reader
	PublicKey              ed25519.PublicKey // Independently trusted fallback key. Nil reuses the candidate key.
	ArtifactDirectory      string
	ExpectedManifestSHA256 string
	RC0ComparisonReceipt   *RC0ComparisonReceipt // Independently trusted fallback build evidence, when supplied.
	NativeXZ               bool                  // Select its native SquashFS for the RC0 trial.
}

// FallbackRehearsal is present when the caller supplied a fallback pin.
// Verification is present once fallback metadata was examined.
type FallbackRehearsal struct {
	ExpectedManifestSHA256 string  `json:"expected_manifest_sha256"`
	Verification           *Report `json:"verification,omitempty"`
}

// RC0TrialImages identifies the two boot sets in a verified QEMU rehearsal.
type RC0TrialImages struct {
	CandidateSHA256 string `json:"candidate_sha256"`
	FallbackSHA256  string `json:"fallback_sha256"`
}

// PreviewInstallation reuses signed-input and payload verification. G8 option
// B and the unapproved physical layout always refuse executable write planning.
func PreviewInstallation(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel, installerVersion, currentVersion string) (InstallationPreview, error) {
	return PreviewInstallationWithPrerequisites(manifestReader, signatureReader, publicKey, artifactDirectory,
		modelID, hardwareRevision, channel, InspectionPrerequisites{InstallerVersion: installerVersion, UpgradeFrom: currentVersion}, false)
}

// PreviewInstallationWithStaging rehearses copying and verifying the signed
// payloads into private host scratch. It returns the same G8 refusal.
func PreviewInstallationWithStaging(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel, installerVersion, currentVersion string) (InstallationPreview, error) {
	return PreviewInstallationWithPrerequisites(manifestReader, signatureReader, publicKey, artifactDirectory,
		modelID, hardwareRevision, channel, InspectionPrerequisites{InstallerVersion: installerVersion, UpgradeFrom: currentVersion}, true)
}

// PreviewInstallationWithPrerequisites applies the requested host constraints
// to the same verify-only preview and optional disposable staging rehearsal.
func PreviewInstallationWithPrerequisites(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel string, prerequisites InspectionPrerequisites, stage bool) (InstallationPreview, error) {
	return PreviewInstallationContext(context.Background(), manifestReader, signatureReader, publicKey, artifactDirectory, modelID, hardwareRevision, channel, prerequisites, stage)
}

// PreviewInstallationContext permits cancellation during host verification
// and staging. The rehearsal removes its temporary files before returning.
func PreviewInstallationContext(ctx context.Context, manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel string, prerequisites InspectionPrerequisites, stage bool) (InstallationPreview, error) {
	if err := ctx.Err(); err != nil {
		return InstallationPreview{}, err
	}
	if _, err := CompareVersions(prerequisites.InstallerVersion, prerequisites.InstallerVersion); err != nil {
		return InstallationPreview{}, errors.New("installer version must use strict v-prefixed SemVer syntax")
	}
	limit := prerequisites.StagingLimitBytes
	if limit < 0 || limit > 0 && !stage {
		return InstallationPreview{}, errors.New("staging byte limit must be positive and requires a staging rehearsal")
	}
	verified, report, err := InspectManifestWithPrerequisites(manifestReader, signatureReader, publicKey,
		modelID, hardwareRevision, channel, prerequisites)
	if err != nil {
		return InstallationPreview{}, err
	}
	var budget *StagingBudget
	if verified != nil {
		budget = stagingBudget(limit, verified, nil)
		switch {
		case budget != nil && !budget.Fits:
			report.Findings = append(report.Findings, stagingLimitFinding)
		case stage:
			report = verified.verifyTemporaryStage(ctx, artifactDirectory)
		default:
			report = verified.verifyArtifactsContext(ctx, artifactDirectory)
		}
	}
	if err := stagingInterruption(ctx, report); err != nil {
		return InstallationPreview{}, err
	}
	return installationPreview(report, prerequisites.UpgradeFrom, stage, nil, budget), nil
}

// ValidateFallbackPin checks the exact manifest digest from independent evidence.
func ValidateFallbackPin(pin string) error {
	if !digestPattern.MatchString(pin) {
		return errors.New("fallback manifest SHA-256 must be 64 lowercase hexadecimal characters")
	}
	return nil
}

// PreviewUpgradeWithFallback admits both signatures before staging either
// payload set. It stages and verifies the pinned fallback first and keeps it
// through staging and verification of the newer candidate. Both temporary
// copies are removed before the rehearsal returns.
func PreviewUpgradeWithFallback(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel string, prerequisites InspectionPrerequisites, fallback FallbackInput) (InstallationPreview, error) {
	return PreviewUpgradeWithFallbackContext(context.Background(), manifestReader, signatureReader, publicKey, artifactDirectory, modelID, hardwareRevision, channel, prerequisites, fallback)
}

// PreviewUpgradeWithFallbackContext removes both temporary payload sets before
// returning from a canceled verification or staging rehearsal.
func PreviewUpgradeWithFallbackContext(ctx context.Context, manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel string, prerequisites InspectionPrerequisites, fallback FallbackInput) (InstallationPreview, error) {
	if err := ctx.Err(); err != nil {
		return InstallationPreview{}, err
	}
	if err := ValidateFallbackPin(fallback.ExpectedManifestSHA256); err != nil {
		return InstallationPreview{}, err
	}
	if prerequisites.StagingLimitBytes < 0 {
		return InstallationPreview{}, errors.New("staging byte limit must be positive")
	}
	if _, err := CompareVersions(prerequisites.UpgradeFrom, prerequisites.UpgradeFrom); err != nil {
		return InstallationPreview{}, errors.New("current version must use strict v-prefixed SemVer syntax")
	}
	if _, err := CompareVersions(prerequisites.InstallerVersion, prerequisites.InstallerVersion); err != nil {
		return InstallationPreview{}, errors.New("installer version must use strict v-prefixed SemVer syntax")
	}
	if fallback.Manifest == nil || fallback.Signature == nil || fallback.ArtifactDirectory == "" {
		return InstallationPreview{}, errors.New("fallback manifest, signature and artifact directory are required")
	}
	fallbackKey := fallback.PublicKey
	if fallbackKey == nil {
		fallbackKey = publicKey
	} else if len(fallbackKey) != ed25519.PublicKeySize {
		return InstallationPreview{}, errors.New("trusted fallback public key must be exactly 32 bytes")
	}
	var fallbackPrerequisites InspectionPrerequisites
	if receipt := fallback.RC0ComparisonReceipt; receipt != nil {
		var err error
		fallbackPrerequisites, err = receipt.InspectionPrerequisites(modelID, hardwareRevision, channel)
		if err != nil {
			return InstallationPreview{}, err
		}
	}
	fallbackPrerequisites.InstallerVersion = prerequisites.InstallerVersion
	candidateReceipt, fallbackReceipt := prerequisites.rc0Comparison, fallback.RC0ComparisonReceipt
	pairedRC0 := candidateReceipt != nil && fallbackReceipt != nil
	if fallback.NativeXZ && (!pairedRC0 || candidateReceipt.nativeBootSetSHA256 == "" || fallbackReceipt.nativeBootSetSHA256 == "") {
		return InstallationPreview{}, errors.New("native fallback requires the candidate and fallback native RC0 comparison receipts")
	}
	candidate, report, err := InspectManifestWithPrerequisites(manifestReader, signatureReader, publicKey,
		modelID, hardwareRevision, channel, prerequisites)
	if err != nil {
		return InstallationPreview{}, err
	}
	rehearsal := &FallbackRehearsal{ExpectedManifestSHA256: fallback.ExpectedManifestSHA256}
	var budget *StagingBudget
	var trialImages *RC0TrialImages
	if candidate != nil {
		retained, fallbackReport, err := InspectManifestWithPrerequisites(fallback.Manifest, fallback.Signature, fallbackKey,
			modelID, hardwareRevision, channel, fallbackPrerequisites)
		if err != nil {
			return InstallationPreview{}, err
		}
		if retained != nil {
			switch {
			case fallbackReport.ManifestSHA256 != fallback.ExpectedManifestSHA256:
				fallbackReport.Findings = append(fallbackReport.Findings, "signed fallback manifest does not match the expected SHA-256")
			case retained.ReleaseVersion() != prerequisites.UpgradeFrom:
				fallbackReport.Findings = append(fallbackReport.Findings, "signed fallback version does not match the supplied current version")
			case fallback.NativeXZ && (report.RC0ComparisonStatus != "matched" || fallbackReport.RC0ComparisonStatus != "matched"):
				fallbackReport.Findings = append(fallbackReport.Findings, "both signed manifests must bind their native RC0 comparison receipts")
			case pairedRC0 && candidateReceipt.checksums.hashes["rootfs.ext2"] == fallbackReceipt.checksums.hashes["rootfs.ext2"]:
				fallbackReport.Findings = append(fallbackReport.Findings, "RC0 candidate and fallback must have different root filesystems")
			case fallback.NativeXZ && candidateReceipt.checksums.hashes["rootfs.squashfs"] == fallbackReceipt.checksums.hashes["rootfs.squashfs"]:
				fallbackReport.Findings = append(fallbackReport.Findings, "RC0 native candidate and fallback must have different SquashFS roots")
			default:
				budget = stagingBudget(prerequisites.StagingLimitBytes, candidate, retained)
				if budget != nil && !budget.Fits {
					report.Findings = append(report.Findings, stagingLimitFinding)
				} else {
					report, fallbackReport = verifyPairedTemporaryStage(ctx, candidate, retained, artifactDirectory, fallback.ArtifactDirectory)
					if pairedRC0 && report.Valid && fallbackReport.Valid {
						trialImages = &RC0TrialImages{CandidateSHA256: candidateReceipt.bootSetSHA256, FallbackSHA256: fallbackReceipt.bootSetSHA256}
					}
				}
			}
		}
		if err := stagingInterruption(ctx, report, fallbackReport); err != nil {
			return InstallationPreview{}, err
		}
		rehearsal.Verification = &fallbackReport
	}
	if err := ctx.Err(); err != nil {
		return InstallationPreview{}, err
	}
	plan := installationPreview(report, prerequisites.UpgradeFrom, true, rehearsal, budget)
	if trialImages != nil {
		plan.SchemaVersion = 2
		plan.RC0TrialImages = trialImages
		if candidateReceipt.nativeBootSetSHA256 != "" {
			plan.SchemaVersion = 3
			plan.RC0NativeTrialImages = &RC0TrialImages{
				CandidateSHA256: candidateReceipt.nativeBootSetSHA256,
				FallbackSHA256:  trialImages.FallbackSHA256,
			}
			if fallback.NativeXZ {
				plan.SchemaVersion = 4
				plan.RC0NativeTrialImages.FallbackSHA256 = fallbackReceipt.nativeBootSetSHA256
			}
		}
	}
	return plan, nil
}

func installationPreview(report Report, currentVersion string, stage bool, fallback *FallbackRehearsal, budget *StagingBudget) InstallationPreview {
	plan := InstallationPreview{
		Format: "phantowd-installation-preview", SchemaVersion: 1, Mode: "verify-only", Status: "refused", Verification: report,
		Fallback:        fallback,
		StagingBudget:   budget,
		WriteOperations: []string{}, LogicalPayloads: []LogicalPayload{},
		Blockers:     []string{"g8_target_qualification_deferred", "recovery_unqualified", "installation_layout_unapproved"},
		LayoutReview: []string{"space-and-wear", "boot-and-rescue", "state-data-separation", "per-unit-identity", "power-loss-and-rollback", "payload-format"},
	}
	if stage {
		stagingVerified := report.Valid
		plan.StagingVerified = &stagingVerified
	}
	if !report.Valid {
		plan.Status = "verification-failed"
		blocker := "bundle_verification_failed"
		if budget != nil && !budget.Fits {
			blocker = "staging_byte_limit_exceeded"
		} else if slices.Contains(report.Findings, stagingSpaceFinding) || slices.Contains(report.Findings, stagingSpaceUnknownFinding) {
			blocker = "staging_space_unavailable"
		} else if fallback != nil && fallback.Verification != nil && !fallback.Verification.Valid {
			blocker = "fallback_verification_failed"
		}
		plan.Blockers = append([]string{blocker}, plan.Blockers...)
		return plan
	}
	if currentVersion == "" {
		plan.Blockers = append(plan.Blockers, "installed_version_unknown")
	}
	for _, artifact := range report.Artifacts {
		plan.LogicalPayloads = append(plan.LogicalPayloads, LogicalPayload{Name: artifact.Name, Role: artifact.Role, SizeBytes: artifact.Expected, Destination: "unassigned"})
	}
	return plan
}
