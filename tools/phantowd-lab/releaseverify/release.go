// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package releaseverify checks a signed PhantoWD release description and its
// payload bytes. It deliberately has no installation or device path.
package releaseverify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	ManifestFilename     = "manifest.json"
	SignatureFilename    = "manifest.sig"
	manifestFormat       = "phantowd-release-manifest"
	manifestVersion      = 1
	rc0ManifestVersion   = 2
	maxManifestSize      = 64 * 1024
	maxArtifacts         = 16
	maxHardwareRevisions = 16
	maxArtifactSize      = int64(1024 * 1024 * 1024)
	maxBundleSize        = int64(2 * 1024 * 1024 * 1024)
)

var (
	identifierPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)
	filenamePattern         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	rolePattern             = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	componentVersionPattern = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)
	commitPattern           = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
	digestPattern           = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Manifest is the versioned, signed metadata accompanying release assets.
// The detached signature covers the exact bytes of the JSON file.
type Manifest struct {
	Format              string     `json:"format"`
	SchemaVersion       int        `json:"schema_version"`
	Product             string     `json:"product"`
	ReleaseVersion      string     `json:"release_version"`
	Channel             string     `json:"channel"`
	ModelID             string     `json:"model_id"`
	HardwareRevisions   []string   `json:"hardware_revisions"`
	SourceCommit        string     `json:"source_commit"`
	BuildrootVersion    string     `json:"buildroot_version"`
	KernelVersion       string     `json:"kernel_version"`
	MinimumInstaller    string     `json:"minimum_installer"`
	SigningKeyID        string     `json:"signing_key_id"`
	RC0ComparisonSHA256 string     `json:"rc0_comparison_sha256,omitempty"`
	Artifacts           []Artifact `json:"artifacts"`
}

// Artifact describes one file in the bundle directory.
type Artifact struct {
	Name      string `json:"name"`
	Role      string `json:"role"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// Report deliberately distinguishes cryptographic validity from model
// matching and from hardware qualification. Valid never authorizes install.
type Report struct {
	Format                 string               `json:"format"`
	SchemaVersion          int                  `json:"schema_version"`
	Valid                  bool                 `json:"valid"`
	SignatureValid         bool                 `json:"signature_valid"`
	ArtifactsChecked       bool                 `json:"artifacts_checked"`
	ArtifactsValid         bool                 `json:"artifacts_valid"`
	TargetMatched          bool                 `json:"target_matched"`
	ChannelMatched         bool                 `json:"channel_matched"`
	InstallationAuthorized bool                 `json:"installation_authorized"`
	HardwareQualified      bool                 `json:"hardware_qualified"`
	ManifestSHA256         string               `json:"manifest_sha256,omitempty"`
	ExpectedManifestSHA256 string               `json:"expected_manifest_sha256,omitempty"`
	ManifestSHA256Status   string               `json:"manifest_sha256_status,omitempty"`
	SigningKeyID           string               `json:"signing_key_id,omitempty"`
	SourceCommit           string               `json:"source_commit,omitempty"`
	ExpectedSourceCommit   string               `json:"expected_source_commit,omitempty"`
	SourceCommitStatus     string               `json:"source_commit_status,omitempty"`
	ReleaseVersion         string               `json:"release_version,omitempty"`
	Channel                string               `json:"channel,omitempty"`
	ModelID                string               `json:"model_id,omitempty"`
	HardwareRevisions      []string             `json:"hardware_revisions,omitempty"`
	RequestedModelID       string               `json:"requested_model_id,omitempty"`
	RequestedHardware      string               `json:"requested_hardware_revision,omitempty"`
	RequestedChannel       string               `json:"requested_channel,omitempty"`
	Artifacts              []ArtifactResult     `json:"artifacts"`
	UpdatePolicy           *UpdatePolicy        `json:"update_policy,omitempty"`
	InstallerPolicy        *InstallerPolicy     `json:"installer_policy,omitempty"`
	UpgradePrerequisite    *UpgradePrerequisite `json:"upgrade_prerequisite,omitempty"`
	Findings               []string             `json:"findings"`
	Limitations            []string             `json:"limitations"`

	ArtifactChecksumsStatus         string             `json:"artifact_checksums_status,omitempty"`
	ExpectedArtifactChecksumsSHA256 string             `json:"expected_artifact_checksums_sha256,omitempty"`
	ExpectedRC0ComparisonSHA256     string             `json:"expected_rc0_comparison_sha256,omitempty"`
	SignedRC0ComparisonSHA256       string             `json:"signed_rc0_comparison_sha256,omitempty"`
	RC0ComparisonStatus             string             `json:"rc0_comparison_status,omitempty"`
	ComponentVersions               *ComponentVersions `json:"component_versions,omitempty"`
	ExpectedComponentVersions       *ComponentVersions `json:"expected_component_versions,omitempty"`
	ComponentVersionsStatus         string             `json:"component_versions_status,omitempty"`
}

// UpdatePolicy reports only whether a fully verified release is newer than a
// caller-supplied installed version. It never authorizes installation.
type UpdatePolicy struct {
	Evaluated              bool   `json:"evaluated"`
	CurrentVersion         string `json:"current_version,omitempty"`
	ReleaseVersion         string `json:"release_version,omitempty"`
	StrictlyNewer          bool   `json:"strictly_newer"`
	InstallationAuthorized bool   `json:"installation_authorized"`
	Finding                string `json:"finding,omitempty"`
}

// UpgradePrerequisite compares authenticated metadata before payload I/O. It is
// separate from UpdatePolicy, which requires full artifact verification. Neither
// a caller-supplied current version nor this observation is device attestation,
// durable anti-rollback state or installation authority.
type UpgradePrerequisite struct {
	Evaluated              bool   `json:"evaluated"`
	CurrentVersion         string `json:"current_version,omitempty"`
	ReleaseVersion         string `json:"release_version,omitempty"`
	StrictlyNewer          bool   `json:"strictly_newer"`
	InstallationAuthorized bool   `json:"installation_authorized"`
	Finding                string `json:"finding,omitempty"`
}

// InstallerPolicy compares a caller-supplied installer version with signed
// metadata. It does not attest a device or authorize installation.
type InstallerPolicy struct {
	Evaluated              bool   `json:"evaluated"`
	InstallerVersion       string `json:"installer_version,omitempty"`
	MinimumInstaller       string `json:"minimum_installer,omitempty"`
	Compatible             bool   `json:"compatible"`
	InstallationAuthorized bool   `json:"installation_authorized"`
	Finding                string `json:"finding,omitempty"`
}

// ArtifactResult avoids echoing arbitrary local paths into the report.
type ArtifactResult struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	Expected    int64  `json:"expected_size_bytes"`
	Actual      int64  `json:"actual_size_bytes,omitempty"`
	SHA256Match bool   `json:"sha256_match"`
	Valid       bool   `json:"valid"`
}

// VerifiedManifest is created only after signature, schema, exact target, and
// channel checks pass. It exposes immutable copies of the signed artifact list
// so a transport can fetch and hash exactly the authorized payloads.
type VerifiedManifest struct {
	manifest Manifest
	report   Report
}

// Artifacts returns a copy of the signed payload specifications.
func (v *VerifiedManifest) Artifacts() []Artifact {
	if v == nil {
		return nil
	}
	return append([]Artifact(nil), v.manifest.Artifacts...)
}

// ReleaseVersion returns the version covered by the verified signature.
func (v *VerifiedManifest) ReleaseVersion() string {
	if v == nil {
		return ""
	}
	return v.manifest.ReleaseVersion
}

// Channel returns the channel covered by the verified signature.
func (v *VerifiedManifest) Channel() string {
	if v == nil {
		return ""
	}
	return v.manifest.Channel
}

// AssessUpgradePrerequisite uses only immutable authenticated metadata. A
// positive result still requires payload verification and grants no authority.
func (v *VerifiedManifest) AssessUpgradePrerequisite(currentVersion string) UpgradePrerequisite {
	policy := UpgradePrerequisite{}
	if v == nil || !v.report.SignatureValid || !v.report.TargetMatched || !v.report.ChannelMatched {
		policy.Finding = "verified signed metadata for the exact target and channel is required"
		return policy
	}
	order, err := CompareVersions(v.manifest.ReleaseVersion, currentVersion)
	if err != nil {
		policy.Finding = "current and signed release versions must use strict v-prefixed SemVer syntax"
		return policy
	}
	policy.Evaluated = true
	policy.CurrentVersion = currentVersion
	policy.ReleaseVersion = v.manifest.ReleaseVersion
	policy.StrictlyNewer = order > 0
	if !policy.StrictlyNewer {
		policy.Finding = "signed release is not a strictly newer version"
	}
	return policy
}

// AssessInstallerVersion uses only the immutable, authenticated minimum. A
// metadata-only verification suffices; payloads must not be read to discover
// that an installer is incompatible. Nil/zero manifests fail closed.
func (v *VerifiedManifest) AssessInstallerVersion(installerVersion string) InstallerPolicy {
	policy := InstallerPolicy{}
	if v == nil || !v.report.SignatureValid || !v.report.TargetMatched || !v.report.ChannelMatched {
		policy.Finding = "verified signed metadata for the exact target and channel is required"
		return policy
	}
	order, err := CompareVersions(installerVersion, v.manifest.MinimumInstaller)
	if err != nil {
		policy.Finding = "installer and signed minimum must use strict v-prefixed SemVer syntax"
		return policy
	}
	policy.Evaluated = true
	policy.InstallerVersion = installerVersion
	policy.MinimumInstaller = v.manifest.MinimumInstaller
	policy.Compatible = order >= 0
	if !policy.Compatible {
		policy.Finding = "installer version is below the signed minimum"
	}
	return policy
}

// InspectManifest verifies signed metadata and the exact requested target
// before a caller downloads any payload. publicKey must come from a separately
// trusted source. No key is embedded and no installation is authorized.
func InspectManifest(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, modelID, hardwareRevision, channel string) (*VerifiedManifest, Report, error) {
	return InspectManifestForSource(manifestReader, signatureReader, publicKey, modelID, hardwareRevision, channel, "")
}

// ValidateSourceCommit checks a complete lowercase Git object ID.
func ValidateSourceCommit(commit string) error {
	if !commitPattern.MatchString(commit) {
		return errors.New("source commit must be a full lowercase hexadecimal Git object ID")
	}
	return nil
}

// InspectManifestForSource also checks an optional independently selected
// source commit before returning a manifest capable of artifact verification.
func InspectManifestForSource(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, modelID, hardwareRevision, channel, expectedSource string) (*VerifiedManifest, Report, error) {
	return InspectManifestWithPrerequisites(manifestReader, signatureReader, publicKey,
		modelID, hardwareRevision, channel, InspectionPrerequisites{ExpectedSourceCommit: expectedSource})
}

func inspectSignedManifest(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, modelID, hardwareRevision, channel, expectedSource string) (*VerifiedManifest, Report, error) {
	report := Report{
		Format:        "phantowd-release-verification",
		SchemaVersion: 1,
		Artifacts:     []ArtifactResult{},
		Findings:      []string{},
		Limitations: []string{
			"the supplied public key is caller-selected; trust-anchor provisioning is not verified",
			"hardware qualification, anti-rollback policy, and installation are not evaluated",
			"installer version is caller-supplied; omitting it leaves the signed minimum prerequisite unassessed",
			"artifact hashes describe bytes read during this check; later immutability and install-time re-verification are not evaluated",
			"this host-only verifier never accesses a device or writes an artifact",
		},
		RequestedModelID:       modelID,
		RequestedHardware:      hardwareRevision,
		RequestedChannel:       channel,
		InstallationAuthorized: false,
		HardwareQualified:      false,
	}
	if expectedSource != "" {
		if err := ValidateSourceCommit(expectedSource); err != nil {
			return nil, report, err
		}
		report.ExpectedSourceCommit = expectedSource
	}
	if len(publicKey) != ed25519.PublicKeySize {
		return nil, report, errors.New("trusted public key must be exactly 32 bytes")
	}
	if !identifierPattern.MatchString(modelID) || !validHardwareRevision(hardwareRevision) {
		return nil, report, errors.New("requested model and hardware revision must be lowercase identifiers")
	}
	if channel != "stable" && channel != "beta" && channel != "nightly" {
		return nil, report, errors.New("requested channel must be stable, beta, or nightly")
	}

	manifestBytes, err := io.ReadAll(io.LimitReader(manifestReader, maxManifestSize+1))
	if err != nil {
		return nil, report, fmt.Errorf("read release manifest: %w", err)
	}
	if len(manifestBytes) == 0 || int64(len(manifestBytes)) > maxManifestSize {
		return nil, report, errors.New("release manifest is empty or exceeds 64 KiB")
	}
	report.ManifestSHA256 = digest(manifestBytes)

	signature, err := io.ReadAll(io.LimitReader(signatureReader, ed25519.SignatureSize+1))
	if err != nil {
		return nil, report, fmt.Errorf("read release signature: %w", err)
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey, manifestBytes, signature) {
		report.Findings = append(report.Findings, "detached Ed25519 signature is invalid")
	} else {
		report.SignatureValid = true
	}

	var manifest Manifest
	if err := decodeManifest(manifestBytes, &manifest); err != nil {
		return nil, report, fmt.Errorf("invalid release manifest: %w", err)
	}
	report.ReleaseVersion = manifest.ReleaseVersion
	report.Channel = manifest.Channel
	report.ModelID = manifest.ModelID
	report.HardwareRevisions = append([]string(nil), manifest.HardwareRevisions...)

	keyFingerprint := "sha256:" + digest(publicKey)
	if manifest.SigningKeyID != keyFingerprint {
		report.Findings = append(report.Findings, "manifest signing_key_id does not match the supplied public key")
	} else {
		report.SigningKeyID = keyFingerprint
	}

	manifestValid := true
	if err := validateManifest(manifest); err != nil {
		manifestValid = false
		report.Findings = append(report.Findings, err.Error())
	}
	if manifest.ModelID == modelID && contains(manifest.HardwareRevisions, hardwareRevision) {
		report.TargetMatched = true
	} else {
		report.Findings = append(report.Findings, "release does not explicitly target the requested model and hardware revision")
	}
	if manifest.Channel == channel {
		report.ChannelMatched = true
	} else {
		report.Findings = append(report.Findings, "release channel does not match the requested channel")
	}
	if !report.SignatureValid || manifest.SigningKeyID != keyFingerprint || !manifestValid || !report.TargetMatched || !report.ChannelMatched {
		return nil, report, nil
	}
	report.SourceCommit = manifest.SourceCommit
	report.SignedRC0ComparisonSHA256 = manifest.RC0ComparisonSHA256
	if expectedSource != "" {
		if report.SourceCommit != expectedSource {
			report.SourceCommitStatus = "mismatch"
			report.Findings = append(report.Findings, "signed source commit does not match the expected source commit")
			return nil, report, nil
		}
		report.SourceCommitStatus = "matched"
	}
	return &VerifiedManifest{manifest: manifest, report: report}, report, nil
}

// VerifyArtifacts hashes the signed regular files and rechecks the observed
// directory and file identities before accepting the set.
func (v *VerifiedManifest) VerifyArtifacts(artifactDirectory string) Report {
	return v.verifyArtifactsContext(context.Background(), artifactDirectory)
}

func (v *VerifiedManifest) verifyArtifactsContext(ctx context.Context, artifactDirectory string) Report {
	return v.verifyLocalArtifacts(artifactDirectory, func(artifact Artifact, original os.FileInfo) (int64, string, error) {
		return hashRegularArtifactTo(ctx, artifactDirectory, artifact.Name, artifact.SizeBytes, original, nil)
	})
}

func (v *VerifiedManifest) verifyLocalArtifacts(directory string, read func(Artifact, os.FileInfo) (int64, string, error)) Report {
	var observation localArtifactObservation
	if v != nil {
		observation = observeLocalArtifactSet(directory, v.manifest.Artifacts)
	}
	report, _ := v.verifyArtifacts(func(artifact Artifact) (int64, string, error) {
		return read(artifact, observation.members[artifact.Name])
	}, false)
	return observation.confirm(report)
}

// VerifyArtifactStreams opens, hashes and closes one signed payload at a
// time. A transport or size error aborts the check without returning a
// partial payload report. Digest mismatches are reported per payload.
func (v *VerifiedManifest) VerifyArtifactStreams(open func(Artifact) (io.ReadCloser, error)) (Report, error) {
	return v.verifyArtifacts(func(artifact Artifact) (int64, string, error) {
		if open == nil {
			return 0, "", errors.New("payload stream opener is required")
		}
		stream, err := open(artifact)
		if err != nil {
			return 0, "", err
		}
		if stream == nil {
			return 0, "", errors.New("payload stream was not opened")
		}
		size, digest, readErr := hashArtifactBytes(stream, artifact.SizeBytes)
		closeErr := stream.Close()
		if readErr != nil {
			return size, "", readErr
		}
		return size, digest, closeErr
	}, true)
}

func (v *VerifiedManifest) verifyArtifacts(read func(Artifact) (int64, string, error), abortOnReadError bool) (Report, error) {
	if v == nil {
		return Report{Format: "phantowd-release-verification", Findings: []string{"manifest was not verified"}, Limitations: []string{"artifact checks require a verified signed manifest"}}, nil
	}
	report := v.report
	report.ArtifactsChecked = true
	artifactOK := true
	for _, artifact := range v.manifest.Artifacts {
		result := ArtifactResult{Name: artifact.Name, Role: artifact.Role, Expected: artifact.SizeBytes}
		if !validArtifactName(artifact.Name) || artifact.SizeBytes < 0 || artifact.SizeBytes > maxArtifactSize || !digestPattern.MatchString(artifact.SHA256) {
			result.Valid = false
			artifactOK = false
			report.Artifacts = append(report.Artifacts, result)
			continue
		}
		actualSize, actualDigest, readErr := read(artifact)
		if readErr != nil && abortOnReadError {
			return v.report, fmt.Errorf("read release payload %s: %w", artifact.Name, readErr)
		}
		result.Actual = actualSize
		result.SHA256Match = readErr == nil && actualDigest == artifact.SHA256
		result.Valid = readErr == nil && actualSize == artifact.SizeBytes && result.SHA256Match
		if !result.Valid {
			artifactOK = false
			if errors.Is(readErr, errLocalArtifactChanged) {
				report.Findings = append(report.Findings, "artifact "+artifact.Name+" changed since the directory was observed")
			} else if readErr != nil {
				report.Findings = append(report.Findings, "artifact "+artifact.Name+" is unavailable or not a regular file")
			} else if actualSize != artifact.SizeBytes {
				report.Findings = append(report.Findings, "artifact "+artifact.Name+" size does not match the signed manifest")
			} else {
				report.Findings = append(report.Findings, "artifact "+artifact.Name+" SHA-256 does not match the signed manifest")
			}
		}
		report.Artifacts = append(report.Artifacts, result)
	}
	report.ArtifactsValid = artifactOK && len(v.manifest.Artifacts) > 0
	report.Valid = report.SignatureValid && report.ArtifactsValid && report.TargetMatched && report.ChannelMatched && len(report.Findings) == 0
	return report, nil
}

// Inspect verifies the signature, schema, exact requested target, channel, and
// payload size/hash. It never authorizes installation.
func Inspect(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel string) (Report, error) {
	return InspectWithInstallerVersion(manifestReader, signatureReader, publicKey, artifactDirectory, modelID, hardwareRevision, channel, "")
}

// InspectWithInstallerVersion optionally refuses an incompatible installer
// before artifact I/O. Empty version preserves integrity-only Inspect behavior.
// The supplied version is host input, not an attested installed component.
func InspectWithInstallerVersion(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel, installerVersion string) (Report, error) {
	return InspectWithPrerequisites(manifestReader, signatureReader, publicKey, artifactDirectory,
		modelID, hardwareRevision, channel, InspectionPrerequisites{InstallerVersion: installerVersion})
}

// InspectUpgrade additionally requires the signed version to be strictly newer
// than the caller-supplied current version before reading any payload. It is a
// host preflight, not an installer or a persistent rollback policy. Existing
// Inspect functions retain their integrity-only/advisory behavior.
func InspectUpgrade(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel, installerVersion, currentVersion string) (Report, error) {
	if _, err := CompareVersions(currentVersion, currentVersion); err != nil {
		return Report{}, errors.New("current version must use strict v-prefixed SemVer syntax")
	}
	return InspectWithPrerequisites(manifestReader, signatureReader, publicKey, artifactDirectory,
		modelID, hardwareRevision, channel, InspectionPrerequisites{InstallerVersion: installerVersion, UpgradeFrom: currentVersion})
}

// InspectionPrerequisites records optional host policy before payload access.
type InspectionPrerequisites struct {
	ExpectedManifestSHA256    string
	ExpectedSourceCommit      string
	ExpectedArtifactChecksums *ArtifactChecksums
	ExpectedComponentVersions *ComponentVersions
	InstallerVersion          string
	UpgradeFrom               string
	StagingLimitBytes         int64 // Optional byte limit for installation previews that rehearse staging.
	rc0Comparison             *RC0ComparisonReceipt
}

// ValidateManifestSHA256 checks the format of an independently recorded manifest digest.
func ValidateManifestSHA256(value string) error {
	if !digestPattern.MatchString(value) {
		return errors.New("manifest SHA-256 must be 64 lowercase hexadecimal characters")
	}
	return nil
}

// InspectWithPrerequisites verifies local payloads only after the requested
// source and version prerequisites pass.
func InspectWithPrerequisites(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, artifactDirectory, modelID, hardwareRevision, channel string, prerequisites InspectionPrerequisites) (Report, error) {
	if prerequisites.StagingLimitBytes != 0 {
		return Report{}, errors.New("staging byte limit requires a staging rehearsal")
	}
	verified, report, err := InspectManifestWithPrerequisites(manifestReader, signatureReader, publicKey,
		modelID, hardwareRevision, channel, prerequisites)
	if err != nil || verified == nil {
		return report, err
	}
	return verified.VerifyArtifacts(artifactDirectory), nil
}

// InspectReleaseMetadata authenticates the signed manifest and checks the
// requested prerequisites. The returned verdict applies only to metadata.
func InspectReleaseMetadata(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, modelID, hardwareRevision, channel string, prerequisites InspectionPrerequisites) (Report, bool, error) {
	verified, report, err := InspectManifestWithPrerequisites(manifestReader, signatureReader, publicKey,
		modelID, hardwareRevision, channel, prerequisites)
	return report, verified != nil, err
}

// InspectManifestWithPrerequisites verifies the signed metadata and the
// selected build before it returns a manifest capable of reading payloads.
func InspectManifestWithPrerequisites(manifestReader, signatureReader io.Reader, publicKey ed25519.PublicKey, modelID, hardwareRevision, channel string, prerequisites InspectionPrerequisites) (*VerifiedManifest, Report, error) {
	manifestPin := prerequisites.ExpectedManifestSHA256
	if manifestPin != "" {
		if err := ValidateManifestSHA256(manifestPin); err != nil {
			return nil, Report{}, err
		}
	}
	receipt := prerequisites.rc0Comparison
	if receipt != nil && (receipt.checksums != prerequisites.ExpectedArtifactChecksums ||
		receipt.commit != prerequisites.ExpectedSourceCommit || !rc0ResearchTarget(modelID, hardwareRevision, channel) ||
		receipt.versions != nil && (prerequisites.ExpectedComponentVersions == nil || *receipt.versions != *prerequisites.ExpectedComponentVersions)) {
		return nil, Report{}, errors.New("RC0 comparison prerequisites differ from the supplied receipt")
	}
	installerVersion := prerequisites.InstallerVersion
	upgradeFrom := prerequisites.UpgradeFrom
	if upgradeFrom != "" {
		if _, err := CompareVersions(upgradeFrom, upgradeFrom); err != nil {
			return nil, Report{}, errors.New("current version must use strict v-prefixed SemVer syntax")
		}
	}
	if installerVersion != "" {
		if _, err := CompareVersions(installerVersion, installerVersion); err != nil {
			return nil, Report{}, errors.New("installer version must use strict v-prefixed SemVer syntax")
		}
	}
	verified, report, err := inspectSignedManifest(manifestReader, signatureReader, publicKey,
		modelID, hardwareRevision, channel, prerequisites.ExpectedSourceCommit)
	if receipt != nil {
		report.ExpectedRC0ComparisonSHA256 = receipt.SHA256()
	}
	report.ExpectedManifestSHA256 = manifestPin
	if err != nil || verified == nil {
		return nil, report, err
	}
	if manifestPin != "" {
		if report.ManifestSHA256 != manifestPin {
			report.ManifestSHA256Status = "mismatch"
			report.Findings = append(report.Findings, "signed manifest differs from the independently recorded SHA-256")
			return nil, report, nil
		}
		report.ManifestSHA256Status = "matched"
	}
	verified.report = report
	verified, report = verified.RequireArtifactChecksums(prerequisites.ExpectedArtifactChecksums)
	if verified == nil {
		return nil, report, nil
	}
	verified, report = verified.RequireComponentVersions(prerequisites.ExpectedComponentVersions)
	if verified == nil {
		return nil, report, nil
	}
	if report.SignedRC0ComparisonSHA256 != "" {
		if receipt == nil {
			report.RC0ComparisonStatus = "required"
			report.Findings = append(report.Findings, "signed RC0 release requires its independently retained comparison receipt")
			return nil, report, nil
		}
		if report.SignedRC0ComparisonSHA256 != report.ExpectedRC0ComparisonSHA256 {
			report.RC0ComparisonStatus = "mismatch"
			report.Findings = append(report.Findings, "signed RC0 comparison digest differs from the selected receipt")
			return nil, report, nil
		}
		report.RC0ComparisonStatus = "matched"
	}
	if installerVersion != "" {
		assessment := verified.AssessInstallerVersion(installerVersion)
		report.InstallerPolicy = &assessment
		if !assessment.Compatible {
			return nil, report, nil
		}
	}
	if upgradeFrom != "" {
		assessment := verified.AssessUpgradePrerequisite(upgradeFrom)
		report.UpgradePrerequisite = &assessment
		if !assessment.StrictlyNewer {
			return nil, report, nil
		}
	}
	verified.report = report
	return verified, report, nil
}

// RequireComponentVersions checks the authenticated build declarations before
// callers open, stage or download payloads.
func (v *VerifiedManifest) RequireComponentVersions(expected *ComponentVersions) (*VerifiedManifest, Report) {
	if v == nil {
		return nil, Report{}
	}
	report := v.report
	if expected == nil {
		return v, report
	}
	actual := ComponentVersions{Buildroot: v.manifest.BuildrootVersion, Kernel: v.manifest.KernelVersion}
	want := *expected
	report.ComponentVersions, report.ExpectedComponentVersions = &actual, &want
	if actual != want {
		report.ComponentVersionsStatus = "mismatch"
		report.Findings = append(report.Findings, "signed component versions differ from the expected build versions")
		return nil, report
	}
	report.ComponentVersionsStatus = "matched"
	bound := *v
	bound.report = report
	return &bound, report
}

// AssessUpgradeVersion adds an optional anti-rollback comparison to a report.
// A true StrictlyNewer result is only a host-side version-policy observation;
// the caller-supplied key, hardware qualification, persistent rollback state,
// install-time re-verification, and installation remain outside this tool.
func AssessUpgradeVersion(report Report, currentVersion string) Report {
	policy := &UpdatePolicy{
		CurrentVersion:         currentVersion,
		ReleaseVersion:         report.ReleaseVersion,
		InstallationAuthorized: false,
	}
	if !report.Valid {
		policy.Finding = "full signature, target, channel, and artifact verification is required"
	} else if currentVersion == "" {
		policy.Finding = "current installed version is required"
	} else {
		policy.Evaluated = true
		if err := CheckMonotonicUpgrade(currentVersion, report.ReleaseVersion); err != nil {
			policy.Finding = err.Error()
		} else {
			policy.StrictlyNewer = true
		}
	}
	report.UpdatePolicy = policy
	return report
}

func validateManifest(manifest Manifest) error {
	var problems []string
	if manifest.Format != manifestFormat ||
		manifest.SchemaVersion != manifestVersion && manifest.SchemaVersion != rc0ManifestVersion {
		problems = append(problems, "unsupported release manifest format or schema version")
	}
	if manifest.SchemaVersion == rc0ManifestVersion {
		if manifest.ModelID != rc0ResearchModelID || !digestPattern.MatchString(manifest.RC0ComparisonSHA256) {
			problems = append(problems, "schema 2 requires the nightly QEMU research target and an RC0 comparison digest")
		}
	} else if manifest.RC0ComparisonSHA256 != "" {
		problems = append(problems, "an RC0 comparison digest requires manifest schema 2")
	}
	if manifest.Product != "phantowd" {
		problems = append(problems, "product must be phantowd")
	}
	if _, err := parseVersion(manifest.ReleaseVersion); err != nil {
		problems = append(problems, "release_version must use strict v-prefixed SemVer 2.0 syntax without build metadata")
	}
	if _, err := parseVersion(manifest.MinimumInstaller); err != nil {
		problems = append(problems, "minimum_installer must use strict v-prefixed SemVer 2.0 syntax without build metadata")
	}
	if manifest.Channel != "stable" && manifest.Channel != "beta" && manifest.Channel != "nightly" {
		problems = append(problems, "channel must be stable, beta, or nightly")
	}
	if !identifierPattern.MatchString(manifest.ModelID) {
		problems = append(problems, "model_id is invalid")
	}
	if manifest.ModelID == rc0ResearchModelID && (len(manifest.HardwareRevisions) != 1 ||
		!rc0ResearchTarget(manifest.ModelID, manifest.HardwareRevisions[0], manifest.Channel)) {
		problems = append(problems, "the PhantoWD EX4 research model requires the single qemu-armv5-only revision on the nightly channel")
	}
	if !commitPattern.MatchString(manifest.SourceCommit) {
		problems = append(problems, "source_commit must be a lowercase 40- or 64-character hexadecimal commit")
	}
	if !componentVersionPattern.MatchString(manifest.BuildrootVersion) || !componentVersionPattern.MatchString(manifest.KernelVersion) {
		problems = append(problems, "Buildroot and kernel versions must be numeric dotted versions, optionally prefixed by v")
	}
	if len(manifest.HardwareRevisions) == 0 || len(manifest.HardwareRevisions) > maxHardwareRevisions {
		problems = append(problems, "hardware_revisions must list 1 to 16 exact revisions")
	}
	revisions := make(map[string]bool, len(manifest.HardwareRevisions))
	for _, revision := range manifest.HardwareRevisions {
		if !validHardwareRevision(revision) || revisions[revision] {
			problems = append(problems, "hardware_revisions contains an invalid or duplicate revision")
			break
		}
		revisions[revision] = true
	}
	if len(manifest.Artifacts) == 0 || len(manifest.Artifacts) > maxArtifacts {
		problems = append(problems, "artifacts must contain 1 to 16 entries")
	}
	seen := make(map[string]bool, len(manifest.Artifacts))
	var totalSize int64
	for _, artifact := range manifest.Artifacts {
		folded := strings.ToLower(artifact.Name)
		if !validArtifactName(artifact.Name) || seen[folded] {
			problems = append(problems, "artifacts contains an invalid or duplicate filename")
			break
		}
		seen[folded] = true
		if !rolePattern.MatchString(artifact.Role) {
			problems = append(problems, "artifacts contains an invalid role")
			break
		}
		if artifact.SizeBytes <= 0 || artifact.SizeBytes > maxArtifactSize || !digestPattern.MatchString(artifact.SHA256) {
			problems = append(problems, "artifacts contains an invalid size or SHA-256 digest")
			break
		}
		if totalSize > maxBundleSize-artifact.SizeBytes {
			problems = append(problems, "combined artifact size exceeds 2 GiB")
			break
		}
		totalSize += artifact.SizeBytes
	}
	if len(manifest.SigningKeyID) != len("sha256:")+64 || !strings.HasPrefix(manifest.SigningKeyID, "sha256:") || !digestPattern.MatchString(strings.TrimPrefix(manifest.SigningKeyID, "sha256:")) {
		problems = append(problems, "signing_key_id must be a SHA-256 public-key fingerprint")
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}

func decodeManifest(data []byte, destination *Manifest) error {
	if err := checkManifestStructure(data); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return errManifestStructure
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func hashRegularArtifact(directory, name string, expectedSize int64) (int64, string, error) {
	return hashRegularArtifactTo(context.Background(), directory, name, expectedSize, nil, nil)
}

const localArtifactSetChanged = "local artifact directory or signed payload set changed during verification"

var errLocalArtifactChanged = errors.New("artifact differs from the original directory observation")

type localArtifactObservation struct {
	directory string
	root      os.FileInfo
	members   map[string]os.FileInfo
}

func observeLocalArtifactSet(directory string, artifacts []Artifact) localArtifactObservation {
	observation := localArtifactObservation{directory: directory}
	root, err := os.Lstat(directory)
	if err != nil || !root.IsDir() {
		return observation
	}
	observation.root = root
	observation.members = make(map[string]os.FileInfo, len(artifacts))
	for _, artifact := range artifacts {
		if validArtifactName(artifact.Name) {
			// An unavailable member has no original identity to confirm.
			observation.members[artifact.Name], _ = os.Lstat(filepath.Join(directory, artifact.Name))
		}
	}
	return observation
}

func (o localArtifactObservation) confirm(report Report) Report {
	if report.Valid && !o.unchanged() {
		report.Valid, report.ArtifactsValid = false, false
		report.Findings = append(report.Findings, localArtifactSetChanged)
	}
	return report
}

func (o localArtifactObservation) unchanged() bool {
	for name, original := range o.members {
		current, err := os.Lstat(filepath.Join(o.directory, name))
		if err != nil || !sameLocalArtifact(original, current) {
			return false
		}
	}
	current, err := os.Lstat(o.directory)
	return err == nil && o.root != nil && os.SameFile(o.root, current) && o.root.Mode() == current.Mode()
}

func sameLocalArtifact(original, current os.FileInfo) bool {
	return original != nil && current != nil && os.SameFile(original, current) &&
		original.Mode() == current.Mode() && original.Size() == current.Size() && original.ModTime().Equal(current.ModTime())
}

func hashRegularArtifactTo(ctx context.Context, directory, name string, expectedSize int64, original os.FileInfo, destination io.Writer) (int64, string, error) {
	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	rootInfo, err := os.Lstat(directory)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return 0, "", errors.New("artifact directory is not a real directory")
	}
	path := filepath.Join(directory, name)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return 0, "", errors.New("artifact is not a regular file")
	}
	if original != nil && !sameLocalArtifact(original, before) {
		return 0, "", errLocalArtifactChanged
	}
	if before.Size() < 0 || before.Size() > maxArtifactSize {
		return before.Size(), "", errors.New("artifact exceeds size limit")
	}
	if before.Size() != expectedSize {
		return before.Size(), "", nil
	}
	file, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Size() != expectedSize {
		return 0, "", errors.New("artifact changed during open")
	}
	var reader io.Reader = contextArtifactReader{ctx: ctx, reader: file}
	if destination != nil {
		reader = io.TeeReader(reader, destination)
	}
	count, actualDigest, err := hashArtifactBytes(reader, expectedSize)
	if err != nil {
		return count, "", err
	}
	after, err := file.Stat()
	if err != nil || count != opened.Size() || after.Size() != opened.Size() || !after.ModTime().Equal(opened.ModTime()) {
		return count, "", errors.New("artifact changed while reading")
	}
	return count, actualDigest, nil
}

type contextArtifactReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextArtifactReader) Read(buffer []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(buffer)
}

// Detection consumes at most one byte beyond the signed size, even if an
// already-open regular file keeps growing. No unbounded io.Copy from a file.
func hashArtifactBytes(reader io.Reader, expectedSize int64) (int64, string, error) {
	if reader == nil || expectedSize <= 0 || expectedSize > maxArtifactSize {
		return 0, "", errors.New("invalid artifact read bound")
	}
	state := sha256.New()
	count, err := io.Copy(state, io.LimitReader(reader, expectedSize+1))
	if err != nil {
		return count, "", err
	}
	if count != expectedSize {
		return count, "", errors.New("artifact read did not match signed size")
	}
	return count, hexHash(state), nil
}

func hexHash(state hash.Hash) string { return hex.EncodeToString(state.Sum(nil)) }

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func validArtifactName(name string) bool {
	if !filenamePattern.MatchString(name) || strings.HasSuffix(name, ".") || filepath.Base(name) != name {
		return false
	}
	folded := strings.ToLower(name)
	if folded == ManifestFilename || folded == SignatureFilename {
		return false
	}
	// Windows reserves device names even when followed by an extension.
	stem, _, _ := strings.Cut(folded, ".")
	switch stem {
	case "con", "prn", "aux", "nul":
		return false
	}
	return !(len(stem) == 4 && (stem[:3] == "com" || stem[:3] == "lpt") &&
		stem[3] >= '1' && stem[3] <= '9')
}

func validHardwareRevision(revision string) bool {
	if !identifierPattern.MatchString(revision) {
		return false
	}
	switch revision {
	case "all", "any", "unknown":
		return false
	default:
		return true
	}
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
