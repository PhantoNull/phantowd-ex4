// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type cancelAfterArtifactWrite struct{ cancel context.CancelFunc }

func (w cancelAfterArtifactWrite) Write(data []byte) (int, error) {
	w.cancel()
	return len(data), nil
}

func TestLocalArtifactReadStopsAfterCancellation(t *testing.T) {
	data := bytes.Repeat([]byte("fixture"), 128*1024)
	directory := t.TempDir()
	const name = "payload.swu"
	if err := os.WriteFile(filepath.Join(directory, name), data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	size, digest, err := hashRegularArtifactTo(ctx, directory, name, int64(len(data)), nil, cancelAfterArtifactWrite{cancel})
	if !errors.Is(err, context.Canceled) || size <= 0 || size >= int64(len(data)) || digest != "" {
		t.Fatalf("canceled read returned size=%d digest=%q error=%v", size, digest, err)
	}
}

func TestInspectVerifiedExactTargetBundle(t *testing.T) {
	fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("synthetic EX4 update payload"))
	report, err := Inspect(bytes.NewReader(fixture.manifest), bytes.NewReader(fixture.signature), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil {
		t.Fatal(err)
	}
	if !report.Valid || !report.SignatureValid || !report.ArtifactsChecked || !report.ArtifactsValid || !report.TargetMatched || !report.ChannelMatched {
		t.Fatalf("valid bundle rejected: %+v", report)
	}
	if report.InstallationAuthorized || report.HardwareQualified {
		t.Fatalf("metadata verification incorrectly authorized install or hardware: %+v", report)
	}
	if !strings.Contains(strings.Join(report.Limitations, " "), "install-time re-verification") {
		t.Fatalf("missing installation-time verification boundary: %+v", report.Limitations)
	}
	if report.SigningKeyID == "" || len(report.Artifacts) != 1 || !report.Artifacts[0].Valid {
		t.Fatalf("verified metadata missing from report: %+v", report)
	}
}

func TestBundleRejectsNonportablePayloadNamesBeforeFileAccess(t *testing.T) {
	fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("fixture"))
	var template Manifest
	if err := decodeManifest(fixture.manifest, &template); err != nil {
		t.Fatal(err)
	}
	spec := BuildSpec{
		ReleaseVersion: template.ReleaseVersion, Channel: template.Channel, ModelID: template.ModelID,
		HardwareRevisions: template.HardwareRevisions, MinimumInstaller: template.MinimumInstaller,
		SourceCommit: template.SourceCommit, BuildrootVersion: template.BuildrootVersion, KernelVersion: template.KernelVersion,
	}
	for _, trial := range []struct {
		name  string
		files []string
	}{
		{"case aliases", []string{"zImage", "ZIMAGE"}},
		{"reserved manifest", []string{"manifest.json"}},
		{"reserved signature alias", []string{"Manifest.SIG"}},
		{"trailing dot", []string{"kernel.img."}},
		{"reserved Windows name", []string{"NUL"}},
		{"reserved Windows name with extension", []string{"Lpt9.tar.gz"}},
	} {
		t.Run(trial.name, func(t *testing.T) {
			manifest := template
			manifest.Artifacts = make([]Artifact, len(trial.files))
			payloads := make([]PayloadSpec, len(trial.files))
			var checksums strings.Builder
			for i, name := range trial.files {
				artifact := template.Artifacts[0]
				artifact.Name = name
				manifest.Artifacts[i] = artifact
				payloads[i] = PayloadSpec{Name: name, Role: artifact.Role}
				checksums.WriteString(artifact.SHA256 + "  " + name + "\n")
			}
			data, err := json.Marshal(manifest)
			if err != nil {
				t.Fatal(err)
			}
			signature := ed25519.Sign(fixture.privateKey, data)
			missing := filepath.Join(fixture.directory, "missing")
			report, err := Inspect(bytes.NewReader(data), bytes.NewReader(signature), fixture.publicKey,
				missing, spec.ModelID, spec.HardwareRevisions[0], spec.Channel)
			if err != nil || !report.SignatureValid || report.ArtifactsChecked || report.Valid ||
				!strings.Contains(strings.Join(report.Findings, " "), "invalid or duplicate filename") {
				t.Errorf("inspection did not refuse the payload names before access: %+v, %v", report, err)
			}
			unsigned, err := BuildUnsignedManifest(spec, payloads, missing, fixture.publicKey)
			if len(unsigned) != 0 || err == nil || !strings.Contains(err.Error(), "invalid or duplicate filename") {
				t.Errorf("builder did not refuse the payload names before access: %v", err)
			}
			if _, err := ReadArtifactChecksums(strings.NewReader(checksums.String())); err == nil {
				t.Error("checksum roster accepted the payload names")
			}
		})
	}
}

func TestInspectRejectsInvalidSignatureAndTargetMismatch(t *testing.T) {
	fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("signed bytes"))
	badSignature := append([]byte(nil), fixture.signature...)
	badSignature[0] ^= 0xff
	report, err := Inspect(bytes.NewReader(fixture.manifest), bytes.NewReader(badSignature), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || report.Valid || report.SignatureValid || report.ArtifactsChecked {
		t.Fatalf("invalid signature accepted: report=%+v err=%v", report, err)
	}

	report, err = Inspect(bytes.NewReader(fixture.manifest), bytes.NewReader(fixture.signature), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r2", "nightly")
	if err != nil || report.Valid || report.TargetMatched || report.ArtifactsChecked {
		t.Fatalf("non-target hardware accepted: report=%+v err=%v", report, err)
	}
	report, err = Inspect(bytes.NewReader(fixture.manifest), bytes.NewReader(fixture.signature), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "stable")
	if err != nil || report.Valid || report.ChannelMatched || report.ArtifactsChecked {
		t.Fatalf("wrong channel accepted: report=%+v err=%v", report, err)
	}
	wildcard := makeBundle(t, "wd-my-cloud-ex4", []string{"all"}, []byte("payload"))
	report, err = Inspect(bytes.NewReader(wildcard.manifest), bytes.NewReader(wildcard.signature), wildcard.publicKey, wildcard.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || report.Valid || report.ArtifactsChecked {
		t.Fatalf("wildcard hardware revision accepted: report=%+v err=%v", report, err)
	}
}

func TestInspectResearchModelKeepsExactEmulatorScope(t *testing.T) {
	for _, trial := range []struct {
		name      string
		revisions []string
		requested string
		channel   string
		valid     bool
	}{
		{"exact QEMU", []string{"qemu-armv5-only"}, "qemu-armv5-only", "nightly", true},
		{"additional EX4 board", []string{"qemu-armv5-only", "board-r1"}, "qemu-armv5-only", "nightly", false},
		{"physical EX4 only", []string{"board-r1"}, "board-r1", "nightly", false},
		{"QEMU beta", []string{"qemu-armv5-only"}, "qemu-armv5-only", "beta", false},
	} {
		t.Run(trial.name, func(t *testing.T) {
			fixture := makeBundle(t, rc0ResearchModelID, trial.revisions, []byte("research payload"))
			manifest := bytes.Replace(fixture.manifest, []byte(`"channel":"nightly"`), []byte(`"channel":"`+trial.channel+`"`), 1)
			signature := ed25519.Sign(fixture.privateKey, manifest)
			report, err := Inspect(bytes.NewReader(manifest), bytes.NewReader(signature), fixture.publicKey,
				fixture.directory, rc0ResearchModelID, trial.requested, trial.channel)
			if err != nil || !report.SignatureValid || report.Valid != trial.valid || report.ArtifactsChecked != trial.valid ||
				report.InstallationAuthorized || report.HardwareQualified {
				t.Fatalf("unexpected scope or payload authorization: %+v, %v", report, err)
			}
			if !trial.valid && !strings.Contains(strings.Join(report.Findings, " "), "single qemu-armv5-only revision") {
				t.Fatal("missing research scope refusal", report.Findings)
			}
		})
	}
}

func TestInspectDetectsChangedPayload(t *testing.T) {
	fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("expected payload"))
	if err := os.WriteFile(filepath.Join(fixture.directory, "rootfs.swu"), []byte("tampered payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := Inspect(bytes.NewReader(fixture.manifest), bytes.NewReader(fixture.signature), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || report.Valid || report.ArtifactsValid || report.Artifacts[0].SHA256Match {
		t.Fatalf("changed payload was not rejected: report=%+v err=%v", report, err)
	}
}

func TestInspectRejectsTraversalAndDuplicateJSONKeys(t *testing.T) {
	fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("payload"))
	manifest := strings.Replace(string(fixture.manifest), `"name":"rootfs.swu"`, `"name":"../rootfs.swu"`, 1)
	manifestBytes := []byte(manifest)
	signature := ed25519.Sign(fixture.privateKey, manifestBytes)
	report, err := Inspect(bytes.NewReader(manifestBytes), bytes.NewReader(signature), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || report.Valid || report.ArtifactsChecked || len(report.Artifacts) != 0 {
		t.Fatalf("path traversal filename was not rejected: report=%+v err=%v", report, err)
	}

	duplicate := []byte(`{"format":"phantowd-release-manifest","format":"other"}`)
	if _, err := Inspect(bytes.NewReader(duplicate), bytes.NewReader(make([]byte, ed25519.SignatureSize)), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly"); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate field was accepted: %v", err)
	}
}

func TestInspectRejectsNonSemVerReleaseMetadata(t *testing.T) {
	fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("payload"))
	manifest := strings.Replace(string(fixture.manifest), `"release_version":"v0.1.0"`, `"release_version":"v00.1.0"`, 1)
	manifestBytes := []byte(manifest)
	report, err := Inspect(bytes.NewReader(manifestBytes), bytes.NewReader(ed25519.Sign(fixture.privateKey, manifestBytes)), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || report.Valid || report.ArtifactsChecked || report.ArtifactsValid {
		t.Fatalf("non-SemVer release version was accepted: report=%+v err=%v", report, err)
	}
	if !strings.Contains(strings.Join(report.Findings, " "), "strict v-prefixed SemVer") {
		t.Fatalf("missing strict version-policy finding: %+v", report.Findings)
	}
}

func TestInspectRejectsMissingFileAndWrongKeyID(t *testing.T) {
	fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("payload"))
	if err := os.Remove(filepath.Join(fixture.directory, "rootfs.swu")); err != nil {
		t.Fatal(err)
	}
	report, err := Inspect(bytes.NewReader(fixture.manifest), bytes.NewReader(fixture.signature), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || report.Valid || !report.ArtifactsChecked || report.ArtifactsValid {
		t.Fatalf("missing file accepted: report=%+v err=%v", report, err)
	}

	wrongKey := make([]byte, ed25519.PublicKeySize)
	copy(wrongKey, fixture.publicKey)
	wrongKey[0] ^= 1
	report, err = Inspect(bytes.NewReader(fixture.manifest), bytes.NewReader(fixture.signature), wrongKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || report.Valid || report.SignatureValid || report.ArtifactsChecked {
		t.Fatalf("wrong trust key accepted: report=%+v err=%v", report, err)
	}
}

func TestInspectSkipsPayloadReadsForOversizedBundle(t *testing.T) {
	fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, []byte("payload"))
	var manifest Manifest
	if err := json.Unmarshal(fixture.manifest, &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.Artifacts = []Artifact{
		{Name: "a.swu", Role: "swupdate-bundle", SizeBytes: 800 * 1024 * 1024, SHA256: strings.Repeat("a", 64)},
		{Name: "b.swu", Role: "swupdate-bundle", SizeBytes: 800 * 1024 * 1024, SHA256: strings.Repeat("b", 64)},
		{Name: "c.swu", Role: "swupdate-bundle", SizeBytes: 800 * 1024 * 1024, SHA256: strings.Repeat("c", 64)},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	report, err := Inspect(bytes.NewReader(data), bytes.NewReader(ed25519.Sign(fixture.privateKey, data)), fixture.publicKey, fixture.directory, "wd-my-cloud-ex4", "board-r1", "nightly")
	if err != nil || report.Valid || report.ArtifactsChecked || len(report.Artifacts) != 0 {
		t.Fatalf("oversized bundle was read or accepted: report=%+v err=%v", report, err)
	}
	if !strings.Contains(strings.Join(report.Findings, " "), "combined artifact size") {
		t.Fatalf("missing size-budget finding: %+v", report)
	}
}

func TestHashRegularArtifactRejectsSymlink(t *testing.T) {
	directory := t.TempDir()
	target := filepath.Join(t.TempDir(), "payload")
	if err := os.WriteFile(target, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(directory, "payload.swu")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation is unavailable: %v", err)
	}
	if _, _, err := hashRegularArtifact(directory, "payload.swu", int64(len("payload"))); err == nil {
		t.Fatal("symlink artifact was accepted")
	}
}

func TestLocalVerificationKeepsTheObservedPayloadThroughReadback(t *testing.T) {
	for _, change := range []string{"before read", "after read"} {
		t.Run(change, func(t *testing.T) {
			payload := []byte("exact signed research payload")
			fixture := makeBundle(t, "wd-my-cloud-ex4", []string{"board-r1"}, payload)
			verified, _, err := InspectManifest(bytes.NewReader(fixture.manifest), bytes.NewReader(fixture.signature),
				fixture.publicKey, "wd-my-cloud-ex4", "board-r1", "nightly")
			if err != nil || verified == nil || !verified.VerifyArtifacts(fixture.directory).Valid {
				t.Fatal("stable signed fixture did not verify", err)
			}
			original := filepath.Join(fixture.directory, "rootfs.swu")
			replacement := filepath.Join(t.TempDir(), "rootfs.swu")
			if err := os.WriteFile(replacement, payload, 0o600); err != nil {
				t.Fatal(err)
			}
			replace := func() {
				t.Helper()
				if err := os.Remove(original); err != nil {
					t.Fatal(err)
				}
				if err := os.Rename(replacement, original); err != nil {
					t.Fatal(err)
				}
			}
			report := verified.verifyLocalArtifacts(fixture.directory, func(artifact Artifact, observed os.FileInfo) (int64, string, error) {
				if change == "before read" {
					replace()
				}
				size, digest, err := hashRegularArtifactTo(context.Background(), fixture.directory, artifact.Name, artifact.SizeBytes, observed, nil)
				if change == "after read" {
					replace()
				}
				return size, digest, err
			})
			if report.Valid || report.ArtifactsValid || !report.ArtifactsChecked || len(report.Artifacts) != 1 ||
				report.Artifacts[0].SHA256Match != (change == "after read") {
				t.Fatalf("verification accepted a changed payload observation: %+v", report)
			}
			if change == "after read" && !strings.Contains(strings.Join(report.Findings, " "), localArtifactSetChanged) {
				t.Fatalf("missing set-level finding after a previously successful read: %+v", report.Findings)
			}
			if change == "before read" && !strings.Contains(strings.Join(report.Findings, " "), "changed since the directory was observed") {
				t.Fatalf("missing payload identity finding: %+v", report.Findings)
			}
			if !verified.VerifyArtifacts(fixture.directory).Valid {
				t.Fatal("the stable replacement should pass a new check of the signed bytes")
			}
		})
	}
}

type bundleFixture struct {
	manifest   []byte
	signature  []byte
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
	directory  string
}

func makeBundle(t *testing.T, model string, revisions []string, payload []byte) bundleFixture {
	t.Helper()
	seed := sha256.Sum256([]byte("releaseverify deterministic synthetic test key"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	publicKey := privateKey.Public().(ed25519.PublicKey)
	keyHash := sha256.Sum256(publicKey)
	payloadHash := sha256.Sum256(payload)
	manifest := Manifest{
		Format: manifestFormat, SchemaVersion: manifestVersion, Product: "phantowd",
		ReleaseVersion: "v0.1.0", Channel: "nightly", ModelID: model,
		HardwareRevisions: revisions, SourceCommit: strings.Repeat("a", 40),
		BuildrootVersion: "2025.02.18", KernelVersion: "6.18.53",
		MinimumInstaller: "v0.1.0", SigningKeyID: "sha256:" + hex.EncodeToString(keyHash[:]),
		Artifacts: []Artifact{{Name: "rootfs.swu", Role: "swupdate-bundle", SizeBytes: int64(len(payload)), SHA256: hex.EncodeToString(payloadHash[:])}},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "rootfs.swu"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	return bundleFixture{manifest: data, signature: ed25519.Sign(privateKey, data), publicKey: publicKey, privateKey: privateKey, directory: directory}
}
