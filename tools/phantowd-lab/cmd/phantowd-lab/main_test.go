// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/releaseverify"
)

func TestInspectReleaseCLIValidatesSignatureTargetAndPayload(t *testing.T) {
	seed := sha256.Sum256([]byte("synthetic CLI signing key"))
	privateKey := ed25519.NewKeyFromSeed(seed[:])
	publicKey := privateKey.Public().(ed25519.PublicKey)
	keyHash := sha256.Sum256(publicKey)
	payload := []byte("synthetic EX4 release payload")
	payloadHash := sha256.Sum256(payload)
	manifest := map[string]any{
		"format": "phantowd-release-manifest", "schema_version": 1, "product": "phantowd",
		"release_version": "v0.1.0", "channel": "nightly", "model_id": "wd-my-cloud-ex4",
		"hardware_revisions": []string{"board-r1"}, "source_commit": strings.Repeat("b", 40),
		"buildroot_version": "2025.02.18", "kernel_version": "6.18.53", "minimum_installer": "v0.1.0",
		"signing_key_id": "sha256:" + hex.EncodeToString(keyHash[:]),
		"artifacts":      []map[string]any{{"name": "rootfs.swu", "role": "swupdate-bundle", "size_bytes": len(payload), "sha256": hex.EncodeToString(payloadHash[:])}},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	artifactDir := filepath.Join(root, "assets")
	if err := os.Mkdir(artifactDir, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(root, "manifest.json")
	signaturePath := filepath.Join(root, "manifest.sig")
	publicKeyPath := filepath.Join(root, "release.pub")
	if err := os.WriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(signaturePath, ed25519.Sign(privateKey, manifestBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicKeyPath, publicKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artifactDir, "rootfs.swu"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"inspect-release", "--manifest", manifestPath, "--signature", signaturePath, "--public-key", publicKeyPath, "--artifacts", artifactDir, "--model", "wd-my-cloud-ex4", "--revision", "board-r1", "--channel", "nightly"}
	var output bytes.Buffer
	code, err := run(args, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid release returned code=%d err=%v output=%s", code, err, output.String())
	}
	if !strings.Contains(output.String(), `"valid": true`) ||
		!strings.Contains(output.String(), `"channel_matched": true`) ||
		!strings.Contains(output.String(), `"installation_authorized": false`) ||
		!strings.Contains(output.String(), `"hardware_qualified": false`) {
		t.Fatalf("unexpected verifier report: %s", output.String())
	}

	t.Run("verify detached release metadata", func(t *testing.T) {
		badSignature := filepath.Join(root, "bad.sig")
		if err := os.WriteFile(badSignature, make([]byte, ed25519.SignatureSize), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, test := range []struct {
			signature, commit string
			code              int
			signed            bool
		}{
			{signaturePath, strings.Repeat("b", 40), 0, true},
			{signaturePath, strings.Repeat("c", 40), 2, true},
			{badSignature, strings.Repeat("b", 40), 2, false},
		} {
			metadataArgs := []string{"inspect-release", "--metadata-only", "--manifest", manifestPath,
				"--signature", test.signature, "--public-key", publicKeyPath, "--expected-key-id",
				"sha256:" + hex.EncodeToString(keyHash[:]), "--expected-source-commit", test.commit,
				"--model", "wd-my-cloud-ex4", "--revision", "board-r1", "--channel", "nightly"}
			var metadataOutput bytes.Buffer
			code, err := run(metadataArgs, &metadataOutput)
			var result struct {
				releaseverify.Report
				MetadataOnly  bool `json:"metadata_only"`
				MetadataValid bool `json:"metadata_valid"`
			}
			if err != nil || code != test.code || json.Unmarshal(metadataOutput.Bytes(), &result) != nil ||
				!result.MetadataOnly || result.MetadataValid != (test.code == 0) || result.SignatureValid != test.signed ||
				result.Valid || result.ArtifactsChecked || result.ArtifactsValid || result.InstallationAuthorized {
				t.Fatalf("unexpected metadata report: code=%d err=%v output=%s", code, err, metadataOutput.String())
			}
		}
		metadataOutput := bytes.Buffer{}
		code, err := run(append(append([]string(nil), args...), "--metadata-only"), &metadataOutput)
		if code != 1 || err == nil || metadataOutput.Len() != 0 {
			t.Fatalf("metadata-only accepted a payload directory: code=%d err=%v", code, err)
		}
	})

	t.Run("verify-only installation preview", func(t *testing.T) {
		planArgs := append(append([]string(nil), args...), "--installer-version", "v0.1.0", "--current-version", "v0.0.9")
		planArgs[0] = "plan-install"
		var output bytes.Buffer
		code, err := run(planArgs, &output)
		var plan releaseverify.InstallationPreview
		if err != nil || code != 3 || json.Unmarshal(output.Bytes(), &plan) != nil || !plan.Verification.Valid || plan.Status != "refused" || plan.InstallationAuthorized || plan.WriteOperations == nil || len(plan.WriteOperations) != 0 || len(plan.LogicalPayloads) != 1 {
			t.Fatal("CLI did not distinguish verified inputs from refused placement", code, err, output.String())
		}
		after, err := os.ReadFile(filepath.Join(artifactDir, "rootfs.swu"))
		if err != nil || !bytes.Equal(after, payload) {
			t.Fatal("CLI altered payload", err)
		}
		for _, current := range []string{"", "v0.1.0"} {
			args := append(append([]string(nil), planArgs[:len(planArgs)-1]...), current)
			output.Reset()
			code, err := run(args, &output)
			var again releaseverify.InstallationPreview
			if err != nil || json.Unmarshal(output.Bytes(), &again) != nil || again.InstallationAuthorized || len(again.WriteOperations) != 0 {
				t.Fatal("CLI published uncertain version planning", err)
			}
			if current == "" && (code != 3 || !again.Verification.Valid || again.Verification.UpgradePrerequisite != nil) || current != "" && (code != 2 || again.Verification.ArtifactsChecked || len(again.LogicalPayloads) != 0) {
				t.Fatal("CLI confused unknown state with an upgrade or read rejected payloads", code)
			}
		}
		output.Reset()
		code, err = run(append(planArgs, "--require-upgrade=false"), &output)
		if code != 1 || err == nil || output.Len() != 0 {
			t.Fatal("plan accepted an advisory-policy override", code, err)
		}
	})
	upgradeArgs := append(append([]string(nil), args...), "--current-version", "v0.0.9")
	output.Reset()
	code, err = run(upgradeArgs, &output)
	if err != nil || code != 0 || !strings.Contains(output.String(), `"strictly_newer": true`) || !strings.Contains(output.String(), `"installation_authorized": false`) {
		t.Fatalf("optional monotonic version assessment failed safely: code=%d err=%v output=%s", code, err, output.String())
	}

	requiredArgs := append(append([]string(nil), args...), "--require-upgrade", "--current-version", "v0.1.0")
	output.Reset()
	code, err = run(requiredArgs, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"upgrade_prerequisite":`) ||
		!strings.Contains(output.String(), `"artifacts_checked": false`) || !strings.Contains(output.String(), `"strictly_newer": false`) {
		t.Fatalf("required upgrade did not refuse equal version before payload reads: code=%d err=%v output=%s", code, err, output.String())
	}
	for _, test := range []struct {
		current  string
		required bool
		code     int
		checked  bool
	}{
		{"v0.0.9", true, 0, true}, {"v0.1.0-rc.1", true, 0, true},
		{"v0.2.0", true, 2, false}, {"v0.1.0", false, 0, true},
		{"v0.2.0", false, 0, true}, {"v00.1.0", false, 0, true},
	} {
		policyArgs := append(append([]string(nil), args...), "--current-version", test.current, "--installer-version", "v0.1.0")
		if test.required {
			policyArgs = append(policyArgs, "--require-upgrade")
			if !test.checked {
				for index := range policyArgs {
					if policyArgs[index] == "--artifacts" {
						policyArgs[index+1] = filepath.Join(root, "not-created")
					}
				}
			}
		}
		output.Reset()
		code, err = run(policyArgs, &output)
		var report struct {
			Valid               bool            `json:"valid"`
			ArtifactsChecked    bool            `json:"artifacts_checked"`
			UpgradePrerequisite json.RawMessage `json:"upgrade_prerequisite"`
			Authorized          bool            `json:"installation_authorized"`
		}
		if decodeErr := json.Unmarshal(output.Bytes(), &report); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		if err != nil || code != test.code || report.Valid != test.checked || report.ArtifactsChecked != test.checked ||
			(len(report.UpgradePrerequisite) > 0) != test.required || report.Authorized {
			t.Fatalf("required=%v current=%s changed compatibility/authority: %+v code=%d err=%v", test.required, test.current, report, code, err)
		}
	}

	output.Reset()
	installerArgs := append(append([]string(nil), args...), "--installer-version", "v0.1.0")
	code, err = run(installerArgs, &output)
	if err != nil || code != 0 || !strings.Contains(output.String(), `"compatible": true`) || !strings.Contains(output.String(), `"installation_authorized": false`) {
		t.Fatalf("equal installer prerequisite rejected: code=%d err=%v output=%s", code, err, output.String())
	}
	// A deliberately unavailable payload directory distinguishes an early
	// installer refusal from an attempted artifact check.
	oldInstallerArgs := append(append([]string(nil), args...), "--installer-version", "v0.0.9")
	for index := range oldInstallerArgs {
		if oldInstallerArgs[index] == "--artifacts" {
			oldInstallerArgs[index+1] = filepath.Join(root, "not-created")
		}
	}
	output.Reset()
	code, err = run(oldInstallerArgs, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"compatible": false`) ||
		!strings.Contains(output.String(), `"artifacts_checked": false`) || strings.Contains(output.String(), "artifact rootfs.swu is unavailable") {
		t.Fatalf("old installer was not refused before payload reads: code=%d err=%v output=%s", code, err, output.String())
	}
	invalidInstallerArgs := append(append([]string(nil), args...), "--installer-version", "v00.1.0")
	output.Reset()
	code, err = run(invalidInstallerArgs, &output)
	if err == nil || code != 1 || output.Len() != 0 {
		t.Fatalf("invalid installer syntax accepted: code=%d err=%v output=%s", code, err, output.String())
	}
	output.Reset()
	args[len(args)-3] = "board-r2"
	code, err = run(args, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"target_matched": false`) {
		t.Fatalf("non-target revision returned code=%d err=%v output=%s", code, err, output.String())
	}
	args[len(args)-1] = "stable"
	output.Reset()
	code, err = run(args, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"channel_matched": false`) {
		t.Fatalf("non-target channel returned code=%d err=%v output=%s", code, err, output.String())
	}
}

func TestInspectGitHubReleaseRequiresExplicitPinnedInputs(t *testing.T) {
	var output bytes.Buffer
	code, err := run([]string{"inspect-github-release"}, &output)
	if code != 1 || err == nil || !strings.Contains(err.Error(), "--tag VERSION") {
		t.Fatalf("GitHub release command did not fail closed on missing inputs: code=%d err=%v output=%q", code, err, output.String())
	}
}

func TestRequiredUpgradeCLIRefusesBadCurrentVersionBeforeFileOrHTTPAccess(t *testing.T) {
	for _, command := range []string{"inspect-release", "inspect-github-release"} {
		for _, current := range []string{"", "v00.1.0", "0.1.0", "v0.1.0+build", strings.Repeat("v", 129)} {
			args := []string{command, "--public-key", "not-opened", "--model", "wd-my-cloud-ex4", "--revision", "board-r1", "--channel", "nightly", "--require-upgrade"}
			if command == "inspect-release" {
				args = append(args, "--manifest", "not-opened", "--signature", "not-opened", "--artifacts", "not-opened")
			} else {
				args = append(args, "--tag", "v0.1.0")
			}
			if current != "" {
				args = append(args, "--current-version", current)
			}
			var output bytes.Buffer
			code, err := run(args, &output)
			if err == nil || code != 1 || output.Len() != 0 || !strings.Contains(err.Error(), "--require-upgrade requires --current-version") {
				t.Fatalf("%s current=%q reached external inputs: code=%d err=%v", command, current, code, err)
			}
		}
	}
}

func TestDecodeMCUCommand(t *testing.T) {
	var output bytes.Buffer
	code, err := run([]string{"decode-mcu", "fa 23 00 00 00 00 fb"}, &output)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if !strings.Contains(output.String(), `"PWRPush"`) || !strings.Contains(output.String(), `"unknown-not-validated"`) {
		t.Fatalf("unexpected output: %s", output.String())
	}
}

func TestDecodeMCUCommandHandlerBoundaries(t *testing.T) {
	for _, test := range []struct {
		input string
		name  string
	}{
		{"fa 03 08 01 00 2a fb", "GetThemister"},
		{"fa 03 08 02 00 2a fb", "GetThemister"},
		{"fa 41 01 02 00 00 fb", "APR_STAT"},
		{"fa 03 05 00 00 00 fb", ""},
		{"fa 03 05 00 00 00 00 00 00 00 00 00 00 00 fb", "MCUVer"},
		{"fa 23 00 00 00 00 00 00 00 00 00 00 fb", ""},
		{"fa 23 00 00 00 00 00 00 00 00 00 00 00 00 fb", ""},
		{"fa 01 00 03 00 00 00 00 00 00 00 00 fb", ""},
		{"fa 03 08 00 00 2a fb", ""},
	} {
		var output bytes.Buffer
		code, err := run([]string{"decode-mcu", test.input}, &output)
		if err != nil || code != 0 {
			t.Fatalf("input %s: code=%d err=%v", test.input, code, err)
		}
		var decoded struct {
			Known          bool     `json:"known"`
			Names          []string `json:"names"`
			ChecksumStatus string   `json:"checksum_status"`
		}
		if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.Known != (test.name != "") || decoded.ChecksumStatus != "unknown-not-validated" {
			t.Fatalf("input %s: unexpected observation %+v", test.input, decoded)
		}
		if test.name == "" && len(decoded.Names) != 0 || test.name != "" && (len(decoded.Names) != 1 || decoded.Names[0] != test.name) {
			t.Fatalf("input %s: wrong handler names %v", test.input, decoded.Names)
		}
	}
}

func TestReplayHexCapture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "capture.hex")
	if err := os.WriteFile(path, []byte("# synthetic\nfa 23 00 00 00 00 fb\nfa 2a 00 00 00 00 fb # release\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"replay-mcu", "--format", "hex", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if !strings.Contains(output.String(), `"frames": 2`) || !strings.Contains(output.String(), `"power": false`) {
		t.Fatalf("unexpected output: %s", output.String())
	}
}

func TestInspectRescueCommandRedactsIdentity(t *testing.T) {
	fixture := make([]byte, 2048+4)
	copy(fixture[0:20], "00:11:22:33:44:55")
	copy(fixture[0x1c:0x30], "02:12:23:34:45:56")
	binary.LittleEndian.PutUint32(fixture[0x14:], 4)
	binary.LittleEndian.PutUint32(fixture[0x18:], 0x04030201)
	copy(fixture[0x32:], []byte{0x55, 0xaa, 'L', 'i', 'g', 'R', 'e', 's', 'c', 'u', 'r', 'e'})
	copy(fixture[0x3e:], []byte{0, 0x14, 0, 1, 1})
	copy(fixture[2048:], []byte{1, 2, 3, 4})
	path := filepath.Join(t.TempDir(), "rescue.bin")
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-rescue", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if !strings.Contains(output.String(), `"identity_redacted": true`) ||
		!strings.Contains(output.String(), `"identity_fields_valid": true`) ||
		strings.Contains(output.String(), "00:11:22") ||
		strings.Contains(output.String(), "02:12:23") {
		t.Fatalf("identity was not redacted: %s", output.String())
	}
}

func TestInspectRescueCommandRejectsIncompleteIdentity(t *testing.T) {
	fixture := make([]byte, 2048+4)
	copy(fixture[0:20], "02:11:22:33:44:55")
	binary.LittleEndian.PutUint32(fixture[0x14:], 4)
	binary.LittleEndian.PutUint32(fixture[0x18:], 0x04030201)
	copy(fixture[0x32:], []byte{0x55, 0xaa, 'L', 'i', 'g', 'R', 'e', 's', 'c', 'u', 'r', 'e'})
	copy(fixture[0x3e:], []byte{0, 0x14, 0, 1, 1})
	copy(fixture[2048:], []byte{1, 2, 3, 4})
	path := filepath.Join(t.TempDir(), "rescue-invalid-identity.bin")
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-rescue", path}, &output)
	if err != nil || code != 2 {
		t.Fatalf("code=%d err=%v; expected invalid parsed input", code, err)
	}
	if !strings.Contains(output.String(), `"identity_fields_valid": false`) || strings.Contains(output.String(), "02:11:22") {
		t.Fatalf("invalid identity was not rejected safely: %s", output.String())
	}
}

func TestInventoryRootfsCommandDoesNotExposeHostRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "release"), []byte("synthetic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inventory-rootfs", "--summary", root}, &output)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if strings.Contains(output.String(), filepath.ToSlash(root)) || !strings.Contains(output.String(), `"regular_files": 1`) {
		t.Fatalf("unexpected rootfs inventory output: %s", output.String())
	}
}

func TestRuntimeClosureCommandRefusesPartialPlanAndHostPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "non-elf"), []byte("not executable"), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-runtime-closure", root, "non-elf"}, &output)
	if err != nil || code != 2 || strings.Contains(output.String(), filepath.ToSlash(root)) ||
		!strings.Contains(output.String(), `"execution_authorized": false`) ||
		!strings.Contains(output.String(), `"runtime_qualified": false`) || strings.Contains(output.String(), `"objects"`) {
		t.Fatal("unsafe or path-leaking closure:", code, err, output.String())
	}
	for _, args := range [][]string{
		{"inspect-runtime-closure"}, {"inspect-runtime-closure", root},
		{"inspect-runtime-closure", root, "../outside"}, {"inspect-runtime-closure", root, "/usr/sbin/smbd"},
	} {
		output.Reset()
		if code, err := run(args, &output); code != 1 || err == nil || output.Len() != 0 {
			t.Fatal(code, err, output.String())
		}
	}
}

func TestScanStorageReferencesCommandReportsOnlyRelativeMatches(t *testing.T) {
	root := t.TempDir()
	configDir := filepath.Join(root, "config")
	if err := os.Mkdir(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "mounts"), []byte("data=/mnt/HD/HD_b2 secret=fixture-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"scan-storage-refs", root}, &output)
	if err != nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if !strings.Contains(output.String(), `"kind": "legacy-data-mount"`) ||
		!strings.Contains(output.String(), `"path": "config/mounts"`) ||
		strings.Contains(output.String(), filepath.ToSlash(root)) ||
		strings.Contains(output.String(), "fixture-secret") {
		t.Fatalf("unexpected storage-reference report: %s", output.String())
	}
}

func TestInspectStorageInventoryCommandEmitsRedactedJSONAndRejectsAmbiguity(t *testing.T) {
	fixture := `{"format":"phantowd-storage-inventory","schema_version":1,"disks":[{"id":"disk-a","wwn":"fixture-wwn-001","serial":"fixture-serial-001","bay":1,"device":"/dev/sda"}],"partitions":[{"id":"partition-a","disk_id":"disk-a","number":2,"partuuid":"fixture-partuuid-001"}],"volumes":[{"id":"volume-a","logical_volume_number":1,"filesystem_uuid":"fixture-fs-uuid-001","filesystem_type":"ext4","md_uuid":"fixture-md-uuid-001","member_partition_ids":["partition-a"]}]}`
	path := filepath.Join(t.TempDir(), "inventory.json")
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-storage-inventory", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid inventory: code=%d err=%v", code, err)
	}
	if !strings.Contains(output.String(), `"identity_material_redacted": true`) ||
		!strings.Contains(output.String(), `"historical_data_mount": "/mnt/HD/HD_a2"`) ||
		strings.Contains(output.String(), "fixture-") || strings.Contains(output.String(), filepath.ToSlash(filepath.Dir(path))) {
		t.Fatalf("unexpected inventory output or leaked identity/path: %s", output.String())
	}

	ambiguous := strings.Replace(fixture, `"member_partition_ids":["partition-a"]}]`,
		`"member_partition_ids":["partition-a"]},{"id":"volume-b","logical_volume_number":2,"filesystem_uuid":"fixture-fs-uuid-001","filesystem_type":"ext4","member_partition_ids":["partition-a"]}]`, 1)
	if err := os.WriteFile(path, []byte(ambiguous), 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	code, err = run([]string{"inspect-storage-inventory", path}, &output)
	if err != nil || code != 2 {
		t.Fatalf("ambiguous inventory: code=%d err=%v; expected invalid report", code, err)
	}
	if !strings.Contains(output.String(), `"valid": false`) || strings.Contains(output.String(), "fixture-") {
		t.Fatalf("invalid inventory was not safely redacted: %s", output.String())
	}
}

func TestInspectGPTImageCommandIsReadOnlyAndDoesNotQualifyWDCompatibility(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic.img")
	if err := os.WriteFile(path, syntheticGPTImageForCommand(), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-gpt-image", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid synthetic GPT: code=%d err=%v output=%s", code, err, output.String())
	}
	for _, expected := range []string{`"status": "valid-gpt"`, `"wd_compatibility": "unqualified"`, `"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	if strings.Contains(output.String(), filepath.ToSlash(path)) || strings.Contains(output.String(), "fixture-disk-guid") {
		t.Fatalf("report leaked input path or identity: %s", output.String())
	}

	if err := os.WriteFile(path, make([]byte, 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	code, err = run([]string{"inspect-gpt-image", path}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"status": "unsupported"`) {
		t.Fatalf("non-GPT input: code=%d err=%v output=%s", code, err, output.String())
	}
}

func TestInspectExtPartitionCommandIsReadOnlyAndGeneric(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-ext.img")
	if err := os.WriteFile(path, syntheticGPTImageForCommand(), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-ext-partition", path, "1"}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid synthetic ext partition: code=%d err=%v output=%s", code, err, output.String())
	}
	for _, expected := range []string{`"status": "ext-superblock-candidate"`, `"filesystem_family": "ext-family"`, `"filesystem_bytes": 2048`, `"wd_compatibility": "unqualified"`, `"block_device_opened": false`, `"mutations_performed": false`, `"mount_performed": false`, `"superblock_checksum_status": "not-advertised-or-unknown"`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	for _, secret := range []string{filepath.ToSlash(path), "00112233445566778899aabbccddeeff", "EXT4_PRIVATE_LABEL"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}

	output.Reset()
	code, err = run([]string{"inspect-ext-partition", path, "2"}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"status": "unsupported"`) {
		t.Fatalf("missing GPT partition: code=%d err=%v output=%s", code, err, output.String())
	}
	if code, err = run([]string{"inspect-ext-partition", path, "129"}, &bytes.Buffer{}); code != 1 || err == nil {
		t.Fatalf("out-of-range partition number: code=%d err=%v", code, err)
	}
}

func TestInspectExtPartitionSpaceCountersAndRefusalLeaveImageUnchanged(t *testing.T) {
	for _, test := range []struct {
		name           string
		free, reserved uint32
		code           int
	}{
		{name: "full"},
		{name: "reservation exceeds free", free: 1, reserved: 2},
		{name: "reservation exceeds total", reserved: 3, code: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := syntheticGPTImageForCommand()
			const sb = 3*512 + 1024
			binary.LittleEndian.PutUint32(fixture[sb+8:sb+12], test.reserved)
			binary.LittleEndian.PutUint32(fixture[sb+12:sb+16], test.free)
			path := filepath.Join(t.TempDir(), "space.img")
			if err := os.WriteFile(path, fixture, 0o600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			code, err := run([]string{"inspect-ext-partition", path, "1"}, &output)
			if err != nil || code != test.code {
				t.Fatalf("code=%d err=%v output=%s", code, err, output.String())
			}
			var report extImageReport
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.Filesystem == nil || report.Filesystem.SchemaVersion != 4 || report.WDCompatibility != "unqualified" {
				t.Fatalf("unexpected report: %s", output.String())
			}
			space := report.Filesystem.SpaceCounters
			if test.code == 2 {
				if report.Status != "damaged" || space != nil {
					t.Fatalf("invalid reservation accepted: %s", output.String())
				}
			} else if space == nil || space.FreeBytes != uint64(test.free)*1024 ||
				space.ReservedBytes != uint64(test.reserved)*1024 || space.UnreservedFreeBytes != 0 || space.MigrationCapacityQualified {
				t.Fatalf("incorrect recorded space: %s", output.String())
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, fixture) {
				t.Fatal("input image changed", err)
			}
		})
	}
}

func TestInspectMDV12PartitionCommandIsReadOnlyAndGeneric(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-md.img")
	fixture := syntheticGPTImageForCommand()
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v1.2-partition", path, "1"}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid synthetic md partition: code=%d err=%v output=%s", code, err, output.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(after) != sha256.Sum256(fixture) {
		t.Fatalf("image changed during inspection: err=%v", err)
	}
	for _, expected := range []string{`"status": "md-v1.2-superblock-candidate"`, `"metadata_version": "1.2"`, `"superblock_checksum_status": "valid"`, `"raid_disks": 2`, `"member_number": 0`, `"wd_compatibility": "unqualified"`, `"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	for _, secret := range []string{filepath.ToSlash(path), "MD_PRIVATE_ARRAY_ID", "MD_PRIVATE_MEMBER_ID", "PRIVATE_MD_SET_NAME"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}
	if code, err = run([]string{"inspect-md-v1.2-partition", path, "129"}, &bytes.Buffer{}); code != 1 || err == nil {
		t.Fatalf("out-of-range partition number: code=%d err=%v", code, err)
	}
}

func TestInspectMDV10PartitionCommandIsReadOnlyAndGeneric(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-md-v1.0.img")
	fixture := syntheticGPTImageForMDV10Member(0, 0, 42)
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v1.0-partition", path, "1"}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid synthetic md 1.0 partition: code=%d err=%v output=%s", code, err, output.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(after) != sha256.Sum256(fixture) {
		t.Fatalf("image changed during inspection: err=%v", err)
	}
	for _, expected := range []string{`"status": "md-v1.0-superblock-candidate"`, `"metadata_version": "1.0"`, `"superblock_checksum_status": "valid"`, `"raid_disks": 2`, `"member_number": 0`, `"wd_compatibility": "unqualified"`, `"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	for _, secret := range []string{filepath.ToSlash(path), "MD_V10_PRIVATE_A", "PRIVATE_MD_SET_NAME"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}
	if code, err = run([]string{"inspect-md-v1.0-partition", path, "129"}, &bytes.Buffer{}); code != 1 || err == nil {
		t.Fatalf("out-of-range partition number: code=%d err=%v", code, err)
	}
}

func TestInspectMDV10ComponentCommandReadsRawComponentWithoutWriting(t *testing.T) {
	path := filepath.Join(t.TempDir(), "raw-md-v1.0-component.img")
	wholeDisk := syntheticGPTImageForMDV10Member(0, 0, 42)
	const sectorBytes = 512
	const firstLBA = 3
	const lastLBA = 60
	component := append([]byte(nil), wholeDisk[firstLBA*sectorBytes:(lastLBA+1)*sectorBytes]...)
	if err := os.WriteFile(path, component, 0o600); err != nil {
		t.Fatal(err)
	}
	before := sha256.Sum256(component)
	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v1.0-component", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid raw md 1.0 component: code=%d err=%v output=%s", code, err, output.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(after) != before {
		t.Fatalf("component changed during inspection: err=%v", err)
	}
	for _, expected := range []string{`"status": "md-v1.0-superblock-candidate"`, `"metadata_version": "1.0"`, `"partition_first_lba": 0`, `"partition_last_lba": 57`, `"superblock_checksum_status": "valid"`, `"raid_disks": 2`, `"member_number": 0`, `"image_metadata_read": true`, `"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	for _, secret := range []string{filepath.ToSlash(path), "MD_V10_PRIVATE_ARRAY_ID", "PRIVATE_MD_SET_NAME"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}
	if code, err = run([]string{"inspect-md-v1.0-component", path, "extra"}, &bytes.Buffer{}); code != 1 || err == nil {
		t.Fatalf("unexpected component argument: code=%d err=%v", code, err)
	}
}

func TestInspectMDV10ComponentSetComparesRawComponentsWithoutWriting(t *testing.T) {
	directory := t.TempDir()
	paths := []string{
		filepath.Join(directory, "private-member-a.img"),
		filepath.Join(directory, "private-member-b.img"),
	}
	fixtures := [][]byte{
		syntheticMDV10Component(0, 0, 42),
		syntheticMDV10Component(1, 1, 42),
	}
	before := make([][32]byte, len(paths))
	for index, path := range paths {
		if err := os.WriteFile(path, fixtures[index], 0o600); err != nil {
			t.Fatal(err)
		}
		before[index] = sha256.Sum256(fixtures[index])
	}

	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v1.0-component-set", paths[0], paths[1]}, &output)
	if err != nil || code != 0 {
		t.Fatalf("complete synthetic raw component set: code=%d err=%v output=%s", code, err, output.String())
	}
	var report struct {
		Format             string `json:"format"`
		SchemaVersion      int    `json:"schema_version"`
		Status             string `json:"status"`
		WDCompatibility    string `json:"wd_compatibility"`
		BlockDeviceOpened  bool   `json:"block_device_opened"`
		MutationsPerformed bool   `json:"mutations_performed"`
		AssemblyPerformed  bool   `json:"assembly_performed"`
		MountPerformed     bool   `json:"mount_performed"`
		Components         []struct {
			InputIndex int    `json:"input_index"`
			Status     string `json:"status"`
		} `json:"components"`
		Comparison struct {
			CandidateComponents int `json:"candidate_components"`
			Arrays              []struct {
				Status              string `json:"status"`
				ObservedActiveRoles int    `json:"observed_active_roles"`
				Members             []struct {
					InputIndex      int `json:"input_index"`
					PartitionNumber int `json:"partition_number"`
				} `json:"members"`
			} `json:"arrays"`
		} `json:"comparison"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON report: %v: %s", err, output.String())
	}
	if report.Format != "phantowd-md-v1.0-component-set-inspection" || report.SchemaVersion != 1 ||
		report.Status != "metadata-consistent" || report.WDCompatibility != "unqualified" ||
		report.BlockDeviceOpened || report.MutationsPerformed || report.AssemblyPerformed || report.MountPerformed ||
		len(report.Components) != 2 || report.Components[0].InputIndex != 1 || report.Components[0].Status != "md-v1.0-superblock-candidate" ||
		report.Components[1].InputIndex != 2 || report.Components[1].Status != "md-v1.0-superblock-candidate" ||
		report.Comparison.CandidateComponents != 2 || len(report.Comparison.Arrays) != 1 ||
		report.Comparison.Arrays[0].Status != "metadata-consistent" || report.Comparison.Arrays[0].ObservedActiveRoles != 2 ||
		len(report.Comparison.Arrays[0].Members) != 2 || report.Comparison.Arrays[0].Members[0].InputIndex != 1 ||
		report.Comparison.Arrays[0].Members[1].InputIndex != 2 || report.Comparison.Arrays[0].Members[0].PartitionNumber != 0 ||
		report.Comparison.Arrays[0].Members[1].PartitionNumber != 0 {
		t.Fatalf("unexpected raw component-set report: %+v output=%s", report, output.String())
	}
	for index, path := range paths {
		after, err := os.ReadFile(path)
		if err != nil || sha256.Sum256(after) != before[index] {
			t.Fatalf("component %d changed during inspection: err=%v", index+1, err)
		}
	}
	for _, secret := range []string{filepath.ToSlash(paths[0]), filepath.ToSlash(paths[1]), "MD_V10_PRIVATE_ARRAY_ID", "PRIVATE_MD_SET_NAME", "/dev/sda"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}
}

func TestInspectMDV10ComponentSetRequiresCompleteUnambiguousCandidateSet(t *testing.T) {
	directory := t.TempDir()
	firstPath := filepath.Join(directory, "private-member-a.img")
	secondPath := filepath.Join(directory, "invalid-member.img")
	first := syntheticMDV10Component(0, 0, 42)
	invalid := make([]byte, len(first))
	for path, data := range map[string][]byte{firstPath: first, secondPath: invalid} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v1.0-component-set", firstPath, secondPath}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"status": "review-required"`) ||
		!strings.Contains(output.String(), `"status": "incomplete"`) ||
		!strings.Contains(output.String(), `"unqualified_components": 1`) ||
		!strings.Contains(output.String(), `"assembly_performed": false`) ||
		!strings.Contains(output.String(), `"mount_performed": false`) {
		t.Fatalf("partial component set must require review: code=%d err=%v output=%s", code, err, output.String())
	}
	for _, paths := range [][]string{{firstPath}, {firstPath, secondPath, firstPath, secondPath, firstPath}} {
		if code, err := run(append([]string{"inspect-md-v1.0-component-set"}, paths...), &bytes.Buffer{}); code != 1 || err == nil {
			t.Fatalf("invalid component-set size %d: code=%d err=%v", len(paths), code, err)
		}
	}

	duplicateRolePath := filepath.Join(directory, "duplicate-active-role.img")
	if err := os.WriteFile(duplicateRolePath, syntheticMDV10Component(1, 0, 42), 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	code, err = run([]string{"inspect-md-v1.0-component-set", firstPath, duplicateRolePath}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"status": "review-required"`) ||
		!strings.Contains(output.String(), `"status": "ambiguous"`) ||
		!strings.Contains(output.String(), `"assembly_performed": false`) {
		t.Fatalf("duplicate active member role must require review: code=%d err=%v output=%s", code, err, output.String())
	}
}

func syntheticMDV10Component(memberNumber uint32, role uint16, events uint64) []byte {
	wholeDisk := syntheticGPTImageForMDV10Member(memberNumber, role, events)
	const sectorBytes = 512
	const firstLBA = 3
	const lastLBA = 60
	return append([]byte(nil), wholeDisk[firstLBA*sectorBytes:(lastLBA+1)*sectorBytes]...)
}

func TestInspectStorageImageSetComparesMDV10ComponentsWithoutWriting(t *testing.T) {
	directory := t.TempDir()
	firstPath := filepath.Join(directory, "first-private-disk.img")
	secondPath := filepath.Join(directory, "second-private-disk.img")
	first := syntheticGPTImageForMDV10Member(0, 0, 42)
	second := syntheticGPTImageForMDV10Member(1, 1, 42)
	for path, image := range map[string][]byte{firstPath: first, secondPath: second} {
		if err := os.WriteFile(path, image, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-storage-image-set", firstPath, secondPath}, &output)
	if err != nil || code != 2 {
		t.Fatalf("duplicate synthetic image identities should require review: code=%d err=%v output=%s", code, err, output.String())
	}
	var report struct {
		SchemaVersion       int    `json:"schema_version"`
		Status              string `json:"status"`
		WDCompatibility     string `json:"wd_compatibility"`
		MigrationAuthorized bool   `json:"migration_authorized"`
		MutationsPerformed  bool   `json:"mutations_performed"`
		AssemblyPerformed   bool   `json:"assembly_performed"`
		MountPerformed      bool   `json:"mount_performed"`
		MDV10Comparison     struct {
			Arrays []struct {
				Status              string `json:"status"`
				ObservedActiveRoles int    `json:"observed_active_roles"`
			} `json:"arrays"`
		} `json:"md_v1_0_comparison"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON report: %v: %s", err, output.String())
	}
	if report.SchemaVersion != 6 || report.Status != "ambiguous" || report.WDCompatibility != "unqualified" || report.MigrationAuthorized ||
		report.MutationsPerformed || report.AssemblyPerformed || report.MountPerformed ||
		len(report.MDV10Comparison.Arrays) != 1 || report.MDV10Comparison.Arrays[0].Status != "metadata-consistent" ||
		report.MDV10Comparison.Arrays[0].ObservedActiveRoles != 2 {
		t.Fatalf("MD 1.0 was not compared conservatively: %+v; raw=%s", report, output.String())
	}
	for _, secret := range []string{filepath.ToSlash(firstPath), filepath.ToSlash(secondPath), "MD_V10_PRIVATE_A", "PRIVATE_MD_SET_NAME"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("image-set report leaked %q: %s", secret, output.String())
		}
	}
	for path, original := range map[string][]byte{firstPath: first, secondPath: second} {
		after, err := os.ReadFile(path)
		if err != nil || sha256.Sum256(after) != sha256.Sum256(original) {
			t.Fatalf("image %s changed during inspection: err=%v", path, err)
		}
	}
}

func TestInspectStorageImageSetRequiresReviewForMDV10RolesOnOneDisk(t *testing.T) {
	const sector = 512
	const memberSectors = 256
	const sectors = 2*memberSectors + 8
	const backupEntriesLBA = sectors - 2
	const entrySize = 128
	const firstStart, secondStart = 3, 3 + memberSectors
	first := syntheticGPTImageForMDV10Member(0, 0, 42)
	image := make([]byte, sectors*sector)
	copy(image[:sector], first[:sector])
	binary.LittleEndian.PutUint32(image[446+12:], sectors-1)
	for member := range uint32(2) {
		component := syntheticMDV10Component(member, uint16(member), 42)
		originalOffset := ((len(component)/sector - 16) &^ 7) * sector
		superblock := component[originalOffset : originalOffset+256+3*2]
		const newOffsetSectors = (memberSectors - 16) &^ 7
		binary.LittleEndian.PutUint64(superblock[144:], newOffsetSectors)
		sealMDV12SuperblockForCommand(superblock)
		start := firstStart + int(member)*memberSectors + newOffsetSectors
		copy(image[start*sector:], superblock)
	}

	entries := image[2*sector : 2*sector+2*entrySize]
	firstEntry := entries[:entrySize]
	copy(firstEntry, first[2*sector:])
	binary.LittleEndian.PutUint64(firstEntry[40:], secondStart-1)
	secondEntry := entries[entrySize:]
	copy(secondEntry, firstEntry)
	secondEntry[16] ^= 0x80
	binary.LittleEndian.PutUint64(secondEntry[32:], secondStart)
	binary.LittleEndian.PutUint64(secondEntry[40:], secondStart+memberSectors-1)
	copy(image[backupEntriesLBA*sector:], entries)
	for _, header := range []struct{ lba, peer, entriesLBA uint64 }{
		{1, sectors - 1, 2},
		{sectors - 1, 1, backupEntriesLBA},
	} {
		page := image[header.lba*sector : (header.lba+1)*sector]
		putGPTHeaderForCommandWithBounds(page, header.lba, header.peer, header.entriesLBA, crc32.ChecksumIEEE(entries), 3, sectors-3)
		binary.LittleEndian.PutUint32(page[80:], 2)
		binary.LittleEndian.PutUint32(page[16:], 0)
		binary.LittleEndian.PutUint32(page[16:], crc32.ChecksumIEEE(page[:92]))
	}

	path := filepath.Join(t.TempDir(), "single-disk.img")
	if err := os.WriteFile(path, image, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-storage-image-set", path}, &output)
	var report storageImageSetAssessment
	if decodeErr := json.Unmarshal(output.Bytes(), &report); decodeErr != nil {
		t.Fatalf("invalid CLI report: %v: %s", decodeErr, &output)
	}
	if err != nil || code != 2 || report.Status != "ambiguous" || report.MigrationAuthorized ||
		report.IdentityScan == nil || *report.IdentityScan != (storageImageSetIdentityScan{Complete: true}) ||
		report.MDV10Comparison == nil || len(report.MDV10Comparison.Arrays) != 1 {
		t.Fatalf("code=%d err=%v report=%s", code, err, &output)
	}
	array := report.MDV10Comparison.Arrays[0]
	if array.Status != "ambiguous" || array.ObservedActiveRoles != 2 || len(array.MissingActiveRoles) != 0 ||
		len(array.Members) != 2 || array.Members[0].InputIndex != 1 || array.Members[1].InputIndex != 1 ||
		array.Members[0].PartitionNumber != 1 || array.Members[1].PartitionNumber != 2 ||
		!strings.Contains(output.String(), "multiple assigned RAID members of this array occupy one supplied disk image") {
		t.Fatalf("co-location finding or role evidence missing: %s", &output)
	}
	after, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(after) != sha256.Sum256(image) {
		t.Fatalf("image changed during inspection: %v", err)
	}
}

func TestInspectMDV090ComponentCommandIsReadOnlyAndGeneric(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-md-component.img")
	fixture := syntheticMDV090ComponentForCommand()
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v0.90-component", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid synthetic md component: code=%d err=%v output=%s", code, err, output.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(after) != sha256.Sum256(fixture) {
		t.Fatalf("image changed during inspection: err=%v", err)
	}
	for _, expected := range []string{`"schema_version": 3`, `"status": "md-v0.90-superblock-candidate"`, `"metadata_version": "0.90"`, `"superblock_checksum_status": "valid"`, `"raid_disks": 2`, `"member_number": 0`, `"wd_compatibility": "unqualified"`, `"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	for _, secret := range []string{filepath.ToSlash(path), "PRIVATE_ARRAY_ID", "/dev/sda"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}
	if code, err = run([]string{"inspect-md-v0.90-component", path, "extra"}, &bytes.Buffer{}); code != 1 || err == nil {
		t.Fatalf("extra argument: code=%d err=%v", code, err)
	}
}

func TestInspectMDV090GPTPartitionCommandIsReadOnlyAndGeneric(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-md-disk.img")
	fixture := syntheticGPTImageWithMDV090()
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v0.90-partition", path, "1"}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid synthetic md GPT partition: code=%d err=%v output=%s", code, err, output.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(after) != sha256.Sum256(fixture) {
		t.Fatalf("disk image changed during inspection: err=%v", err)
	}
	for _, expected := range []string{`"status": "md-v0.90-superblock-candidate"`, `"partition_number": 1`, `"metadata_version": "0.90"`, `"superblock_checksum_status": "valid"`, `"wd_compatibility": "unqualified"`, `"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	for _, secret := range []string{filepath.ToSlash(path), "PRIVATE_ARRAY_ID", "/dev/sda"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}
	output.Reset()
	code, err = run([]string{"inspect-md-v0.90-partition", path, "2"}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"status": "unsupported"`) {
		t.Fatalf("missing GPT partition: code=%d err=%v output=%s", code, err, output.String())
	}
}

func TestInspectStorageImageAggregatesReadOnlyPartitionObservations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "synthetic-storage-disk.img")
	fixture := syntheticGPTImageWithMDV090()
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-storage-image", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("valid synthetic storage image: code=%d err=%v output=%s", code, err, output.String())
	}
	after, err := os.ReadFile(path)
	if err != nil || sha256.Sum256(after) != sha256.Sum256(fixture) {
		t.Fatalf("disk image changed during inspection: err=%v", err)
	}
	for _, expected := range []string{`"gpt_status": "valid-gpt"`, `"partition_observations"`, `"partition_number": 1`, `"status": "md-v0.90-superblock-candidate"`, `"status": "not-ext-superblock"`, `"status": "no-md-v1.2-superblock"`, `"wd_compatibility": "unqualified"`, `"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	for _, secret := range []string{filepath.ToSlash(path), "synthetic-partition", "PRIVATE_ARRAY_ID", "/dev/sda"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}

	badPath := filepath.Join(t.TempDir(), "not-gpt.img")
	if err := os.WriteFile(badPath, []byte("not a GPT disk image"), 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	code, err = run([]string{"inspect-storage-image", badPath}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"partition_observations": []`) {
		t.Fatalf("invalid GPT report: code=%d err=%v output=%s", code, err, output.String())
	}
}

func TestInspectStorageImageSetDetectsClonesWithoutAuthorizingMigration(t *testing.T) {
	first := syntheticGPTImageForMDV12Member(0, 0, 41)
	second := syntheticGPTImageForMDV12Member(1, 1, 41)
	paths := []string{
		filepath.Join(t.TempDir(), "private-whole-disk-one.img"),
		filepath.Join(t.TempDir(), "private-whole-disk-two.img"),
	}
	fixtures := [][]byte{first, second}
	for index, path := range paths {
		if err := os.WriteFile(path, fixtures[index], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-storage-image-set", paths[0], paths[1]}, &output)
	if err != nil || code != 2 {
		t.Fatalf("cloned synthetic storage image set: code=%d err=%v output=%s", code, err, output.String())
	}
	var report struct {
		Format              string `json:"format"`
		Status              string `json:"status"`
		WDCompatibility     string `json:"wd_compatibility"`
		MigrationAuthorized bool   `json:"migration_authorized"`
		MutationsPerformed  bool   `json:"mutations_performed"`
		AssemblyPerformed   bool   `json:"assembly_performed"`
		MountPerformed      bool   `json:"mount_performed"`
		IdentityScan        struct {
			Complete                      bool `json:"complete"`
			DuplicateDiskGUIDGroups       int  `json:"duplicate_disk_guid_groups"`
			DuplicatePARTUUIDGroups       int  `json:"duplicate_partuuid_groups"`
			DuplicateFilesystemUUIDGroups int  `json:"duplicate_filesystem_uuid_groups"`
		} `json:"identity_scan"`
		MDV12Comparison struct {
			Arrays []struct {
				Status string `json:"status"`
			} `json:"arrays"`
		} `json:"md_v1_2_comparison"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON report: %v: %s", err, output.String())
	}
	if report.Format != "phantowd-read-only-storage-image-set-observation" || report.Status != "ambiguous" ||
		report.WDCompatibility != "unqualified" || report.MigrationAuthorized || report.MutationsPerformed ||
		report.AssemblyPerformed || report.MountPerformed || !report.IdentityScan.Complete ||
		report.IdentityScan.DuplicateDiskGUIDGroups != 1 || report.IdentityScan.DuplicatePARTUUIDGroups != 1 ||
		report.IdentityScan.DuplicateFilesystemUUIDGroups != 1 || len(report.MDV12Comparison.Arrays) != 1 ||
		report.MDV12Comparison.Arrays[0].Status != "metadata-consistent" {
		t.Fatalf("clone set was not completely diagnosed or remained actionable: %+v", report)
	}
	for _, secret := range []string{filepath.ToSlash(paths[0]), filepath.ToSlash(paths[1]), "PRIVATE_ARRAY_ID", "synthetic-partition", "/dev/sda"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("image-set report leaked %q: %s", secret, output.String())
		}
	}
	for index, path := range paths {
		after, err := os.ReadFile(path)
		if err != nil || sha256.Sum256(after) != sha256.Sum256(fixtures[index]) {
			t.Fatalf("image %d changed during assessment: err=%v", index+1, err)
		}
	}
}

func TestInspectStorageImageSetWithholdsCrossImageIdentityOnIncompleteGPT(t *testing.T) {
	validPath := filepath.Join(t.TempDir(), "valid-disk.img")
	unsupportedPath := filepath.Join(t.TempDir(), "unsupported-disk.img")
	damagedPath := filepath.Join(t.TempDir(), "damaged-disk.img")
	if err := os.WriteFile(validPath, syntheticGPTImageForMDV12Member(0, 0, 41), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(unsupportedPath, []byte("not a supported GPT image"), 0o600); err != nil {
		t.Fatal(err)
	}
	damaged := syntheticGPTImageForMDV12Member(1, 1, 41)
	damaged[len(damaged)-512+16] ^= 1
	if err := os.WriteFile(damagedPath, damaged, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		path string
		want string
	}{{"unsupported", unsupportedPath, "unsupported"}, {"damaged", damagedPath, "damaged"}} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			code, err := run([]string{"inspect-storage-image-set", validPath, test.path}, &output)
			if err != nil || code != 2 {
				t.Fatalf("incomplete GPT image set: code=%d err=%v output=%s", code, err, output.String())
			}
			var report map[string]json.RawMessage
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatalf("invalid JSON report: %v: %s", err, output.String())
			}
			var status string
			if err := json.Unmarshal(report["status"], &status); err != nil || status != test.want {
				t.Fatalf("status=%q err=%v output=%s", status, err, output.String())
			}
			for _, field := range []string{"identity_scan", "md_v1_2_comparison", "md_v0_90_comparison"} {
				if _, ok := report[field]; ok {
					t.Fatalf("partial cross-image result %q was exposed: %s", field, output.String())
				}
			}
			for _, secret := range []string{filepath.ToSlash(validPath), filepath.ToSlash(test.path), "PRIVATE_ARRAY_ID"} {
				if strings.Contains(output.String(), secret) {
					t.Fatalf("incomplete report leaked %q: %s", secret, output.String())
				}
			}
		})
	}
}

func TestInspectStorageImageSetIncludesLegacyMD090Comparison(t *testing.T) {
	first := syntheticGPTImageWithMDV090()
	second := syntheticGPTImageWithMDV090()
	setSyntheticMDV090GPTDescriptor(first, 1, 1, 1, 1<<1)
	setSyntheticMDV090GPTMember(second, 1, 1, 42, 3, 1<<1)
	paths := []string{
		filepath.Join(t.TempDir(), "legacy-member-one.img"),
		filepath.Join(t.TempDir(), "legacy-member-two.img"),
	}
	for index, path := range paths {
		fixture := first
		if index == 1 {
			fixture = second
		}
		if err := os.WriteFile(path, fixture, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-storage-image-set", paths[0], paths[1]}, &output)
	if err != nil || code != 2 {
		t.Fatalf("legacy MD 0.90 image set: code=%d err=%v output=%s", code, err, output.String())
	}
	var report struct {
		MDV090Comparison struct {
			Arrays []struct {
				Status string `json:"status"`
			} `json:"arrays"`
		} `json:"md_v0_90_comparison"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if len(report.MDV090Comparison.Arrays) != 1 || report.MDV090Comparison.Arrays[0].Status != "metadata-consistent" {
		t.Fatalf("MD 0.90 cross-image comparison missing or inconsistent: %s", output.String())
	}
}

func TestInspectStorageImageSetDoesNotPromoteGenericObservationToCompatibility(t *testing.T) {
	fixture := syntheticGPTImageWithMDV090()
	clear(fixture[64*512 : 1984*512])
	path := filepath.Join(t.TempDir(), "metadata-only-disk.img")
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-storage-image-set", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("generic metadata observation: code=%d err=%v output=%s", code, err, output.String())
	}
	for _, expected := range []string{`"status": "metadata-observed"`, `"wd_compatibility": "unqualified"`,
		`"migration_authorized": false`, `"complete": true`, `"duplicate_disk_guid_groups": 0`,
		`"duplicate_partuuid_groups": 0`, `"duplicate_filesystem_uuid_groups": 0`,
		`"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in observation: %s", expected, output.String())
		}
	}
	if strings.Contains(output.String(), filepath.ToSlash(path)) {
		t.Fatalf("image path leaked from report: %s", output.String())
	}
}

func TestInspectStorageImageSetRequiresReviewForDirtyExtState(t *testing.T) {
	fixture := syntheticGPTImageWithMDV090()
	const partitionStartLBA = 64
	const partitionLastLBA = 1984
	const sectorSize = 512
	partitionBytes := (partitionLastLBA - partitionStartLBA + 1) * sectorSize
	md090Offset := partitionStartLBA*sectorSize + (partitionBytes &^ (64*1024 - 1)) - 64*1024
	clear(fixture[md090Offset : md090Offset+4096]) // Keep ext metadata, remove the synthetic MD 0.90 signature.
	extOffset := partitionStartLBA*sectorSize + 1024
	extSuperblock := fixture[extOffset : extOffset+1024]
	binary.LittleEndian.PutUint32(extSuperblock[0:4], 4)
	binary.LittleEndian.PutUint32(extSuperblock[4:8], 2)
	binary.LittleEndian.PutUint32(extSuperblock[12:16], 1)
	binary.LittleEndian.PutUint32(extSuperblock[20:24], 1)
	binary.LittleEndian.PutUint32(extSuperblock[32:36], 2)
	binary.LittleEndian.PutUint32(extSuperblock[40:44], 4)
	binary.LittleEndian.PutUint16(extSuperblock[56:58], 0xef53)
	binary.LittleEndian.PutUint32(extSuperblock[76:80], 1)
	binary.LittleEndian.PutUint32(extSuperblock[92:96], 4)
	binary.LittleEndian.PutUint16(extSuperblock[58:60], 0)            // Not marked clean.
	binary.LittleEndian.PutUint32(extSuperblock[96:100], 0x40|0x0004) // Dynamic revision plus journal recovery.
	copy(extSuperblock[104:120], []byte("SYNTHETIC-EXT-ID"))
	path := filepath.Join(t.TempDir(), "dirty-ext-disk.img")
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-storage-image-set", path}, &output)
	if err != nil || code != 2 {
		t.Fatalf("dirty ext image set: code=%d err=%v output=%s", code, err, output.String())
	}
	var report struct {
		Status string `json:"status"`
		Inputs []struct {
			PartitionObservations []struct {
				ExtCleanUnmount       bool `json:"ext_clean_unmount_flag"`
				ExtNeedsJournalRepair bool `json:"ext_needs_journal_recovery"`
			} `json:"partition_observations"`
		} `json:"inputs"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("invalid dirty ext report: %v: %s", err, output.String())
	}
	if report.Status != "incomplete" || len(report.Inputs) != 1 || len(report.Inputs[0].PartitionObservations) != 1 ||
		report.Inputs[0].PartitionObservations[0].ExtCleanUnmount || !report.Inputs[0].PartitionObservations[0].ExtNeedsJournalRepair {
		t.Fatalf("dirty ext state was not held for review: %+v", report)
	}
}

func TestInspectStorageImageSetRequiresReviewForExtOrphansAndUnknownState(t *testing.T) {
	for _, test := range []struct {
		name       string
		state      uint16
		lastOrphan uint32
		roCompat   uint32
		wantCode   int
	}{
		{name: "clean control", state: 1, wantCode: 0},
		{name: "orphan recovery state", state: 1 | 4, wantCode: 2},
		{name: "legacy orphan list", state: 1, lastOrphan: 11, wantCode: 2},
		{name: "orphan file may contain entries", state: 1, roCompat: 0x10000, wantCode: 2},
		{name: "unknown state", state: 1 | 0x8000, wantCode: 2},
		{name: "errors plus clean bit", state: 1 | 2, wantCode: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			fixture := syntheticGPTImageWithMDV090()
			clear(fixture[64*512 : 1985*512])
			sb := fixture[64*512+1024 : 64*512+2048]
			binary.LittleEndian.PutUint32(sb[0:4], 32)
			binary.LittleEndian.PutUint32(sb[4:8], 32)
			binary.LittleEndian.PutUint32(sb[12:16], 8)
			binary.LittleEndian.PutUint32(sb[20:24], 1)
			binary.LittleEndian.PutUint32(sb[32:36], 32)
			binary.LittleEndian.PutUint32(sb[40:44], 32)
			binary.LittleEndian.PutUint16(sb[56:58], 0xef53)
			binary.LittleEndian.PutUint16(sb[58:60], test.state)
			binary.LittleEndian.PutUint32(sb[76:80], 1)
			binary.LittleEndian.PutUint32(sb[92:96], 4)
			binary.LittleEndian.PutUint32(sb[100:104], test.roCompat)
			binary.LittleEndian.PutUint32(sb[0xe8:0xec], test.lastOrphan)
			copy(sb[104:120], []byte("SYNTHETIC-EXT-ID"))
			path := filepath.Join(t.TempDir(), "private-ext-fixture.img")
			if err := os.WriteFile(path, fixture, 0600); err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			code, err := run([]string{"inspect-storage-image-set", path}, &output)
			var report storageImageSetAssessment
			if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if err != nil || code != test.wantCode {
				t.Fatalf("code=%d want=%d err=%v status=%s", code, test.wantCode, err, report.Status)
			}
			if report.MigrationAuthorized || report.BlockDeviceOpened || report.MutationsPerformed ||
				report.AssemblyPerformed || report.MountPerformed || report.WDCompatibility != "unqualified" {
				t.Fatal("offline observation acquired authority")
			}
			if test.wantCode == 2 && report.Status != "incomplete" {
				t.Fatal("recovery or unknown state not held for review", report.Status)
			}
			if report.SchemaVersion != 6 || len(report.Inputs) != 1 || len(report.Inputs[0].PartitionObservations) != 1 {
				t.Fatal("missing versioned complete partition summary")
			}
			partition := report.Inputs[0].PartitionObservations[0]
			wantOrphan := test.state&4 != 0 || test.lastOrphan != 0 || test.roCompat&0x10000 != 0
			if partition.ExtNeedsOrphanRecovery != wantOrphan || partition.ExtNeedsJournalRepair ||
				!strings.Contains(output.String(), `"ext_needs_orphan_recovery":`) {
				t.Fatal("orphan indicator missing or conflated with journal recovery")
			}
			if partition.ExtCleanUnmount != (test.state&1 != 0) || partition.ExtFilesystemState == "" ||
				(test.state&0x8000 != 0 && partition.ExtFilesystemState != "unknown-state-flags") ||
				(test.state&2 != 0 && partition.ExtFilesystemState != "errors-recorded") {
				t.Fatal("raw clean bit concealed other state indicators")
			}
			if strings.Contains(output.String(), path) || strings.Contains(output.String(), "SYNTHETIC-EXT-ID") {
				t.Fatal("private input leaked")
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(after, fixture) {
				t.Fatal("inspection changed its source", err)
			}
		})
	}
}

func TestInspectMDV090ImageSetIsReadOnlyGenericAndRedactsPaths(t *testing.T) {
	first := syntheticGPTImageWithMDV090()
	second := syntheticGPTImageWithMDV090()
	setSyntheticMDV090GPTDescriptor(first, 1, 1, 1, 1<<1)
	setSyntheticMDV090GPTMember(second, 1, 1, 42, 3, 1<<1)
	paths := []string{
		filepath.Join(t.TempDir(), "private-disk-one.img"),
		filepath.Join(t.TempDir(), "private-disk-two.img"),
	}
	fixtures := [][]byte{first, second}
	for index, path := range paths {
		if err := os.WriteFile(path, fixtures[index], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v0.90-image-set", paths[0], paths[1]}, &output)
	if err != nil || code != 0 {
		t.Fatalf("complete synthetic MD 0.90 image set: code=%d err=%v output=%s", code, err, output.String())
	}
	var report struct {
		Format             string `json:"format"`
		SchemaVersion      int    `json:"schema_version"`
		WDCompatibility    string `json:"wd_compatibility"`
		AssemblyPerformed  bool   `json:"assembly_performed"`
		MountPerformed     bool   `json:"mount_performed"`
		MutationsPerformed bool   `json:"mutations_performed"`
		Comparison         struct {
			SchemaVersion int `json:"schema_version"`
			Arrays        []struct {
				Status                       string   `json:"status"`
				ObservedNRDisks              []uint32 `json:"observed_nr_disks"`
				DescriptorTableStatus        string   `json:"descriptor_table_status"`
				DescriptorTableMismatchSlots []int    `json:"descriptor_table_mismatch_indices"`
				Members                      []struct {
					MemberState      uint32   `json:"member_state"`
					MemberStateFlags []string `json:"member_state_flags"`
					DiskDescriptors  []struct {
						DescriptorIndex      int      `json:"descriptor_index"`
						HasNonzeroCoreFields bool     `json:"has_nonzero_core_fields"`
						MemberNumber         uint32   `json:"member_number"`
						State                uint32   `json:"state"`
						StateFlags           []string `json:"state_flags"`
					} `json:"disk_descriptors"`
				} `json:"members"`
			} `json:"arrays"`
		} `json:"md_v0_90_comparison"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatalf("decode output: %v: %s", err, output.String())
	}
	if report.Format != "phantowd-md-v0.90-image-set-inspection" || report.SchemaVersion != 1 || report.WDCompatibility != "unqualified" ||
		report.AssemblyPerformed || report.MountPerformed || report.MutationsPerformed || len(report.Comparison.Arrays) != 1 ||
		report.Comparison.SchemaVersion != 4 ||
		report.Comparison.Arrays[0].Status != "metadata-consistent" ||
		report.Comparison.Arrays[0].DescriptorTableStatus != "consistent" ||
		len(report.Comparison.Arrays[0].DescriptorTableMismatchSlots) != 0 ||
		len(report.Comparison.Arrays[0].Members) != 2 ||
		report.Comparison.Arrays[0].Members[0].MemberState != 1<<1|1<<2 ||
		strings.Join(report.Comparison.Arrays[0].Members[0].MemberStateFlags, ",") != "active,sync" ||
		report.Comparison.Arrays[0].Members[1].MemberState != 1<<1 ||
		strings.Join(report.Comparison.Arrays[0].Members[1].MemberStateFlags, ",") != "active" ||
		len(report.Comparison.Arrays[0].Members[0].DiskDescriptors) != 27 ||
		!report.Comparison.Arrays[0].Members[0].DiskDescriptors[0].HasNonzeroCoreFields ||
		report.Comparison.Arrays[0].Members[0].DiskDescriptors[0].State != 1<<1|1<<2 ||
		!report.Comparison.Arrays[0].Members[1].DiskDescriptors[1].HasNonzeroCoreFields ||
		report.Comparison.Arrays[0].Members[1].DiskDescriptors[1].State != 1<<1 ||
		len(report.Comparison.Arrays[0].ObservedNRDisks) != 2 ||
		report.Comparison.Arrays[0].ObservedNRDisks[0] != 2 ||
		report.Comparison.Arrays[0].ObservedNRDisks[1] != 3 {
		t.Fatalf("unexpected generic image-set report: %+v; raw=%s", report, output.String())
	}
	for index, path := range paths {
		after, err := os.ReadFile(path)
		if err != nil || sha256.Sum256(after) != sha256.Sum256(fixtures[index]) {
			t.Fatalf("input image changed during inspection: path=%s err=%v", path, err)
		}
		if strings.Contains(output.String(), filepath.ToSlash(path)) || strings.Contains(output.String(), path) {
			t.Fatalf("report leaked input path %q: %s", path, output.String())
		}
	}
	for _, secret := range []string{"PRIVATE_ARRAY_ID", "PRIVATE_MD_SET_NAME", "/dev/sda"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}
	divergentPath := filepath.Join(t.TempDir(), "divergent-disk.img")
	divergent := syntheticGPTImageWithMDV090()
	setSyntheticMDV090GPTMember(divergent, 1, 1, 41, 2, 1<<1|1<<2)
	setSyntheticMDV090GPTDescriptor(divergent, 1, 1, 1, 1<<1)
	if err := os.WriteFile(divergentPath, divergent, 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	code, err = run([]string{"inspect-md-v0.90-image-set", paths[0], divergentPath}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"status": "divergent-events"`) {
		t.Fatalf("divergent synthetic image set: code=%d err=%v output=%s", code, err, output.String())
	}
	if code, err = run([]string{"inspect-md-v0.90-image-set"}, &bytes.Buffer{}); code != 1 || err == nil {
		t.Fatalf("missing image paths: code=%d err=%v", code, err)
	}
}

func TestInspectMDV12ImageSetComparesComponentsWithoutWriting(t *testing.T) {
	directory := t.TempDir()
	firstPath := filepath.Join(directory, "first-private-disk.img")
	secondPath := filepath.Join(directory, "second-private-disk.img")
	first := syntheticGPTImageForMDV12Member(0, 0, 41)
	second := syntheticGPTImageForMDV12Member(1, 1, 41)
	for path, image := range map[string][]byte{firstPath: first, secondPath: second} {
		if err := os.WriteFile(path, image, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var output bytes.Buffer
	code, err := run([]string{"inspect-md-v1.2-image-set", firstPath, secondPath}, &output)
	if err != nil || code != 0 {
		t.Fatalf("consistent synthetic image set: code=%d err=%v output=%s", code, err, output.String())
	}
	for _, expected := range []string{`"status": "metadata-consistent"`, `"raid_disks": 2`, `"observed_active_roles": 2`, `"wd_compatibility": "unqualified"`, `"block_device_opened": false`, `"mutations_performed": false`, `"assembly_performed": false`, `"mount_performed": false`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in report: %s", expected, output.String())
		}
	}
	for _, secret := range []string{filepath.ToSlash(firstPath), filepath.ToSlash(secondPath), "MD_PRIVATE_ARRAY_ID", "PRIVATE_MD_SET_NAME", "SECOND-MEMBER-ID"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("report leaked %q: %s", secret, output.String())
		}
	}
	for path, original := range map[string][]byte{firstPath: first, secondPath: second} {
		after, err := os.ReadFile(path)
		if err != nil || sha256.Sum256(after) != sha256.Sum256(original) {
			t.Fatalf("image %s changed during inspection: err=%v", path, err)
		}
	}

	output.Reset()
	stale := syntheticGPTImageForMDV12Member(1, 1, 42)
	if err := os.WriteFile(secondPath, stale, 0o600); err != nil {
		t.Fatal(err)
	}
	code, err = run([]string{"inspect-md-v1.2-image-set", firstPath, secondPath}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"status": "divergent-events"`) {
		t.Fatalf("divergent event counters: code=%d err=%v output=%s", code, err, output.String())
	}

	output.Reset()
	missingPath := filepath.Join(directory, "valid-disk-without-md.img")
	missing := syntheticGPTImageForCommand()
	clear(missing[3*512+4096 : 3*512+4096+260])
	if err := os.WriteFile(missingPath, missing, 0o600); err != nil {
		t.Fatal(err)
	}
	code, err = run([]string{"inspect-md-v1.2-image-set", firstPath, missingPath}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"status": "incomplete"`) {
		t.Fatalf("incomplete image set: code=%d err=%v output=%s", code, err, output.String())
	}
}

func TestInspectMDV12ImageSetRejectsInvalidUsageAndNonGPTImages(t *testing.T) {
	var output bytes.Buffer
	if code, err := run([]string{"inspect-md-v1.2-image-set"}, &output); code != 1 || err == nil {
		t.Fatalf("accepted empty image set: code=%d err=%v", code, err)
	}
	if code, err := run([]string{"inspect-md-v1.2-image-set", "one", "two", "three", "four", "five"}, &output); code != 1 || err == nil {
		t.Fatalf("accepted too many images: code=%d err=%v", code, err)
	}
	validPath := filepath.Join(t.TempDir(), "valid.img")
	invalidPath := filepath.Join(t.TempDir(), "invalid.img")
	if err := os.WriteFile(validPath, syntheticGPTImageForCommand(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invalidPath, []byte("not a GPT image"), 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	if code, err := run([]string{"inspect-md-v1.2-image-set", validPath, invalidPath}, &output); err != nil || code != 2 ||
		!strings.Contains(output.String(), `"gpt_status": "unsupported"`) {
		t.Fatalf("invalid GPT image was not reported conservatively: code=%d err=%v output=%s", code, err, output.String())
	}
}

func TestPlanStorageInventoryCommandIsRedactedAndDryRunOnly(t *testing.T) {
	fixture := `{"format":"phantowd-storage-assessment","schema_version":1,"legacy_volume_metadata_state":"not_collected","inventory":{"format":"phantowd-storage-inventory","schema_version":1,"disks":[{"id":"disk-a","wwn":"fixture-wwn-001","serial":"fixture-serial-001","bay":1,"device":"/dev/sda"}],"partitions":[{"id":"partition-a","disk_id":"disk-a","number":2,"partuuid":"fixture-partuuid-001"}],"volumes":[{"id":"volume-a","logical_volume_number":1,"filesystem_uuid":"fixture-fs-uuid-001","filesystem_type":"ext4","md_uuid":"fixture-md-uuid-001","member_partition_ids":["partition-a"]}]}}`
	path := filepath.Join(t.TempDir(), "assessment.json")
	if err := os.WriteFile(path, []byte(fixture), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	code, err := run([]string{"plan-storage-inventory", path}, &output)
	if err != nil || code != 0 {
		t.Fatalf("candidate assessment: code=%d err=%v", code, err)
	}
	for _, expected := range []string{`"classification": "candidate"`, `"compatibility_qualified": false`, `"can_execute": false`, `"mode": "dry-run"`, `"operations": []`} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q in assessment: %s", expected, output.String())
		}
	}
	for _, secret := range []string{"fixture-wwn-001", "fixture-serial-001", "fixture-partuuid-001", "fixture-fs-uuid-001", "fixture-md-uuid-001", "/dev/sda"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("assessment leaked %q: %s", secret, output.String())
		}
	}

	damaged := strings.Replace(fixture, `"legacy_volume_metadata_state":"not_collected"`, `"legacy_volume_metadata_state":"absent"`, 1)
	if err := os.WriteFile(path, []byte(damaged), 0o600); err != nil {
		t.Fatal(err)
	}
	output.Reset()
	code, err = run([]string{"plan-storage-inventory", path}, &output)
	if err != nil || code != 2 || !strings.Contains(output.String(), `"classification": "damaged"`) {
		t.Fatalf("damaged assessment: code=%d err=%v output=%s", code, err, output.String())
	}
}

func TestRejectsNonRegularInput(t *testing.T) {
	if _, _, err := openRegular(t.TempDir()); err == nil {
		t.Fatal("directory input was accepted")
	}
}

func TestInvalidCommand(t *testing.T) {
	if code, err := run([]string{"write-flash"}, &bytes.Buffer{}); code == 0 || err == nil {
		t.Fatal("unknown mutation command was accepted")
	}
}

func syntheticGPTImageForCommand() []byte {
	const sector = 512
	const sectors = 64
	const entrySize = 128
	image := make([]byte, sector*sectors)
	image[510], image[511] = 0x55, 0xaa
	image[446+4] = 0xee
	binary.LittleEndian.PutUint32(image[446+8:], 1)
	binary.LittleEndian.PutUint32(image[446+12:], sectors-1)

	primaryEntries := image[2*sector : 2*sector+entrySize]
	copy(primaryEntries[:16], []byte{0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4})
	copy(primaryEntries[16:32], []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	binary.LittleEndian.PutUint64(primaryEntries[32:40], 3)
	binary.LittleEndian.PutUint64(primaryEntries[40:48], 60)
	backupEntries := image[62*sector : 62*sector+entrySize]
	copy(backupEntries, primaryEntries)
	entriesCRC := crc32.ChecksumIEEE(primaryEntries)
	putGPTHeaderForCommand(image[sector:2*sector], 1, sectors-1, 2, entriesCRC)
	putGPTHeaderForCommand(image[63*sector:], sectors-1, 1, 62, entriesCRC)
	putExtSuperblockForCommand(image)
	putMDV12SuperblockForCommand(image)
	return image
}

func syntheticMDV090ComponentForCommand() []byte {
	image := make([]byte, 1024*1024)
	superblockOffset := len(image) - 64*1024
	sb := image[superblockOffset : superblockOffset+4096]
	binary.LittleEndian.PutUint32(sb[0:4], 0xa92b4efc)
	binary.LittleEndian.PutUint32(sb[4:8], 0)
	binary.LittleEndian.PutUint32(sb[8:12], 90)
	copy(sb[20:24], []byte("PRIV"))
	binary.LittleEndian.PutUint32(sb[28:32], 1)
	binary.LittleEndian.PutUint32(sb[36:40], 2)
	binary.LittleEndian.PutUint32(sb[40:44], 2)
	copy(sb[52:56], []byte("ATE_"))
	copy(sb[56:60], []byte("ARRA"))
	copy(sb[60:64], []byte("Y_ID"))
	binary.LittleEndian.PutUint32(sb[156:160], 42)
	binary.LittleEndian.PutUint32(sb[992*4:992*4+4], 0)
	binary.LittleEndian.PutUint32(sb[992*4+12:992*4+16], 0)
	binary.LittleEndian.PutUint32(sb[992*4+16:992*4+20], 1<<1|1<<2)
	binary.LittleEndian.PutUint32(sb[128*4+16:128*4+20], 1<<1|1<<2)
	var sum uint64
	for offset := 0; offset+4 <= len(sb); offset += 4 {
		if offset != 152 {
			sum += uint64(binary.LittleEndian.Uint32(sb[offset : offset+4]))
		}
	}
	binary.LittleEndian.PutUint32(sb[152:156], uint32(sum)+uint32(sum>>32))
	return image
}

func syntheticGPTImageWithMDV090() []byte {
	const sector = 512
	const sectors = 2048
	const entrySize = 128
	image := make([]byte, sector*sectors)
	image[510], image[511] = 0x55, 0xaa
	image[446+4] = 0xee
	binary.LittleEndian.PutUint32(image[446+8:], 1)
	binary.LittleEndian.PutUint32(image[446+12:], sectors-1)

	const firstLBA = 64
	const lastLBA = sectors - 64
	primaryEntries := image[2*sector : 2*sector+entrySize]
	copy(primaryEntries[:16], []byte{0x0f, 0x88, 0x9d, 0xa1, 0xfc, 0x05, 0x3b, 0x4d, 0xa0, 0x06, 0x74, 0x3f, 0x0f, 0x84, 0x91, 0x1e})
	copy(primaryEntries[16:32], []byte("synthetic-partition"))
	binary.LittleEndian.PutUint64(primaryEntries[32:40], firstLBA)
	binary.LittleEndian.PutUint64(primaryEntries[40:48], lastLBA)
	backupEntriesLBA := uint64(sectors - 2)
	backupEntries := image[int(backupEntriesLBA)*sector : int(backupEntriesLBA)*sector+entrySize]
	copy(backupEntries, primaryEntries)
	entriesCRC := crc32.ChecksumIEEE(primaryEntries)
	putGPTHeaderForCommandWithBounds(image[sector:2*sector], 1, sectors-1, 2, entriesCRC, 3, sectors-3)
	putGPTHeaderForCommandWithBounds(image[(sectors-1)*sector:], sectors-1, 1, backupEntriesLBA, entriesCRC, 3, sectors-3)

	component := syntheticMDV090ComponentForCommand()
	componentSuperblock := component[len(component)-64*1024 : len(component)-64*1024+4096]
	partitionBytes := (lastLBA - firstLBA + 1) * sector
	partitionSuperblockOffset := int(partitionBytes&^(64*1024-1)) - 64*1024
	partitionStart := int(firstLBA) * sector
	copy(image[partitionStart+partitionSuperblockOffset:partitionStart+partitionSuperblockOffset+4096], componentSuperblock)
	return image
}

func setSyntheticMDV090GPTMember(image []byte, memberNumber, role uint32, events uint64, declaredDevices, memberState uint32) {
	const sector = 512
	const firstLBA = 64
	const lastLBA = 2048 - 64
	partitionBytes := (lastLBA - firstLBA + 1) * sector
	superblockOffset := int(partitionBytes&^(64*1024-1)) - 64*1024
	superblockStart := firstLBA*sector + superblockOffset
	superblock := image[superblockStart : superblockStart+4096]
	binary.LittleEndian.PutUint32(superblock[36:40], declaredDevices)
	binary.LittleEndian.PutUint32(superblock[156:160], uint32(events))
	binary.LittleEndian.PutUint32(superblock[160:164], uint32(events>>32))
	binary.LittleEndian.PutUint32(superblock[992*4:992*4+4], memberNumber)
	binary.LittleEndian.PutUint32(superblock[992*4+12:992*4+16], role)
	binary.LittleEndian.PutUint32(superblock[992*4+16:992*4+20], memberState)
	descriptor := 128*4 + int(memberNumber)*32*4
	binary.LittleEndian.PutUint32(superblock[descriptor:descriptor+4], memberNumber)
	binary.LittleEndian.PutUint32(superblock[descriptor+4:descriptor+8], 8)
	binary.LittleEndian.PutUint32(superblock[descriptor+8:descriptor+12], memberNumber+1)
	binary.LittleEndian.PutUint32(superblock[descriptor+12:descriptor+16], role)
	binary.LittleEndian.PutUint32(superblock[descriptor+16:descriptor+20], memberState)
	binary.LittleEndian.PutUint32(superblock[152:156], 0)
	var sum uint64
	for offset := 0; offset+4 <= len(superblock); offset += 4 {
		if offset != 152 {
			sum += uint64(binary.LittleEndian.Uint32(superblock[offset : offset+4]))
		}
	}
	binary.LittleEndian.PutUint32(superblock[152:156], uint32(sum)+uint32(sum>>32))
}

func setSyntheticMDV090GPTDescriptor(image []byte, descriptorIndex, memberNumber, role uint32, state uint32) {
	const sector = 512
	const firstLBA = 64
	const lastLBA = 2048 - 64
	partitionBytes := (lastLBA - firstLBA + 1) * sector
	superblockOffset := int(partitionBytes&^(64*1024-1)) - 64*1024
	superblockStart := firstLBA*sector + superblockOffset
	superblock := image[superblockStart : superblockStart+4096]
	descriptor := 128*4 + int(descriptorIndex)*32*4
	binary.LittleEndian.PutUint32(superblock[descriptor:descriptor+4], memberNumber)
	binary.LittleEndian.PutUint32(superblock[descriptor+4:descriptor+8], 8)
	binary.LittleEndian.PutUint32(superblock[descriptor+8:descriptor+12], memberNumber+1)
	binary.LittleEndian.PutUint32(superblock[descriptor+12:descriptor+16], role)
	binary.LittleEndian.PutUint32(superblock[descriptor+16:descriptor+20], state)
	binary.LittleEndian.PutUint32(superblock[152:156], 0)
	var sum uint64
	for offset := 0; offset+4 <= len(superblock); offset += 4 {
		if offset != 152 {
			sum += uint64(binary.LittleEndian.Uint32(superblock[offset : offset+4]))
		}
	}
	binary.LittleEndian.PutUint32(superblock[152:156], uint32(sum)+uint32(sum>>32))
}

func putMDV12SuperblockForCommand(image []byte) {
	const partitionStartLBA = 3
	start := partitionStartLBA*512 + 4096
	superblock := image[start : start+260]
	binary.LittleEndian.PutUint32(superblock[0:4], 0xa92b4efc)
	binary.LittleEndian.PutUint32(superblock[4:8], 1)
	copy(superblock[16:32], []byte("MD_PRIVATE_ARRAY_ID"))
	copy(superblock[32:64], []byte("PRIVATE_MD_SET_NAME"))
	binary.LittleEndian.PutUint32(superblock[72:76], 1)
	binary.LittleEndian.PutUint64(superblock[80:88], 32)
	binary.LittleEndian.PutUint32(superblock[92:96], 2)
	binary.LittleEndian.PutUint64(superblock[128:136], 16)
	binary.LittleEndian.PutUint64(superblock[136:144], 32)
	binary.LittleEndian.PutUint64(superblock[144:152], 8)
	copy(superblock[168:184], []byte("FIRST-MEMBER-ID"))
	binary.LittleEndian.PutUint64(superblock[200:208], 5)
	binary.LittleEndian.PutUint32(superblock[220:224], 2)
	binary.LittleEndian.PutUint16(superblock[256:258], 0)
	binary.LittleEndian.PutUint16(superblock[258:260], 1)
	sealMDV12SuperblockForCommand(superblock)
}

func syntheticGPTImageForMDV12Member(memberNumber uint32, role uint16, events uint64) []byte {
	image := syntheticGPTImageForCommand()
	const superblockOffset = 3*512 + 4096
	superblock := image[superblockOffset : superblockOffset+260]
	binary.LittleEndian.PutUint32(superblock[160:164], memberNumber)
	binary.LittleEndian.PutUint16(superblock[256+memberNumber*2:258+memberNumber*2], role)
	if memberNumber == 1 {
		copy(superblock[168:184], []byte("SECOND-MEMBER-ID"))
	}
	binary.LittleEndian.PutUint64(superblock[200:208], events)
	sealMDV12SuperblockForCommand(superblock)
	return image
}

func syntheticGPTImageForMDV10Member(memberNumber uint32, role uint16, events uint64) []byte {
	image := syntheticGPTImageForCommand()
	const sector = 512
	const firstLBA = 3
	const lastLBA = 60
	clear(image[firstLBA*sector+1024 : firstLBA*sector+2048])
	clear(image[firstLBA*sector+4096 : firstLBA*sector+4096+260])
	partitionSectors := uint64(lastLBA - firstLBA + 1)
	superSector := (partitionSectors - 16) &^ uint64(7)
	superblock := image[(uint64(firstLBA)+superSector)*sector:]
	metadataBytes := 256 + 3*2
	superblock = superblock[:metadataBytes]
	binary.LittleEndian.PutUint32(superblock[0:4], 0xa92b4efc)
	binary.LittleEndian.PutUint32(superblock[4:8], 1)
	copy(superblock[16:32], []byte("MD_V10_PRIVATE_ARRAY_ID"))
	copy(superblock[32:64], []byte("PRIVATE_MD_SET_NAME"))
	binary.LittleEndian.PutUint32(superblock[72:76], 1)
	binary.LittleEndian.PutUint64(superblock[80:88], superSector)
	binary.LittleEndian.PutUint32(superblock[92:96], 2)
	binary.LittleEndian.PutUint64(superblock[136:144], superSector)
	binary.LittleEndian.PutUint64(superblock[144:152], superSector)
	binary.LittleEndian.PutUint32(superblock[160:164], memberNumber)
	copy(superblock[168:184], []byte{byte(memberNumber + 1), 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	binary.LittleEndian.PutUint64(superblock[200:208], events)
	binary.LittleEndian.PutUint32(superblock[220:224], 3)
	binary.LittleEndian.PutUint16(superblock[256+memberNumber*2:258+memberNumber*2], role)
	binary.LittleEndian.PutUint16(superblock[260:262], 0xffff)
	binary.LittleEndian.PutUint32(superblock[216:220], 0)
	var sum uint64
	for offset := 0; offset+4 <= len(superblock); offset += 4 {
		sum += uint64(binary.LittleEndian.Uint32(superblock[offset : offset+4]))
	}
	if len(superblock)%4 == 2 {
		sum += uint64(binary.LittleEndian.Uint16(superblock[len(superblock)-2:]))
	}
	binary.LittleEndian.PutUint32(superblock[216:220], uint32(sum)+uint32(sum>>32))
	return image
}

func sealMDV12SuperblockForCommand(superblock []byte) {
	binary.LittleEndian.PutUint32(superblock[216:220], 0)
	var sum uint64
	for offset := 0; offset+4 <= len(superblock); offset += 4 {
		sum += uint64(binary.LittleEndian.Uint32(superblock[offset : offset+4]))
	}
	if len(superblock)%4 == 2 {
		sum += uint64(binary.LittleEndian.Uint16(superblock[len(superblock)-2:]))
	}
	binary.LittleEndian.PutUint32(superblock[216:220], uint32(sum)+uint32(sum>>32))
}

func putExtSuperblockForCommand(image []byte) {
	const sector = 512
	start := 3*sector + 1024
	superblock := image[start : start+1024]
	binary.LittleEndian.PutUint32(superblock[0:4], 4)
	binary.LittleEndian.PutUint32(superblock[4:8], 2)
	binary.LittleEndian.PutUint32(superblock[12:16], 1)
	binary.LittleEndian.PutUint32(superblock[20:24], 1)
	binary.LittleEndian.PutUint32(superblock[24:28], 0)
	binary.LittleEndian.PutUint32(superblock[32:36], 2)
	binary.LittleEndian.PutUint32(superblock[40:44], 4)
	binary.LittleEndian.PutUint16(superblock[56:58], 0xef53)
	binary.LittleEndian.PutUint16(superblock[58:60], 1)
	binary.LittleEndian.PutUint32(superblock[76:80], 1)
	binary.LittleEndian.PutUint32(superblock[92:96], 4)
	binary.LittleEndian.PutUint32(superblock[96:100], 0x40)
	copy(superblock[104:120], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(superblock[120:136], []byte("EXT4_PRIVATE_LABEL"))
}

func putGPTHeaderForCommand(header []byte, currentLBA, backupLBA, entriesLBA uint64, entriesCRC uint32) {
	putGPTHeaderForCommandWithBounds(header, currentLBA, backupLBA, entriesLBA, entriesCRC, 3, 61)
}

func putGPTHeaderForCommandWithBounds(header []byte, currentLBA, backupLBA, entriesLBA uint64, entriesCRC uint32, firstUsableLBA, lastUsableLBA uint64) {
	copy(header[:8], "EFI PART")
	binary.LittleEndian.PutUint32(header[8:12], 0x00010000)
	binary.LittleEndian.PutUint32(header[12:16], 92)
	binary.LittleEndian.PutUint64(header[24:32], currentLBA)
	binary.LittleEndian.PutUint64(header[32:40], backupLBA)
	binary.LittleEndian.PutUint64(header[40:48], firstUsableLBA)
	binary.LittleEndian.PutUint64(header[48:56], lastUsableLBA)
	copy(header[56:72], []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10})
	binary.LittleEndian.PutUint64(header[72:80], entriesLBA)
	binary.LittleEndian.PutUint32(header[80:84], 1)
	binary.LittleEndian.PutUint32(header[84:88], 128)
	binary.LittleEndian.PutUint32(header[88:92], entriesCRC)
	binary.LittleEndian.PutUint32(header[16:20], 0)
	binary.LittleEndian.PutUint32(header[16:20], crc32.ChecksumIEEE(header[:92]))
}
