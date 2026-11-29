// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/releaseverify"
)

func TestExpectedReleaseSourceBeforePayloadAccess(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.0")
	signed := strings.Repeat("1", 40)
	other := strings.Repeat("2", 40)
	for _, test := range []struct {
		name, pin, sourceStatus string
		exit                    int
	}{
		{"inspect-match", signed, "matched", 0},
		{"inspect-mismatch", other, "mismatch", 2},
		{"plan-match", signed, "matched", 3},
		{"plan-mismatch", other, "mismatch", 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			planMode := strings.HasPrefix(test.name, "plan")
			command := "inspect-release"
			if planMode {
				command = "plan-install"
			}
			args := append(fixture.args(command, fixture), "--expected-source-commit", test.pin)
			if planMode {
				args = append(args, "--installer-version", "v0.1.0", "--verify-staging")
			}
			matched := test.pin == signed
			if !matched {
				args[slices.Index(args, "--artifacts")+1] = filepath.Join(fixture.dir, "missing")
			}
			var output bytes.Buffer
			code, err := run(args, &output)
			if err != nil || code != test.exit {
				t.Fatalf("code=%d err=%v output=%s", code, err, output.String())
			}
			var report releaseverify.Report
			if planMode {
				var plan releaseverify.InstallationPreview
				if err := json.Unmarshal(output.Bytes(), &plan); err != nil || plan.StagingVerified == nil ||
					*plan.StagingVerified != matched || plan.InstallationAuthorized || len(plan.WriteOperations) != 0 {
					t.Fatalf("unexpected plan: %+v, %v", plan, err)
				}
				report = plan.Verification
			} else if err := json.Unmarshal(output.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if report.SourceCommit != signed || report.ExpectedSourceCommit != test.pin ||
				report.SourceCommitStatus != test.sourceStatus || report.ArtifactsChecked != matched ||
				report.Valid != matched || !report.SignatureValid || report.InstallationAuthorized {
				t.Fatalf("unexpected verification: %+v", report)
			}
		})
	}
}

func TestExpectedReleaseSourceRejectsMalformedOrRepeatedPin(t *testing.T) {
	fixture := makeSignedResearchFixture(t, "v0.1.0")
	full := strings.Repeat("1", 40)
	for _, flags := range [][]string{
		{"--expected-source-commit", ""},
		{"--expected-source-commit", full[:12]},
		{"--expected-source-commit", strings.Repeat("A", 40)},
		{"--expected-source-commit", full, "--expected-source-commit", full},
	} {
		args := append(fixture.args("inspect-release", fixture), flags...)
		args[slices.Index(args, "--manifest")+1] = filepath.Join(fixture.dir, "missing")
		var output bytes.Buffer
		code, err := run(args, &output)
		if code != 1 || err == nil || !strings.HasPrefix(err.Error(), "usage:") || output.Len() != 0 {
			t.Fatalf("malformed host pin reached manifest: exit=%d err=%v output=%s", code, err, output.String())
		}
	}
}
