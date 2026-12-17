// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRC0TLSIncompleteStageRetention(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned private fixture files, tested in a Linux user namespace")
	}
	const host = "nas.example"
	now := time.Now()
	currentBundle := rc0RecoveryTestBundle(t, host)
	currentFingerprint := reviewRC0TLSBundle(currentBundle, host, now).CertificateSHA256
	for _, fixture := range []struct {
		name          string
		current       string
		stage         []byte
		mode          os.FileMode
		stageStatus   string
		clearedStatus string
	}{
		{"empty-before-chmod", "absent", nil, 0000, "empty", "not-provisioned"},
		{"partial-replacement", currentFingerprint, []byte("partial certificate fixture"), 0600, "invalid-bundle", "current-valid"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			dir := t.TempDir()
			root := mustOpenRC0Fixture(t, dir)
			identity := filepath.Join(dir, rc0TLSIdentity)
			stage := filepath.Join(dir, rc0TLSStage)
			retained := filepath.Join(dir, rc0TLSRetainedStage)
			if fixture.current != "absent" {
				writeRC0RecoveryFixture(t, identity, currentBundle)
			}
			if err := retainIncompleteRC0TLS(root, host, fixture.current, now); err == nil {
				t.Fatal("missing staging and retention was accepted")
			}
			writeRC0RecoveryFixture(t, stage, currentBundle)
			if err := retainIncompleteRC0TLS(root, host, fixture.current, now); err == nil {
				t.Fatal("a valid staged identity was treated as incomplete")
			}
			if err := os.Remove(stage); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(stage, fixture.stage, fixture.mode); err != nil {
				t.Fatal(err)
			}
			report, before, err := inspectRC0TLS(root, host, now)
			if err != nil || report.Status != "review-required" || report.Staged.Status != fixture.stageStatus || report.RetainedStagePresent {
				t.Fatalf("incomplete stage was not reported: %+v, %v", report, err)
			}
			if err := retainIncompleteRC0TLS(root, host, strings.Repeat("a", 64), now); err == nil {
				t.Fatal("retention proceeded without the expected current identity")
			}
			if after, err := stampRC0TLSRoles(root); err != nil || after != before {
				t.Fatal("refusal changed the TLS roles")
			}
			if err := retainIncompleteRC0TLS(root, host, fixture.current, now); err != nil {
				t.Fatalf("confirmed incomplete stage was not retained: %v", err)
			}
			report, after, err := inspectRC0TLS(root, host, now)
			if err != nil || report.Status != fixture.clearedStatus || report.Staged.Status != "absent" || !report.RetainedStagePresent ||
				after[rc0TLSRetainedIndex].stat.Ino != before[rc0TLSStageIndex].stat.Ino ||
				after[rc0TLSRetainedIndex].stat.Mode != before[rc0TLSStageIndex].stat.Mode ||
				after[rc0TLSCurrentIndex] != before[rc0TLSCurrentIndex] {
				t.Fatalf("retained file or current identity verification failed: %+v, %v", report, err)
			}
			if err := retainIncompleteRC0TLS(root, host, fixture.current, now); err != nil {
				t.Fatalf("retry after the retaining rename was refused: %v", err)
			}
			writeRC0RecoveryFixture(t, stage, []byte("second partial stage"))
			secondStage, err := os.Stat(stage)
			if err != nil {
				t.Fatal(err)
			}
			if err := retainIncompleteRC0TLS(root, host, fixture.current, now); err != nil {
				t.Fatalf("the independent second stage could not be retained: %v", err)
			}
			second := retained + ".2"
			if info, err := os.Stat(second); err != nil || !os.SameFile(info, secondStage) {
				t.Fatal("the second retained file did not keep its original inode")
			}
			if content, err := os.ReadFile(second); err != nil || string(content) != "second partial stage" {
				t.Fatal("the second retained file did not keep its original bytes")
			}
			if len(fixture.stage) != 0 {
				if content, err := os.ReadFile(retained); err != nil || !bytes.Equal(content, fixture.stage) {
					t.Fatal("the first retained bytes were changed")
				}
			}
			if err := retainIncompleteRC0TLS(root, host, fixture.current, now); err != nil {
				t.Fatalf("retry of the second retaining rename was refused: %v", err)
			}
			if fixture.current == "absent" {
				if err := publishRC0TLS(root, currentBundle, false); err != nil {
					t.Fatalf("first provisioning failed after retention: %v", err)
				}
			}
			file, err := openRC0TLSIdentity(root)
			if err != nil {
				t.Fatalf("management could not open the independently approved identity: %v", err)
			}
			bundle, _, err := readPrivateStartupFile(file, 0, maxTLSIdentityBytes)
			file.Close()
			if err != nil || !bytes.Equal(bundle, currentBundle) {
				t.Fatal("management did not open the expected identity bytes")
			}
		})
	}
}

func TestRC0TLSRetentionRefusesUnconfirmedHistory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned private fixture files, tested in a Linux user namespace")
	}
	for name, prepare := range map[string]func(*testing.T, string){
		"gap": func(t *testing.T, dir string) {
			writeRC0RecoveryFixture(t, filepath.Join(dir, rc0TLSRetainedStage+".2"), []byte("later slot"))
		},
		"unsafe": func(t *testing.T, dir string) {
			if err := os.Symlink(rc0TLSStage, filepath.Join(dir, rc0TLSRetainedStage)); err != nil {
				t.Fatal(err)
			}
		},
		"full": func(t *testing.T, dir string) {
			for _, name := range rc0TLSRoleNames[rc0TLSRetainedIndex:] {
				writeRC0RecoveryFixture(t, filepath.Join(dir, name), []byte(name))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			root := mustOpenRC0Fixture(t, dir)
			writeRC0RecoveryFixture(t, filepath.Join(dir, rc0TLSStage), []byte("active partial TLS"))
			prepare(t, dir)
			before, err := stampRC0TLSRoles(root)
			if err != nil {
				t.Fatal(err)
			}
			if err := retainIncompleteRC0TLS(root, "nas.example", "absent", time.Now()); err == nil {
				t.Fatal("incomplete active stage was retained with unconfirmed history")
			}
			if after, err := stampRC0TLSRoles(root); err != nil || before != after {
				t.Fatal("refusal changed the active or retained stages")
			}
		})
	}
}
