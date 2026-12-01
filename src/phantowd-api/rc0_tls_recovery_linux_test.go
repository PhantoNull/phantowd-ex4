// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRC0TLSReviewRetainsFingerprintForExpiredPair(t *testing.T) {
	const host = "nas.example"
	bundle := rc0RecoveryTestBundle(t, host)
	now := time.Now()
	valid := reviewRC0TLSBundle(bundle, host, now)
	if valid.Status != "valid" || !validRC0SHA256(valid.CertificateSHA256) {
		t.Fatalf("valid identity was not recognized: %+v", valid)
	}
	for _, wrong := range []struct {
		host string
		now  time.Time
	}{{host, now.Add(48 * time.Hour)}, {"other.example", now}} {
		observed := reviewRC0TLSBundle(bundle, wrong.host, wrong.now)
		if observed.Status != "not-valid-for-origin" || observed.CertificateSHA256 != valid.CertificateSHA256 {
			t.Fatalf("paired certificate identity was lost in review: %+v", observed)
		}
	}
}

func TestRC0TLSRecoveryPublishesOnlyConfirmedCompleteStage(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned private fixture files, tested in a Linux user namespace")
	}
	const host = "nas.example"
	now := time.Now()
	oldBundle := rc0RecoveryTestBundle(t, "previous.example")
	newBundle := rc0RecoveryTestBundle(t, host)
	oldFingerprint := reviewRC0TLSBundle(oldBundle, "previous.example", now).CertificateSHA256
	newFingerprint := reviewRC0TLSBundle(newBundle, host, now).CertificateSHA256
	wrong := strings.Repeat("a", 64)
	for _, fixture := range []struct{ name, current string }{{"initial", "absent"}, {"replacement", oldFingerprint}} {
		t.Run(fixture.name, func(t *testing.T) {
			current := fixture.current
			dir := t.TempDir()
			root := mustOpenRC0Fixture(t, dir)
			identity := filepath.Join(dir, rc0TLSIdentity)
			stage := filepath.Join(dir, rc0TLSStage)
			if current != "absent" {
				writeRC0RecoveryFixture(t, identity, oldBundle)
			}
			writeRC0RecoveryFixture(t, stage, []byte("partial certificate fixture"))
			report, before, err := inspectRC0TLS(root, host, now)
			if err != nil || report.Status != "review-required" || report.Staged.Status != "invalid-bundle" ||
				report.Staged.CertificateSHA256 != "" {
				t.Fatalf("partial staging was not reported safely: %+v, %v", report, err)
			}
			if err := resumeRC0TLS(root, host, current, newFingerprint, now); err == nil {
				t.Fatal("an incomplete stage was promoted")
			}
			if after, err := stampRC0TLSRoles(root); err != nil || after != before {
				t.Fatal("partial evidence changed during review or refusal")
			}

			outside := filepath.Join(t.TempDir(), "approved.pem")
			writeRC0RecoveryFixture(t, outside, newBundle)
			if err := os.Remove(stage); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, stage); err != nil {
				t.Fatal(err)
			}
			report, before, err = inspectRC0TLS(root, host, now)
			if err != nil || report.Staged.Status != "unavailable" || report.Staged.CertificateSHA256 != "" {
				t.Fatalf("unsafe stage was observed as a usable identity: %+v, %v", report, err)
			}
			if err := resumeRC0TLS(root, host, current, newFingerprint, now); err == nil {
				t.Fatal("a symbolic link was promoted")
			}
			if err := retainIncompleteRC0TLS(root, host, current, now); err == nil {
				t.Fatal("a symbolic link was retained as incomplete staging")
			}
			if after, err := stampRC0TLSRoles(root); err != nil || after != before {
				t.Fatal("unsafe staging evidence changed during refusal")
			}
			if err := os.Remove(stage); err != nil {
				t.Fatal(err)
			}
			writeRC0RecoveryFixture(t, stage, newBundle)
			report, before, err = inspectRC0TLS(root, host, now)
			if err != nil || report.Status != "review-required" || report.Staged.Status != "valid" ||
				report.Staged.CertificateSHA256 != newFingerprint {
				t.Fatalf("complete staged identity not reported: %+v, %v", report, err)
			}
			if current != "absent" && (report.Current.Status != "not-valid-for-origin" || report.Current.CertificateSHA256 != current) {
				t.Fatalf("previous identity missing from review: %+v", report.Current)
			}
			if f, err := openRC0TLSIdentity(root); err == nil {
				f.Close()
				t.Fatal("management could start with staged evidence")
			}
			for _, refused := range []struct{ host, current, staged string }{
				{host, wrong, newFingerprint}, {host, current, wrong}, {"other.example", current, newFingerprint},
			} {
				if err := resumeRC0TLS(root, refused.host, refused.current, refused.staged, now); err == nil {
					t.Fatal("unconfirmed TLS publication succeeded")
				}
			}
			if after, err := stampRC0TLSRoles(root); err != nil || after != before {
				t.Fatal("mismatched proof modified the current or staged roles")
			}

			if err := resumeRC0TLS(root, host, current, newFingerprint, now); err != nil {
				t.Fatalf("confirmed staging could not be resumed: %v", err)
			}
			final, published, err := inspectRC0TLS(root, host, now)
			if err != nil || final.Status != "current-valid" || final.Current.CertificateSHA256 != newFingerprint ||
				published[0].stat.Ino != before[1].stat.Ino || published[1].present {
				t.Fatalf("final identity did not come from the original stage: %+v, %v", final, err)
			}
			if err := resumeRC0TLS(root, host, current, newFingerprint, now); err != nil {
				t.Fatalf("reconciliation after the published identity was refused: %v", err)
			}
			if after, err := stampRC0TLSRoles(root); err != nil || after != published {
				t.Fatal("retry replaced the published identity")
			}
			if f, err := openRC0TLSIdentity(root); err != nil {
				t.Fatalf("management could not open the resumed identity: %v", err)
			} else {
				f.Close()
			}
		})
	}
}

func rc0RecoveryTestBundle(t *testing.T, host string) []byte {
	t.Helper()
	cert, key := writeTestTLSFiles(t, host)
	identity := writeTestTLSIdentity(t, cert, key)
	bundle, err := os.ReadFile(identity.Name())
	if err != nil {
		t.Fatal(err)
	}
	return bundle
}

func writeRC0RecoveryFixture(t *testing.T, path string, bundle []byte) {
	t.Helper()
	if err := os.WriteFile(path, bundle, 0600); err != nil {
		t.Fatal(err)
	}
}
