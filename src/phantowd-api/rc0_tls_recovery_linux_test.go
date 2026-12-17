// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRC0TLSReviewReportsValidityAndOriginMatch(t *testing.T) {
	const host = "nas.example"
	bundle := rc0RecoveryTestBundle(t, host)
	now := time.Now()
	valid := reviewRC0TLSBundle(bundle, host, now)
	if valid.Status != "valid" || !validRC0SHA256(valid.CertificateSHA256) ||
		valid.CertificateValidity == nil || valid.OriginHostnameMatch == nil || !*valid.OriginHostnameMatch {
		t.Fatalf("valid identity was not recognized: %+v", valid)
	}
	notBefore, notAfter := valid.CertificateValidity.NotBefore, valid.CertificateValidity.NotAfter
	if notBefore.Location() != time.UTC || notAfter.Location() != time.UTC || !notBefore.Before(notAfter) {
		t.Fatal("review did not record UTC certificate dates")
	}
	for _, entry := range []struct {
		name        string
		host        string
		now         time.Time
		roleStatus  string
		validity    string
		hostMatches bool
	}{
		{"first valid instant", host, notBefore, "valid", "valid", true},
		{"last valid instant", host, notAfter, "valid", "valid", true},
		{"clock too early", host, notBefore.Add(-time.Nanosecond), "not-valid-for-origin", "not-yet-valid", true},
		{"expired", host, notAfter.Add(time.Nanosecond), "not-valid-for-origin", "expired", true},
		{"wrong origin", "other.example", now, "not-valid-for-origin", "valid", false},
		{"wrong origin and expired", "other.example", notAfter.Add(time.Hour), "not-valid-for-origin", "expired", false},
	} {
		t.Run(entry.name, func(t *testing.T) {
			observed := reviewRC0TLSBundle(bundle, entry.host, entry.now)
			if observed.Status != entry.roleStatus || observed.CertificateSHA256 != valid.CertificateSHA256 ||
				observed.CertificateValidity == nil || observed.OriginHostnameMatch == nil {
				t.Fatalf("paired certificate identity was lost in review: %+v", observed)
			}
			wantValidity := tlsCertificateObservation{Status: entry.validity, NotBefore: notBefore, NotAfter: notAfter}
			if *observed.CertificateValidity != wantValidity || *observed.OriginHostnameMatch != entry.hostMatches {
				t.Fatalf("certificate validity or origin mismatch: %+v, %v", *observed.CertificateValidity, *observed.OriginHostnameMatch)
			}
			report, err := json.Marshal(observed)
			if err != nil || strings.Contains(string(report), host) || strings.Contains(string(report), "other.example") ||
				!strings.Contains(string(report), `"origin_hostname_match":`+strconv.FormatBool(entry.hostMatches)) {
				t.Fatalf("unexpected TLS review JSON: %s, %v", report, err)
			}
		})
	}
	invalid, err := json.Marshal(reviewRC0TLSBundle([]byte("incomplete certificate"), host, now))
	if err != nil || string(invalid) != `{"status":"invalid-bundle"}` {
		t.Fatalf("an invalid pair returned certificate details: %s, %v", invalid, err)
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
