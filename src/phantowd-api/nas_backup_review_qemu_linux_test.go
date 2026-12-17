//go:build qemu && linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
)

func TestOfflineNASBackupReview(t *testing.T) {
	const child = "PHANTOWD_TEST_OFFLINE_NAS_BACKUP"
	if os.Getenv(child) == "1" {
		flag.CommandLine = flag.NewFlagSet("phantowd-api", flag.ExitOnError)
		os.Args = []string{"phantowd-api", "--review-nas-backup"}
		main()
		os.Exit(0)
	}
	encode := func(c naspolicy.Config) []byte {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"format": naspolicy.BackupFormat, "schema_version": 1, "configuration": c,
		})
		if err != nil {
			t.Fatal(err)
		}
		return append(data, '\n')
	}
	current := qemuPersistentNASPolicy(1)
	proposed := nasRestoreRevision(qemuPersistentNASPolicy(1), 19)
	proposed.ISCSI.Backings[0].CapacityBytes = (1 << 63) - 512
	rebound := qemuPersistentNASPolicy(1)
	rebound.FileServices.NFS.Exports[0].RelativePath = "other-books"
	over := bytes.Repeat([]byte(" "), naspolicy.MaxBackupBytes+1)
	for _, tc := range []struct {
		name          string
		current, next []byte
		permissions   os.FileMode
		wantSuccess   bool
		wantMatch     bool
	}{
		{"changed definitions", encode(current), encode(proposed), 0600, true, false},
		{"matching definitions", encode(current), encode(nasRestoreRevision(qemuPersistentNASPolicy(1), 19)), 0600, true, true},
		{"wrong current format", []byte(`{"private-marker":true}`), encode(proposed), 0600, false, false},
		{"wrong proposed format", encode(current), []byte(`{"private-marker":true}`), 0600, false, false},
		{"retained NFS source", encode(current), encode(rebound), 0600, false, false},
		{"nonprivate file", encode(current), encode(proposed), 0644, false, false},
		{"oversize proposed", encode(current), over, 0600, false, false},
		{"missing descriptor", encode(current), nil, 0600, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOfflineNASBackupReview$")
			cmd.Env = append(os.Environ(), child+"=1")
			var paths []string
			for index, data := range [][]byte{tc.current, tc.next} {
				if data == nil {
					break
				}
				path := filepath.Join(dir, []string{"current.json", "proposed.json"}[index])
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, tc.permissions); err != nil {
					t.Fatal(err)
				}
				file, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				defer file.Close()
				paths = append(paths, path)
				cmd.ExtraFiles = append(cmd.ExtraFiles, file)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if !tc.wantSuccess {
				if err == nil || len(out) != 0 || bytes.Contains(stderr.Bytes(), []byte("private-marker")) ||
					!bytes.Contains(stderr.Bytes(), []byte("NAS backup review refused or unavailable")) {
					t.Fatalf("invalid inputs produced an accepted or non-redacted result: %v %s %s", err, out, &stderr)
				}
			} else {
				var report nasBackupReview
				candidate, candidateErr := naspolicy.RestoreCandidate(tc.next, 1)
				wire, encodeErr := json.Marshal(candidate)
				want := nasBackupReview{
					SchemaVersion: 1, Scope: "offline-nas-backup-review-only",
					ExpectedRevision: 1, CandidateRevision: 2, MatchesCurrent: tc.wantMatch,
					CurrentBackupSHA256: backupDigest(tc.current), ProposedBackupSHA256: backupDigest(tc.next),
					CandidatePolicySHA256: backupDigest(wire),
				}
				if err != nil || candidateErr != nil || encodeErr != nil || json.Unmarshal(out, &report) != nil || report != want ||
					bytes.Contains(out, []byte("fixture-volume")) || bytes.Contains(out, []byte("luns/old.img")) {
					t.Fatalf("unexpected offline receipt: %v %s %s", err, out, &stderr)
				}
				auth, cookie := newTestAuth(t)
				web := httptest.NewRecorder()
				newNASStateHandler(auth, nasStateTestOwner(t))(web, nasRestorePost(auth, cookie, tc.next, "1"))
				var preview struct {
					Candidate string `json:"candidate_json"`
				}
				if web.Code != 200 || json.Unmarshal(web.Body.Bytes(), &preview) != nil ||
					backupDigest([]byte(preview.Candidate)) != report.CandidatePolicySHA256 {
					t.Fatal("offline digest does not match the HTTP restore candidate", web.Code)
				}
			}
			for index, path := range paths {
				content, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(content, [][]byte{tc.current, tc.next}[index]) {
					t.Fatalf("review altered input %d: %v", index, err)
				}
			}
		})
	}
}

func TestExtractNASBackupPolicy(t *testing.T) {
	const child = "PHANTOWD_TEST_EXTRACT_NAS_BACKUP"
	if os.Getenv(child) == "1" {
		for i, arg := range os.Args {
			if arg == "--" {
				os.Args = append([]string{"phantowd-api"}, os.Args[i+1:]...)
				break
			}
		}
		flag.CommandLine = flag.NewFlagSet("phantowd-api", flag.ExitOnError)
		main()
		os.Exit(0)
	}

	policy := nasRestoreRevision(qemuPersistentNASPolicy(1), 2)
	wire, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	backup := func(config []byte) []byte {
		data, err := json.Marshal(map[string]any{
			"format": naspolicy.BackupFormat, "schema_version": 1, "configuration": json.RawMessage(config),
		})
		if err != nil {
			t.Fatal(err)
		}
		return append(data, '\n')
	}
	canonical := backup(wire)
	var spaced bytes.Buffer
	if err := json.Indent(&spaced, canonical, "", "  "); err != nil {
		t.Fatal(err)
	}
	revisionOne, err := json.Marshal(qemuPersistentNASPolicy(1))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, revision string
		backup         []byte
		pin            string
		mode           os.FileMode
		wantSuccess    bool
	}{
		{"exact bytes", "2", canonical, backupDigest(canonical), 0600, true},
		{"wrong pin", "2", canonical, backupDigest([]byte("other backup")), 0600, false},
		{"noncanonical configuration", "2", spaced.Bytes(), backupDigest(spaced.Bytes()), 0600, false},
		{"stale revision", "3", canonical, backupDigest(canonical), 0600, false},
		{"provisioned revision", "1", backup(revisionOne), backupDigest(backup(revisionOne)), 0600, false},
		{"nonprivate file", "2", canonical, backupDigest(canonical), 0644, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "backup.json")
			if err := os.WriteFile(path, tc.backup, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestExtractNASBackupPolicy$", "--",
				"--extract-nas-backup-policy="+tc.revision, "--expected-nas-backup-sha256="+tc.pin)
			cmd.Env = append(os.Environ(), child+"=1")
			cmd.ExtraFiles = []*os.File{file}
			out, err := cmd.Output()
			if tc.wantSuccess {
				if err != nil || !bytes.Equal(out, wire) {
					t.Fatalf("extracted policy differs: %v", err)
				}
			} else if err == nil || len(out) != 0 {
				t.Fatalf("refused input had an accepted result: %v", err)
			}
			if unchanged, err := os.ReadFile(path); err != nil || !bytes.Equal(unchanged, tc.backup) {
				t.Fatalf("backup changed: %v", err)
			}
		})
	}
}
