// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package revisionstore

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
	"golang.org/x/sys/unix"
)

func TestRetainUnpublishedNASPolicy(t *testing.T) {
	for _, state := range []string{"pending", "before-stage", "base-already-retained"} {
		t.Run(state, func(t *testing.T) {
			dir := nasEvidenceFixture(t)
			parentPath := t.TempDir()
			if err := os.Chmod(parentPath, 0700); err != nil {
				t.Fatal(err)
			}
			base := nasWriterPolicy(t, 2)
			intent, _, err := naspolicyevidence.EncodeOperation(evidenceInstallation, "faa00000000000000000000000000000", base, nasWriterPolicy(t, 3))
			if err != nil {
				t.Fatal(err)
			}
			write := func(path string, contents []byte) {
				t.Helper()
				if err := os.WriteFile(path, contents, 0600); err != nil {
					t.Fatal(err)
				}
			}
			currentPath := filepath.Join(dir, "nas-services.json")
			basePath := filepath.Join(dir, ".nas-services.base")
			stagePath := filepath.Join(dir, ".nas-services.pending")
			intentPath := filepath.Join(dir, ".nas-services.intent")
			write(basePath, base)
			write(intentPath, intent)
			stage := []byte("partial policy")
			if state != "before-stage" {
				write(stagePath, stage)
			}
			stat := func(name string) unix.Stat_t {
				t.Helper()
				var st unix.Stat_t
				if err := unix.Stat(name, &st); err != nil {
					t.Fatal(err)
				}
				return st
			}
			current := stat(currentPath)
			stageName := filepath.Join(parentPath, ".nas-policy-retained-stage-2")
			baseName := filepath.Join(parentPath, ".nas-policy-retained-base-2")
			intentName := filepath.Join(parentPath, ".nas-policy-retained-intent-2")
			approvalPath := filepath.Join(parentPath, "approved.json")
			write(approvalPath, base)
			open := func(path string) *os.File {
				t.Helper()
				file, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = file.Close() })
				return file
			}
			source, parent := open(dir), open(parentPath)
			retain := func(proof unix.Stat_t) error {
				return RetainUnpublishedNASPolicy(t.Context(), source, parent, evidenceInstallation, base, proof)
			}
			if err := retain(stat(approvalPath)); !errors.Is(err, ErrReview) {
				t.Fatal("an outstanding receipt was accepted", err)
			}
			if err := os.Remove(filepath.Join(dir, ".nas-services.receipt")); err != nil {
				t.Fatal(err)
			}
			if err := retain(stat(basePath)); !errors.Is(err, ErrReview) {
				t.Fatal("base file accepted as independent approval", err)
			}
			if state == "base-already-retained" {
				if err := errors.Join(os.Rename(stagePath, stageName), os.Rename(basePath, baseName)); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 {
				if err := retain(stat(approvalPath)); err != nil {
					t.Fatal(err)
				}
			}
			if stat(currentPath).Ino != current.Ino {
				t.Fatal("current policy was replaced")
			}
			for name, want := range map[string][]byte{currentPath: base, baseName: base, intentName: intent} {
				got, err := os.ReadFile(name)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("file %s differs: %v", name, err)
				}
			}
			if got, err := os.ReadFile(stageName); state == "before-stage" && !errors.Is(err, os.ErrNotExist) ||
				state != "before-stage" && (err != nil || !bytes.Equal(got, stage)) {
				t.Fatal("unexpected staged evidence", err)
			}
			writer, err := openNASWriter(t.Context(), dir, evidenceInstallation, base, systemNASWriterBackend())
			if err != nil {
				t.Fatal("previous policy refused after retaining the unpublished update", err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
