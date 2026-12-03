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
			intent, futureReceipt, err := naspolicyevidence.EncodeOperation(evidenceInstallation, "faa00000000000000000000000000000", base, nasWriterPolicy(t, 3))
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
			receiptPath := filepath.Join(dir, ".nas-services.receipt")
			write(receiptPath, futureReceipt)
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
				t.Fatal("a receipt for the unpublished policy was accepted", err)
			}
			if err := os.Remove(receiptPath); err != nil {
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

func TestRetainNASPolicyDuringIntentPublication(t *testing.T) {
	for _, fixture := range []struct {
		name                              string
		prior, newIntent, interruptedMove bool
	}{
		{name: "first transaction"},
		{name: "prior confirmed operation", prior: true},
		{name: "prior receipt still in journal", prior: true, interruptedMove: true},
		{name: "new intent with prior receipt", prior: true, newIntent: true},
		{name: "restart after retaining the new intent", prior: true, newIntent: true, interruptedMove: true},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			dir, parentPath := nasEvidenceFixture(t), t.TempDir()
			if err := os.Chmod(parentPath, 0700); err != nil {
				t.Fatal(err)
			}
			approved := nasWriterPolicy(t, 2)
			write := func(path string, data []byte) {
				t.Helper()
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			open := func(path string) *os.File {
				t.Helper()
				file, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = file.Close() })
				return file
			}
			stat := func(name string) unix.Stat_t {
				t.Helper()
				var st unix.Stat_t
				if err := unix.Stat(name, &st); err != nil {
					t.Fatal(err)
				}
				return st
			}
			base := filepath.Join(dir, ".nas-services.base")
			write(base, approved)
			roles := []string{"base"}
			sources := []string{base}
			if fixture.newIntent {
				intent, _, err := naspolicyevidence.EncodeOperation(evidenceInstallation, "faa00000000000000000000000000000", approved, nasWriterPolicy(t, 3))
				if err != nil {
					t.Fatal(err)
				}
				write(filepath.Join(dir, ".nas-services.intent"), intent)
			} else {
				stage := filepath.Join(dir, ".nas-services.pending")
				write(stage, []byte(`{"format":"phantowd-nas-policy-intent"`))
				roles, sources = []string{"stage", "base"}, []string{stage, base}
			}
			for _, name := range []string{"intent", "receipt"} {
				path := filepath.Join(dir, ".nas-services."+name)
				if fixture.prior {
					roles, sources = append(roles, name), append(sources, path)
				} else if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			approvalPath := filepath.Join(parentPath, "approved.json")
			write(approvalPath, approved)
			currentPath := filepath.Join(dir, "nas-services.json")
			original := stat(currentPath)
			path, dest := open(dir), open(parentPath)
			retain := func(proof unix.Stat_t) error {
				return RetainUnpublishedNASPolicy(t.Context(), path, dest, evidenceInstallation, approved, proof)
			}
			if err := retain(stat(base)); !errors.Is(err, ErrReview) {
				t.Fatal("base file accepted as independent approval", err)
			}
			if fixture.newIntent {
				unexpectedStage := filepath.Join(dir, ".nas-services.pending")
				write(unexpectedStage, []byte("unexpected stage"))
				if err := retain(stat(approvalPath)); !errors.Is(err, ErrReview) {
					t.Fatal("unexpected stage accepted alongside the previous receipt", err)
				}
				if err := os.Remove(unexpectedStage); err != nil {
					t.Fatal(err)
				}
			}
			var stamps []unix.Stat_t
			for i, source := range sources {
				stamps = append(stamps, stat(source))
				if fixture.interruptedMove && roles[i] != "receipt" {
					if err := os.Rename(source, filepath.Join(parentPath, ".nas-policy-retained-"+roles[i]+"-2")); err != nil {
						t.Fatal(err)
					}
				}
			}
			writer, err := openNASWriter(t.Context(), dir, evidenceInstallation, approved, systemNASWriterBackend())
			if writer != nil {
				_ = writer.Close()
			}
			if !errors.Is(err, ErrReview) {
				t.Fatal("an incomplete transaction allowed the writer to reopen", err)
			}
			for range 2 {
				if err := retain(stat(approvalPath)); err != nil {
					t.Fatal("approved prior policy could not be retained during intent publication", err)
				}
			}
			if stat(currentPath).Ino != original.Ino {
				t.Fatal("the approved policy was replaced")
			}
			for i, role := range roles {
				if stat(filepath.Join(parentPath, ".nas-policy-retained-"+role+"-2")).Ino != stamps[i].Ino {
					t.Fatalf("the retained %s inode changed", role)
				}
			}
			writer, err = openNASWriter(t.Context(), dir, evidenceInstallation, approved, systemNASWriterBackend())
			if err != nil {
				t.Fatal("approved policy could not reopen after retention", err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
