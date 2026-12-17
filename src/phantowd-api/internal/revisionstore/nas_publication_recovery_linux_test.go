// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package revisionstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
	"golang.org/x/sys/unix"
)

func TestNASPublicationRecoveryRefusesBeforePolicyRename(t *testing.T) {
	path, ctx := nasEvidenceFixture(t), context.Background()
	base, next := nasWriterPolicy(t, 2), nasWriterPolicy(t, 3)
	intent, _, err := naspolicyevidence.EncodeOperation(evidenceInstallation, "440dcb8efed24931b2c520a2472c5732", base, next)
	if err != nil {
		t.Fatal(err)
	}
	for role, data := range map[string][]byte{".nas-services.base": base, ".nas-services.intent": intent} {
		if err := os.WriteFile(filepath.Join(path, role), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(path, ".nas-services.receipt")); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	for _, approved := range [][]byte{base, next} {
		if err := ConfirmNASPublication(ctx, dir, evidenceInstallation, approved); !errors.Is(err, ErrReview) {
			t.Fatal("an unpublished operation was confirmed", err)
		}
	}
	if _, err := os.Lstat(filepath.Join(path, ".nas-services.receipt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("an unpublished operation gained a receipt", err)
	}
}

func TestNASPublicationRecoveryAfterWriterSIGKILL(t *testing.T) {
	const childDirectory = "PHANTOWD_TEST_NAS_PUBLICATION_CHILD"
	ctx := context.Background()
	base, next := nasWriterPolicy(t, 2), nasWriterPolicy(t, 3)
	if path := os.Getenv(childDirectory); path != "" {
		backend := systemNASWriterBackend()
		rename := backend.io.rename
		backend.io.rename = func(from int, name string, to int, role string) error {
			if err := rename(from, name, to, role); err != nil {
				return err
			}
			if role == "nas-services.json" {
				return unix.Kill(os.Getpid(), unix.SIGKILL)
			}
			return nil
		}
		writer, err := openNASWriter(ctx, path, evidenceInstallation, base, backend)
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		t.Fatal("writer returned after the intentional interruption", writer.Commit(ctx, base, next))
	}
	path := nasEvidenceFixture(t)
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	locker, err := OpenNASEvidenceAuthority(ctx, path, evidenceInstallation)
	if err != nil {
		t.Fatal(err)
	}
	if err := ConfirmNASPublication(ctx, dir, evidenceInstallation, next); !errors.Is(err, ErrBusy) {
		t.Fatal("live policy authority failed to exclude recovery", err)
	}
	if err := locker.Close(); err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNASPublicationRecoveryAfterWriterSIGKILL$")
	child.Env = append(os.Environ(), childDirectory+"="+path)
	output, err := child.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("the actual writer did not reach its post-rename interruption: %v %s", err, output)
	}
	current := filepath.Join(path, "nas-services.json")
	receipt := filepath.Join(path, ".nas-services.receipt")
	original, err := os.Stat(current)
	if err != nil {
		t.Fatal(err)
	}
	assertReceiptAbsent := func() {
		t.Helper()
		if _, err := os.Lstat(receipt); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("an unapproved receipt appeared", err)
		}
	}
	assertReceiptAbsent()
	if err := ConfirmNASPublication(ctx, dir, evidenceInstallation, base); !errors.Is(err, ErrReview) {
		t.Fatal("stale policy was approved", err)
	}
	assertReceiptAbsent()
	pending := filepath.Join(path, ".nas-services.pending")
	if err := os.WriteFile(pending, next, 0600); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmNASPublication(ctx, dir, evidenceInstallation, next); !errors.Is(err, ErrReview) {
		t.Fatal("a surviving pending file was accepted", err)
	}
	if contents, err := os.ReadFile(pending); err != nil || !bytes.Equal(contents, next) {
		t.Fatal("pending evidence changed", err)
	}
	assertReceiptAbsent()
	if err := os.Remove(pending); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmNASPublication(ctx, dir, evidenceInstallation, next); err != nil {
		t.Fatal("exact published policy could not be confirmed", err)
	}
	receiptInfo, err := os.Stat(receipt)
	if err != nil {
		t.Fatal(err)
	}
	if err := ConfirmNASPublication(ctx, dir, evidenceInstallation, next); err != nil {
		t.Fatal("exact repeat confirmation failed", err)
	}
	for path, previous := range map[string]os.FileInfo{current: original, receipt: receiptInfo} {
		after, err := os.Stat(path)
		if err != nil || !os.SameFile(previous, after) {
			t.Fatal("confirmation replaced a published inode", err)
		}
	}
	owner, err := OpenConfirmedNASOwner(ctx, path, evidenceInstallation, next)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	loaded, err := owner.Snapshot(ctx)
	if err != nil || loaded.Revision != 3 {
		t.Fatal("normal owner did not admit the exact recovered revision", loaded.Revision, err)
	}
}

func TestRetainNASReceiptStagePreservesInterruptedWrite(t *testing.T) {
	for _, state := range []string{"empty", "partial", "complete"} {
		t.Run(state, func(t *testing.T) {
			ctx, path, parentPath := t.Context(), nasEvidenceFixture(t), t.TempDir()
			if err := os.Chmod(parentPath, 0700); err != nil {
				t.Fatal(err)
			}
			base, next := nasWriterPolicy(t, 2), nasWriterPolicy(t, 3)
			intent, receipt, err := naspolicyevidence.EncodeOperation(evidenceInstallation, "440dcb8efed24931b2c520a2472c5732", base, next)
			if err != nil {
				t.Fatal(err)
			}
			write := func(name string, data []byte) {
				t.Helper()
				if err := os.WriteFile(name, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			pending := filepath.Join(path, ".nas-services.pending")
			active := filepath.Join(path, ".nas-services.receipt")
			saved := filepath.Join(parentPath, ".nas-policy-retained-receipt-stage-3")
			approval := filepath.Join(parentPath, "approved.json")
			write(filepath.Join(path, "nas-services.json"), next)
			write(filepath.Join(path, ".nas-services.base"), base)
			write(filepath.Join(path, ".nas-services.intent"), intent)
			write(approval, next)
			var pin unix.Stat_t
			if err := unix.Stat(approval, &pin); err != nil {
				t.Fatal(err)
			}
			open := func(name string) *os.File {
				t.Helper()
				file, err := os.Open(name)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = file.Close() })
				return file
			}
			dir, parent := open(path), open(parentPath)
			retain := func() error { return RetainNASReceiptStage(ctx, dir, parent, evidenceInstallation, next, pin) }
			length := map[string]int{"empty": 0, "partial": len(receipt) / 2, "complete": len(receipt)}[state]
			write(pending, receipt[:length])
			if err := retain(); !errors.Is(err, ErrReview) {
				t.Fatal("existing inconsistent receipt was accepted", err)
			}
			if err := os.Remove(active); err != nil {
				t.Fatal(err)
			}
			stage, err := os.Stat(pending)
			if err != nil {
				t.Fatal(err)
			}
			if err := retain(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(active); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("retention published a receipt", err)
			}
			second := receipt[:1]
			write(pending, second)
			secondStage, err := os.Stat(pending)
			if err != nil {
				t.Fatal(err)
			}
			if err := ConfirmNASPublication(ctx, dir, evidenceInstallation, next); !errors.Is(err, ErrReview) {
				t.Fatal("confirmation accepted the second pending receipt", err)
			}
			for range 2 {
				if err := retain(); err != nil {
					t.Fatal("second interrupted receipt could not be retained", err)
				}
			}
			if err := ConfirmNASPublication(ctx, dir, evidenceInstallation, next); err != nil {
				t.Fatal(err)
			}
			if err := retain(); err != nil {
				t.Fatal("retention repeat after confirmation did not preserve the stage", err)
			}
			preserved, err := os.Stat(saved)
			if err != nil || !os.SameFile(stage, preserved) {
				t.Fatal("retention replaced the staged inode", err)
			}
			secondSaved := saved + "-2"
			preserved, err = os.Stat(secondSaved)
			if err != nil || !os.SameFile(secondStage, preserved) || os.SameFile(stage, preserved) {
				t.Fatal("retention did not preserve the separate second staged inode", err)
			}
			for name, want := range map[string][]byte{saved: receipt[:length], secondSaved: second, active: receipt} {
				got, err := os.ReadFile(name)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("file %s differs: %v", name, err)
				}
			}
		})
	}
}

func TestRetainNASBaseStageAfterRepeatedInterruptedSaves(t *testing.T) {
	ctx, path, parentPath := t.Context(), nasEvidenceFixture(t), t.TempDir()
	if err := os.Chmod(parentPath, 0700); err != nil {
		t.Fatal(err)
	}
	prior, current, candidate := nasWriterPolicy(t, 2), nasWriterPolicy(t, 3), nasWriterPolicy(t, 4)
	initial, err := openNASWriter(ctx, path, evidenceInstallation, prior, systemNASWriterBackend())
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(initial.Commit(ctx, prior, current), initial.Close()); err != nil {
		t.Fatal(err)
	}
	approval := filepath.Join(t.TempDir(), "approved.json")
	if err := os.WriteFile(approval, current, 0600); err != nil {
		t.Fatal(err)
	}
	var proof unix.Stat_t
	if err := unix.Stat(approval, &proof); err != nil {
		t.Fatal(err)
	}
	journal, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	parent, err := os.Open(parentPath)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	retain := func() error { return RetainNASBaseStage(ctx, journal, parent, evidenceInstallation, current, proof) }
	pending := filepath.Join(path, ".nas-services.pending")
	paths := []string{
		filepath.Join(parentPath, ".nas-policy-retained-base-stage-3"),
		filepath.Join(parentPath, ".nas-policy-retained-base-stage-3-2"),
	}
	var originals []os.FileInfo
	for i := range paths {
		backend := systemNASWriterBackend()
		write := backend.io.write
		backend.io.write = func(file *os.File, data []byte) (int, error) { return write(file, data[:i+1]) }
		writer, err := openNASWriter(ctx, path, evidenceInstallation, current, backend)
		if err != nil {
			t.Fatal("previous policy could not reopen", err)
		}
		saveErr := writer.Commit(ctx, current, candidate)
		if err := writer.Close(); !errors.Is(saveErr, ErrReview) || err != nil {
			t.Fatal("interrupted save did not require review", saveErr, err)
		}
		info, err := os.Stat(pending)
		if err != nil {
			t.Fatal(err)
		}
		originals = append(originals, info)
		if i == 1 {
			gap := filepath.Join(parentPath, ".nas-policy-retained-base-stage-3-3")
			if err := os.WriteFile(gap, current[:1], 0600); err != nil {
				t.Fatal(err)
			}
			if err := retain(); !errors.Is(err, ErrReview) {
				t.Fatal("retention accepted a gap in earlier attempts", err)
			}
			if err := os.Remove(gap); err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			if err := retain(); err != nil {
				t.Fatalf("retain save attempt %d: %v", i+1, err)
			}
		}
	}
	for i, name := range paths {
		info, statErr := os.Stat(name)
		data, readErr := os.ReadFile(name)
		if err := errors.Join(statErr, readErr); err != nil || !os.SameFile(info, originals[i]) || !bytes.Equal(data, current[:i+1]) {
			t.Fatalf("retained attempt %d changed: %v", i+1, err)
		}
	}
	writer, err := openNASWriter(ctx, path, evidenceInstallation, current, systemNASWriterBackend())
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := writer.Commit(ctx, current, candidate); err != nil {
		t.Fatal("normal save after recovery failed", err)
	}
}

func TestReviewNASPublicationThroughTrustedDirectory(t *testing.T) {
	ctx, path := context.Background(), nasEvidenceFixture(t)
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	pathCurrent := filepath.Join(path, "nas-services.json")
	current, err := os.Stat(pathCurrent)
	if err != nil {
		t.Fatal(err)
	}
	currentBytes, err := os.ReadFile(pathCurrent)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(path, ".nas-services.receipt")); err != nil {
		t.Fatal(err)
	}
	currentDigest := fmt.Sprintf("%x", sha256.Sum256(currentBytes))
	observed, matched, err := ReviewNASPublicationAgainst(ctx, directory, evidenceInstallation, currentDigest)
	if err != nil || !matched || observed.Kind != naspolicyevidence.UnconfirmedPublication || observed.CurrentRevision != 2 || !observed.BasePresent || observed.Pending {
		t.Fatalf("unconfirmed publication observation = %+v, %v", observed, err)
	}
	prior, err := os.ReadFile(filepath.Join(path, ".nas-services.base"))
	if err != nil {
		t.Fatal(err)
	}
	priorDigest := fmt.Sprintf("%x", sha256.Sum256(prior))
	if _, matched, err := ReviewNASPublicationAgainst(ctx, directory, evidenceInstallation, priorDigest); err != nil || matched {
		t.Fatalf("publication review accepted the previous policy digest: match=%t error=%v", matched, err)
	}
	if err := os.WriteFile(pathCurrent, prior, 0600); err != nil {
		t.Fatal(err)
	}
	observed, matched, err = ReviewNASPublicationAgainst(ctx, directory, evidenceInstallation, priorDigest)
	if err != nil || !matched || observed.Kind != naspolicyevidence.UnconfirmedBase || observed.CurrentRevision != 1 || !observed.BasePresent || observed.Pending {
		t.Fatalf("unconfirmed base observation = %+v, %v", observed, err)
	}
	if after, err := os.Stat(pathCurrent); err != nil || !os.SameFile(current, after) {
		t.Fatalf("current file identity was changed: %v", err)
	}
	if reused, err := directory.Stat(); err != nil || !reused.IsDir() {
		t.Fatalf("borrowed directory was closed: %v", err)
	}
	if value, err := ReviewNASPublication(ctx, directory, "99999999999999999999999999999999"); err == nil || value != (NASEvidenceObservation{}) {
		t.Fatalf("foreign installation returned evidence: %+v, %v", value, err)
	}
}
