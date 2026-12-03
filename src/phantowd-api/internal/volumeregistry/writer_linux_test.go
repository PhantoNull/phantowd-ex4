// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package volumeregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

func TestExplicitRegistryClaimSurvivesWriterCloseAndProtectedRead(t *testing.T) {
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	writer, err := OpenWriter(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if err := directory.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Load(); !errors.Is(err, revisionstore.ErrNotInitialized) {
		t.Fatal("opening initialized or reset the registry", err)
	}
	initial := fixtureDocument()
	initial.Revision = 1
	if err := writer.Commit(0, initial); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(path, "volumes.json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("unsafe persisted registry", info, err)
	}
	directory, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	reader, err := Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	snapshot, err := reader.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got, err := snapshot.Claims()
	if err != nil || !reflect.DeepEqual(got, initial) {
		t.Fatal("explicit identity did not survive reopen", got, err)
	}
}

func registryWriterFixture(t *testing.T) (*revisionstore.Store[Document], string) {
	t.Helper()
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	writer, err := OpenWriter(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Error(err)
		}
	})
	return writer, path
}

func TestRegistryWriterRefusesRetiredOrReassignedIdentityWithoutChangingEvidence(t *testing.T) {
	for _, kind := range []string{"remove", "rename", "rebind"} {
		t.Run(kind, func(t *testing.T) {
			writer, path := registryWriterFixture(t)
			initial := fixtureDocument()
			initial.Revision = 1
			if err := writer.Commit(0, initial); err != nil {
				t.Fatal(err)
			}
			current := filepath.Join(path, currentName)
			before, err := os.ReadFile(current)
			if err != nil {
				t.Fatal(err)
			}
			stamp, err := os.Stat(current)
			if err != nil {
				t.Fatal(err)
			}
			next := fixtureDocument()
			next.Revision = 2
			switch kind {
			case "remove":
				next.Volumes = next.Volumes[:0]
			case "rename":
				next.Volumes[0].ID = "renamed"
			case "rebind":
				next.Volumes[0].FilesystemUUID = "11111111-2222-3333-4444-555555555555"
			}
			if err := writer.Commit(1, next); !errors.Is(err, revisionstore.ErrInvalid) {
				t.Fatal("retained identity changed", err)
			}
			after, readErr := os.ReadFile(current)
			afterStamp, statErr := os.Stat(current)
			if readErr != nil || statErr != nil || !bytes.Equal(after, before) || !os.SameFile(stamp, afterStamp) {
				t.Fatal("refusal changed original evidence", readErr, statErr)
			}
			got, err := writer.Load()
			if err != nil || !reflect.DeepEqual(got, initial) {
				t.Fatal("refusal changed claims", got, err)
			}
		})
	}
}

func TestInterruptedRegistryPublicationFencesReadersAndWrites(t *testing.T) {
	ctx := context.Background()
	writer, path := registryWriterFixture(t)
	initial := fixtureDocument()
	initial.Revision = 1
	if err := writer.Commit(0, initial); err != nil {
		t.Fatal(err)
	}
	next := fixtureDocument()
	next.Revision = 2
	next.Volumes = append(next.Volumes, shareconfig.Volume{ID: "second-data", FilesystemUUID: "11111111-2222-3333-4444-555555555555"})
	current := filepath.Join(path, currentName)
	pending := filepath.Join(path, pendingName)
	intent := filepath.Join(path, intentName)
	if err := os.WriteFile(pending, []byte("retained partial registry"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(1, next); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatal("retry accepted a prior incomplete stage", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	checkReview := func(want revisionstore.PublicationReview) {
		t.Helper()
		got, err := ReviewPublication(ctx, dir)
		if err != nil || got != want {
			t.Fatalf("publication review = %+v, %v; want %+v", got, err, want)
		}
	}
	checkReadRefused := func() {
		t.Helper()
		reader, err := Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		_, readErr := reader.Read(ctx)
		if err := reader.Close(); err != nil {
			t.Fatal(err)
		}
		if !errors.Is(readErr, ErrObservation) {
			t.Fatal("read accepted an interrupted registration", readErr)
		}
	}
	checkReadRefused()
	checkReview(revisionstore.PublicationReview{CurrentRevision: 1, StagePresent: true})
	if got, err := os.ReadFile(pending); err != nil || string(got) != "retained partial registry" {
		t.Fatal("pending evidence was overwritten", err)
	}
	if err := os.Remove(pending); err != nil {
		t.Fatal(err)
	}
	writer, err = OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(1, next); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	previous, _ := json.Marshal(initial)
	approved, _ := json.Marshal(next)
	if err := os.WriteFile(intent, nil, 0600); err != nil {
		t.Fatal(err)
	}
	checkReadRefused()
	checkReview(revisionstore.PublicationReview{CurrentRevision: 2, IntentPresent: true})
	if err := ConfirmPublished(ctx, dir, previous); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatal("stale approval was accepted", err)
	}
	original, err := os.Stat(current)
	if err != nil {
		t.Fatal(err)
	}
	if err := ConfirmPublished(ctx, dir, approved); err != nil {
		t.Fatal(err)
	}
	if err := ConfirmPublished(ctx, dir, approved); err != nil {
		t.Fatal("idempotent confirmation failed", err)
	}
	after, err := os.Stat(current)
	if err != nil || !os.SameFile(original, after) {
		t.Fatal("confirm publication replaced the original registry file", err)
	}
	checkReview(revisionstore.PublicationReview{CurrentRevision: 2})
	reader, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	snapshot, err := reader.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := snapshot.Claims()
	if err != nil || !reflect.DeepEqual(claims, next) {
		t.Fatal("reader lost the original or the appended claims", err)
	}
}

func TestRegistryPublicationReviewRefusesUnsafeOrBusyRoles(t *testing.T) {
	ctx := context.Background()
	writer, path := registryWriterFixture(t)
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if got, err := ReviewPublication(ctx, directory); got != (revisionstore.PublicationReview{}) || !errors.Is(err, revisionstore.ErrBusy) {
		t.Fatalf("review alongside a writer = %+v, %v", got, err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := ReviewPublication(ctx, directory); got != (revisionstore.PublicationReview{}) || err != nil {
		t.Fatalf("review of a pristine registry = %+v, %v", got, err)
	}
	for _, name := range []string{currentName, intentName, "unexpected"} {
		entry := filepath.Join(path, name)
		if err := os.WriteFile(entry, []byte("not a registry or an empty intent"), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := ReviewPublication(ctx, directory); got != (revisionstore.PublicationReview{}) || !errors.Is(err, revisionstore.ErrReview) {
			t.Fatalf("review accepted unsafe role %s: %+v, %v", name, got, err)
		}
		if err := os.Remove(entry); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("missing", filepath.Join(path, pendingName)); err != nil {
		t.Fatal(err)
	}
	if got, err := ReviewPublication(ctx, directory); got != (revisionstore.PublicationReview{}) || !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("review accepted a symlink: %+v, %v", got, err)
	}
}

func TestRegistryWriterAppendsWithCASAndExcludesProtectedReaders(t *testing.T) {
	writer, path := registryWriterFixture(t)
	initial := fixtureDocument()
	initial.Revision = 1
	if err := writer.Commit(0, initial); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	if reader, err := Open(directory); err == nil || reader != nil {
		if reader != nil {
			reader.Close()
		}
		t.Fatal("reader overlapped writer")
	}
	if other, err := OpenWriter(directory); !errors.Is(err, revisionstore.ErrBusy) || other != nil {
		if other != nil {
			other.Close()
		}
		t.Fatal("second writer admitted", err)
	}
	next := fixtureDocument()
	next.Revision = 2
	next.Volumes = append(next.Volumes, shareconfig.Volume{ID: "explicit-second", FilesystemUUID: "11111111-2222-3333-4444-555555555555"})
	outcomes := make(chan error, 2)
	for range 2 {
		go func() { outcomes <- writer.Commit(1, next) }()
	}
	successes := 0
	for range 2 {
		if err := <-outcomes; err == nil {
			successes++
		} else if !errors.Is(err, revisionstore.ErrConflict) {
			t.Fatal(err)
		}
	}
	if successes != 1 {
		t.Fatal("stale registration committed more than once", successes)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	reader, err := Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	snapshot, err := reader.Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	claims, err := snapshot.Claims()
	if err != nil || !reflect.DeepEqual(claims, next) {
		t.Fatal("append or original identity lost", claims, err)
	}
	if other, err := OpenWriter(directory); !errors.Is(err, revisionstore.ErrBusy) || other != nil {
		if other != nil {
			other.Close()
		}
		t.Fatal("writer overlapped retained reader", err)
	}
	if err := reader.Recheck(context.Background(), snapshot); err != nil {
		t.Fatal("refused writer disturbed protected observation", err)
	}
}

func TestRegistryWriterRefusesCorruptOrUnsafeStateWithoutReset(t *testing.T) {
	if writer, err := OpenWriter(nil); err == nil || writer != nil {
		t.Fatal("nil directory admitted")
	}
	for _, kind := range []string{"corrupt-current", "linked-current", "unsafe-directory"} {
		t.Run(kind, func(t *testing.T) {
			path := t.TempDir()
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			current := filepath.Join(path, "volumes.json")
			original := []byte("preserve invalid evidence")
			if kind != "corrupt-current" {
				var encodeErr error
				original, encodeErr = json.Marshal(fixtureDocument())
				if encodeErr != nil {
					t.Fatal(encodeErr)
				}
			}
			target := current
			if kind == "linked-current" {
				target = filepath.Join(path, "original")
			}
			if err := os.WriteFile(target, original, 0600); err != nil {
				t.Fatal(err)
			}
			if kind == "linked-current" {
				if err := os.Symlink(target, current); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "unsafe-directory" {
				if err := os.Chmod(path, 0755); err != nil {
					t.Fatal(err)
				}
			}
			directory, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer directory.Close()
			if writer, err := OpenWriter(directory); err == nil || writer != nil {
				if writer != nil {
					writer.Close()
				}
				t.Fatal("unsafe state silently admitted")
			}
			after, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(after, original) {
				t.Fatal("constructor reset evidence", err)
			}
			if _, err := os.Lstat(filepath.Join(path, ".volumes.pending")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("constructor created pending state", err)
			}
		})
	}
}
