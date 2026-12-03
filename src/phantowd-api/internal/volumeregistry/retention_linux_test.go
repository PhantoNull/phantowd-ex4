// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package volumeregistry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

func TestRetainUnpublishedRegistryKeepsOriginalAndCanResume(t *testing.T) {
	for _, mode := range []string{"pending-only", "pending-and-intent", "pending-already-retained"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			statePath := t.TempDir()
			if err := os.Chmod(statePath, 0700); err != nil {
				t.Fatal(err)
			}
			registryPath := filepath.Join(statePath, "volume-registry")
			if err := os.Mkdir(registryPath, 0700); err != nil {
				t.Fatal(err)
			}
			state, err := os.Open(statePath)
			if err != nil {
				t.Fatal(err)
			}
			defer state.Close()
			registry, err := os.Open(registryPath)
			if err != nil {
				t.Fatal(err)
			}
			defer registry.Close()
			writer, err := OpenWriter(registry)
			if err != nil {
				t.Fatal(err)
			}
			initial := fixtureDocument()
			initial.Revision = 1
			if err := writer.Commit(0, initial); err != nil {
				t.Fatal(err)
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			next := fixtureDocument()
			next.Revision = 2
			next.Volumes = append(next.Volumes, shareconfig.Volume{ID: "second-data", FilesystemUUID: "11111111-2222-3333-4444-555555555555"})
			approved, err := json.Marshal(initial)
			if err != nil {
				t.Fatal(err)
			}
			stale, err := json.Marshal(next)
			if err != nil {
				t.Fatal(err)
			}
			current := filepath.Join(registryPath, currentName)
			currentInfo, err := os.Stat(current)
			if err != nil {
				t.Fatal(err)
			}
			pending := filepath.Join(registryPath, pendingName)
			marker := filepath.Join(registryPath, intentName)
			retained := filepath.Join(statePath, ".volume-registry-retained-1")
			retainedMarker := filepath.Join(statePath, ".volume-registry-retained-intent-1")
			evidence := []byte("{incomplete registry evidence")
			if err := os.WriteFile(pending, evidence, 0600); err != nil {
				t.Fatal(err)
			}
			pendingInfo, err := os.Stat(pending)
			if err != nil {
				t.Fatal(err)
			}
			var markerInfo os.FileInfo
			if mode != "pending-only" {
				if err := os.WriteFile(marker, nil, 0600); err != nil {
					t.Fatal(err)
				}
				markerInfo, err = os.Stat(marker)
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := RetainStage(ctx, registry, state, stale); !errors.Is(err, revisionstore.ErrReview) {
				t.Fatal("retained a stage using a different approved registry", err)
			}
			if mode == "pending-already-retained" {
				if err := os.Rename(pending, retained); err != nil {
					t.Fatal(err)
				}
			}
			if err := RetainStage(ctx, registry, state, approved); err != nil {
				t.Fatal("retention failed", err)
			}
			if err := RetainStage(ctx, registry, state, approved); err != nil {
				t.Fatal("repeat failed", err)
			}
			assertSameFile := func(path string, original os.FileInfo, want []byte) {
				t.Helper()
				actual, err := os.Stat(path)
				if err != nil || !os.SameFile(original, actual) {
					t.Fatal("the retained or current file was replaced", err)
				}
				if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
					t.Fatal("the retained or current bytes changed", err)
				}
			}
			assertSameFile(current, currentInfo, approved)
			assertSameFile(retained, pendingInfo, evidence)
			if markerInfo != nil {
				assertSameFile(retainedMarker, markerInfo, nil)
			}
			for _, name := range []string{pending, marker} {
				if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("a moved role remains in the registry", err)
				}
			}
			writer, err = OpenWriter(registry)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			if err := writer.Commit(1, next); err != nil {
				t.Fatal("next reviewed registration did not use the original revision", err)
			}
			assertSameFile(retained, pendingInfo, evidence)
		})
	}
}

func TestRetainRegistryStageRefusesAnExistingDestination(t *testing.T) {
	ctx := context.Background()
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(state, "volume-registry")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	registry, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer registry.Close()
	writer, err := OpenWriter(registry)
	if err != nil {
		t.Fatal(err)
	}
	initial := fixtureDocument()
	initial.Revision = 1
	if err := writer.Commit(0, initial); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	before := map[string][]byte{
		filepath.Join(path, pendingName):                    []byte("current incomplete stage"),
		filepath.Join(state, ".volume-registry-retained-1"): []byte("already retained evidence"),
	}
	for name, data := range before {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	approved, err := json.Marshal(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := RetainStage(ctx, registry, root, approved); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatal("an existing retention role was accepted with a new pending file", err)
	}
	for name, data := range before {
		if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, data) {
			t.Fatal("retention collision changed evidence", err)
		}
	}
}
