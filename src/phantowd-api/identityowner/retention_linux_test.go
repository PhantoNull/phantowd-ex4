// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package identityowner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRetainIncompleteInitialPreservesOriginalStageAndPendingBytes(t *testing.T) {
	ctx := context.Background()
	parent, stage := completeIdentityStage(t)
	if err := RetainIncompleteInitial(ctx, parent, 23000, 23010); !errors.Is(err, ErrReview) {
		t.Fatalf("complete stage was eligible for retention: %v", err)
	}
	for _, name := range []string{nativeIdentityMarker, filepath.Join(nativeIdentityDirectory, nativeIdentityFile)} {
		if err := os.Remove(filepath.Join(stage, name)); err != nil {
			t.Fatal(err)
		}
	}
	pending := filepath.Join(nativeIdentityDirectory, ".identities.pending")
	partial := []byte("{\"format\":")
	if err := os.WriteFile(filepath.Join(stage, pending), partial, 0600); err != nil {
		t.Fatal(err)
	}
	original, err := os.Stat(stage)
	if err != nil {
		t.Fatal(err)
	}
	originalPending, err := os.Stat(filepath.Join(stage, pending))
	if err != nil {
		t.Fatal(err)
	}
	if err := RetainIncompleteInitial(ctx, parent, 24000, 24010); !errors.Is(err, ErrReview) {
		t.Fatalf("mismatched allocation was accepted: %v", err)
	}
	if err := RetainIncompleteInitial(ctx, parent, 23000, 23010); err != nil {
		t.Fatal(err)
	}
	if err := RetainIncompleteInitial(ctx, parent, 23000, 23010); err != nil {
		t.Fatalf("retry was refused: %v", err)
	}
	if _, err := os.Lstat(stage); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the staging slot was not released: %v", err)
	}
	if err := ProvisionInitial(ctx, parent, 23000, 23010); err != nil {
		t.Fatalf("initial provisioning after retention was refused: %v", err)
	}
	retained := filepath.Join(parent.Name(), retainedIdentityStage)
	info, err := os.Stat(retained)
	if err != nil || !os.SameFile(info, original) {
		t.Fatalf("retention changed the stage directory: %v", err)
	}
	file := filepath.Join(retained, pending)
	info, err = os.Stat(file)
	if err != nil || !os.SameFile(info, originalPending) {
		t.Fatalf("retention replaced the pending document: %v", err)
	}
	bytes, err := os.ReadFile(file)
	if err != nil || string(bytes) != string(partial) {
		t.Fatalf("retention changed pending bytes: %v", err)
	}
}

func TestRetainIncompleteInitialRefusesUnexpectedState(t *testing.T) {
	for name, fixture := range map[string]struct {
		change func(parent, stage string) error
		want   error
	}{
		"unknown": {func(_, stage string) error {
			return os.Mkdir(filepath.Join(stage, "unknown"), 0700)
		}, ErrReview},
		"nonempty": {func(_, stage string) error {
			return os.Mkdir(filepath.Join(stage, "operations", "previous"), 0700)
		}, ErrReview},
		"conflicting-retention": {func(parent, _ string) error {
			return os.Mkdir(filepath.Join(parent, retainedIdentityStage), 0700)
		}, ErrConflict},
		"conflicting-published": {func(parent, _ string) error {
			return os.Mkdir(filepath.Join(parent, stateDirectory), 0700)
		}, ErrConflict},
	} {
		t.Run(name, func(t *testing.T) {
			parent, stage := completeIdentityStage(t)
			if err := os.Remove(filepath.Join(stage, nativeIdentityMarker)); err != nil {
				t.Fatal(err)
			}
			if err := fixture.change(parent.Name(), stage); err != nil {
				t.Fatal(err)
			}
			if err := RetainIncompleteInitial(context.Background(), parent, 23000, 23010); !errors.Is(err, fixture.want) {
				t.Fatalf("unexpected stage outcome: %v", err)
			}
			if _, err := os.Stat(stage); err != nil {
				t.Fatalf("refusal did not retain the stage: %v", err)
			}
		})
	}
}
