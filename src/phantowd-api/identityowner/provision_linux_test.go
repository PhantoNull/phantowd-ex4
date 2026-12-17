// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package identityowner

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProvisionInitialPublishesIndependentStartupState(t *testing.T) {
	parent := identityProvisionParent(t)
	ctx := context.Background()
	if err := ProvisionInitial(ctx, parent, 23000, 23010); err != nil {
		t.Fatal(err)
	}
	if err := ProvisionInitial(ctx, parent, 24000, 24010); !errors.Is(err, ErrConflict) {
		t.Fatalf("existing identity role could be provisioned again: %v", err)
	}
	owner, err := OpenProvisioned(parent, newModel().dependencies().inventory)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := parent.Close(); err != nil {
		t.Fatal(err)
	}
	registry, entries, err := owner.Snapshot(ctx)
	if err != nil || registry.Revision != 1 || registry.FirstID != 23000 || registry.LastID != 23010 ||
		len(registry.Accounts) != 0 || len(entries) != 0 {
		t.Fatalf("published authority lost its original range: %v", err)
	}
}

func TestProvisionInitialPreservesInterruptedStage(t *testing.T) {
	parent := identityProvisionParent(t)
	stage := filepath.Join(parent.Name(), stateStage)
	if err := os.Mkdir(stage, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(stage, "interrupted")
	if err := os.WriteFile(marker, []byte("original stage"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ProvisionInitial(context.Background(), parent, 23000, 23010); !errors.Is(err, ErrReview) {
		t.Fatalf("interrupted stage could be replaced: %v", err)
	}
	if owner, err := OpenProvisioned(parent, newModel().dependencies().inventory); owner != nil || !errors.Is(err, ErrReview) {
		t.Fatalf("interrupted stage admitted an identity owner: %v", err)
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "original stage" {
		t.Fatalf("interrupted identity evidence changed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(parent.Name(), stateDirectory)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted provision published incomplete state: %v", err)
	}
}

func TestResumeInitialPublishesOriginalEmptyRole(t *testing.T) {
	ctx := context.Background()
	parent, stage := completeIdentityStage(t)
	info, err := os.Stat(stage)
	if err != nil {
		t.Fatal(err)
	}
	registry := filepath.Join("registry", "service-accounts.json")
	record, err := os.Stat(filepath.Join(stage, registry))
	if err != nil {
		t.Fatal(err)
	}
	if err := ResumeInitial(ctx, parent, 24000, 24010); !errors.Is(err, ErrReview) {
		t.Fatalf("mismatched allocation: %v", err)
	}
	if err := ResumeInitial(ctx, parent, 23000, 23010); err != nil {
		t.Fatal(err)
	}
	published := filepath.Join(parent.Name(), stateDirectory)
	current, err := os.Stat(published)
	if err != nil || !os.SameFile(info, current) {
		t.Fatalf("stage was replaced: %v", err)
	}
	ledger, err := os.Stat(filepath.Join(published, registry))
	if err != nil || !os.SameFile(record, ledger) {
		t.Fatalf("registry was replaced: %v", err)
	}
	if err := ResumeInitial(ctx, parent, 23000, 23010); err != nil {
		t.Fatalf("retry of the published pristine role was refused: %v", err)
	}
	owner, err := OpenProvisioned(parent, newModel().dependencies().inventory)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	snapshot, journals, err := owner.Snapshot(ctx)
	if err != nil || snapshot.Revision != 1 || snapshot.FirstID != 23000 || snapshot.LastID != 23010 ||
		len(snapshot.Accounts) != 0 || len(journals) != 0 {
		t.Fatalf("unexpected recovered authority: %+v, %v", snapshot, err)
	}
	if err := ResumeInitial(ctx, parent, 23000, 23010); !errors.Is(err, ErrBusy) {
		t.Fatalf("live authority allowed resumption: %v", err)
	}
}

func TestResumeInitialLeavesIncompleteOrForeignStageIntact(t *testing.T) {
	for name, change := range map[string]func(string) error{
		"incomplete": func(stage string) error { return os.Remove(filepath.Join(stage, nativeIdentityMarker)) },
		"unknown":    func(stage string) error { return os.Mkdir(filepath.Join(stage, "unknown"), 0700) },
		"nonempty": func(stage string) error {
			return os.Mkdir(filepath.Join(stage, "operations", "previous"), 0700)
		},
		"pending": func(stage string) error {
			return os.WriteFile(filepath.Join(stage, "registry", ".service-accounts.pending"), []byte("pending"), 0600)
		},
		"incompatible": func(stage string) error {
			return os.WriteFile(filepath.Join(stage, nativeIdentityDirectory, nativeIdentityFile), []byte("{}"), 0600)
		},
		"symlink": func(stage string) error {
			name := filepath.Join(stage, nativeIdentityDirectory, nativeIdentityFile)
			if err := os.Remove(name); err != nil {
				return err
			}
			return os.Symlink("/dev/null", name)
		},
	} {
		t.Run(name, func(t *testing.T) {
			parent, stage := completeIdentityStage(t)
			if err := change(stage); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(stage)
			if err != nil {
				t.Fatal(err)
			}
			if err := ResumeInitial(context.Background(), parent, 23000, 23010); !errors.Is(err, ErrReview) {
				t.Fatalf("unsafe stage accepted: %v", err)
			}
			retained, err := os.Stat(stage)
			if err != nil || !os.SameFile(info, retained) {
				t.Fatalf("stage was removed or replaced: %v", err)
			}
			if _, err := os.Lstat(filepath.Join(parent.Name(), stateDirectory)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("a role was published: %v", err)
			}
		})
	}
}

func TestResumeInitialRefusesLockedOrConflictingStage(t *testing.T) {
	parent, stage := completeIdentityStage(t)
	file, err := os.Open(stage)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := ResumeInitial(context.Background(), parent, 23000, 23010); !errors.Is(err, ErrBusy) {
		t.Fatalf("locked stage accepted: %v", err)
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(parent.Name(), stateDirectory), 0700); err != nil {
		t.Fatal(err)
	}
	if err := ResumeInitial(context.Background(), parent, 23000, 23010); !errors.Is(err, ErrConflict) {
		t.Fatalf("published and staged conflict accepted: %v", err)
	}
}

func completeIdentityStage(t *testing.T) (*os.File, string) {
	t.Helper()
	parent := identityProvisionParent(t)
	if err := ProvisionInitial(context.Background(), parent, 23000, 23010); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(parent.Name(), stateStage)
	if err := os.Rename(filepath.Join(parent.Name(), stateDirectory), stage); err != nil {
		t.Fatal(err)
	}
	return parent, stage
}

func identityProvisionParent(t *testing.T) *os.File {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("root authority test runs only in an isolated fixture")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = parent.Close() })
	return parent
}
