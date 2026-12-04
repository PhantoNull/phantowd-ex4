// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux

package volumeregistry

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
	"golang.org/x/sys/unix"
)

func TestResumeStageRequiresIndependentApprovedAppend(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "registry")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()

	base := fixtureDocument()
	base.Revision = 1
	next := fixtureDocument()
	next.Revision = 2
	next.Volumes = append(next.Volumes, shareconfig.Volume{ID: "second-data", FilesystemUUID: "11111111-2222-3333-4444-555555555555"})
	writer, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(writer.Commit(0, base), writer.Close()); err != nil {
		t.Fatal(err)
	}
	encode := func(doc Document) []byte {
		t.Helper()
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, data []byte) unix.Stat_t {
		t.Helper()
		var stamp unix.Stat_t
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := unix.Lstat(name, &stamp); err != nil {
			t.Fatal(err)
		}
		return stamp
	}
	baseBytes, nextBytes := encode(base), encode(next)
	baseProof := write(filepath.Join(root, "approved-base"), baseBytes)
	nextProof := write(filepath.Join(root, "approved-successor"), nextBytes)
	pending := filepath.Join(path, pendingName)
	intent := filepath.Join(path, intentName)
	current := filepath.Join(path, currentName)
	stage := write(pending, nextBytes)
	write(intent, nil)

	otherBase := base
	otherBase.Volumes = next.Volumes[1:] // Still a valid append to the approved successor.
	otherBaseBytes := encode(otherBase)
	otherBaseProof := write(filepath.Join(root, "different-base"), otherBaseBytes)
	otherNext := next
	otherNext.Volumes = append([]shareconfig.Volume(nil), next.Volumes...)
	otherNext.Volumes[1].FilesystemUUID = "22222222-3333-4444-5555-666666666666"
	otherNextBytes := encode(otherNext)
	otherNextProof := write(filepath.Join(root, "different-successor"), otherNextBytes)
	for _, tc := range []struct {
		name        string
		base, next  []byte
		first, last unix.Stat_t
	}{
		{"wrong base bytes", otherBaseBytes, nextBytes, otherBaseProof, nextProof},
		{"wrong stage bytes", baseBytes, otherNextBytes, baseProof, otherNextProof},
		{"same proof for both revisions", baseBytes, nextBytes, baseProof, baseProof},
		{"stage alias", baseBytes, nextBytes, baseProof, stage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := ResumeStage(t.Context(), dir, tc.base, tc.next, tc.first, tc.last); err == nil {
				t.Fatal("resumed an unapproved transaction")
			}
			for name, want := range map[string][]byte{current: baseBytes, pending: nextBytes, intent: nil} {
				if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, want) {
					t.Fatal("refusal changed the publication roles", err)
				}
			}
		})
	}
	rebound := next
	rebound.Volumes = append([]shareconfig.Volume(nil), next.Volumes...)
	rebound.Volumes[0].FilesystemUUID = "33333333-4444-5555-6666-777777777777"
	reboundBytes := encode(rebound)
	write(pending, reboundBytes)
	reboundProof := write(filepath.Join(root, "rebound-successor"), reboundBytes)
	if err := ResumeStage(t.Context(), dir, baseBytes, reboundBytes, baseProof, reboundProof); err == nil {
		t.Fatal("resumed a stage that reassigned an existing volume")
	}
	if got, err := os.ReadFile(pending); err != nil || !bytes.Equal(got, reboundBytes) {
		t.Fatal("rebind refusal changed the stage", err)
	}
	write(pending, nextBytes)

	for range 2 {
		if err := ResumeStage(t.Context(), dir, baseBytes, nextBytes, baseProof, nextProof); err != nil {
			t.Fatal(err)
		}
		var active unix.Stat_t
		if err := unix.Lstat(current, &active); err != nil || active.Ino != stage.Ino || active.Dev != stage.Dev {
			t.Fatal("resumption changed the original stage inode", err)
		}
		if review, err := ReviewPublication(t.Context(), dir); err != nil ||
			review.CurrentRevision != 2 || !review.IntentPresent || review.StagePresent {
			t.Fatalf("the resumed revision was not fenced: %+v, %v", review, err)
		}
	}
	if err := ConfirmPublished(t.Context(), dir, nextBytes); err != nil {
		t.Fatal(err)
	}
	if err := ResumeStage(t.Context(), dir, baseBytes, nextBytes, baseProof, nextProof); err == nil {
		t.Fatal("resumed without a remaining intent")
	}
	if got, err := os.ReadFile(current); err != nil || !bytes.Equal(got, nextBytes) {
		t.Fatal("resumed registry bytes changed", err)
	}
}
