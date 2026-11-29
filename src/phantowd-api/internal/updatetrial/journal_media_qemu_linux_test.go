//go:build linux && qemu

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

const mediaMount = "/run/phantowd-revisionstore-media"

func requireSyntheticTrialMedia(t *testing.T) {
	t.Helper()
	if runtime.GOARCH != "arm" {
		t.Skip("dedicated synthetic ARM guest only")
	}
	commandLine, commandErr := os.ReadFile("/proc/cmdline")
	model, modelErr := os.ReadFile("/sys/firmware/devicetree/base/model")
	if commandErr != nil || len(commandLine) > 4096 ||
		!strings.Contains(" "+strings.TrimSpace(string(commandLine))+" ", " phantowd_update_trial_media=1 ") ||
		modelErr != nil || strings.TrimRight(string(model), "\x00") != "ARM Versatile PB" ||
		os.Geteuid() != 0 || os.TempDir() != mediaMount {
		t.Fatal("expected the synthetic Versatile PB trial fixture")
	}
	var fs, rootFS unix.Statfs_t
	var mount, device unix.Stat_t
	const flags = unix.ST_NOSUID | unix.ST_NODEV | unix.ST_NOEXEC
	if unix.Statfs(mediaMount, &fs) != nil || fs.Type != unix.EXT4_SUPER_MAGIC ||
		fs.Flags&(flags|unix.ST_RDONLY) != flags || fs.Bsize <= 0 ||
		fs.Blocks*uint64(fs.Bsize) > 32<<20 ||
		unix.Statfs("/", &rootFS) != nil || rootFS.Flags&unix.ST_RDONLY == 0 ||
		unix.Lstat(mediaMount, &mount) != nil || mount.Mode&unix.S_IFMT != unix.S_IFDIR ||
		unix.Stat("/dev/sdb", &device) != nil || device.Mode&unix.S_IFMT != unix.S_IFBLK ||
		mount.Dev != device.Rdev {
		t.Fatal("expected bounded synthetic ext4 under a read-only guest root")
	}
}

func fillTrialMedia(t *testing.T) string {
	t.Helper()
	filler, err := os.OpenFile(mediaMount+"/fixture-full.bin", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer filler.Close()
	t.Cleanup(func() { os.Remove(filler.Name()) })
	var fs unix.Statfs_t
	if err := unix.Statfs(mediaMount, &fs); err != nil {
		t.Fatal(err)
	}
	var offset int64
	for bytes := int64(1 << 20); bytes >= int64(fs.Bsize); bytes /= 2 {
		for offset+bytes <= 32<<20 {
			err := unix.Fallocate(int(filler.Fd()), 0, offset, bytes)
			if errors.Is(err, unix.ENOSPC) {
				break
			}
			if err != nil {
				t.Fatal("allocate synthetic media filler", err)
			}
			offset += bytes
		}
	}
	if err := filler.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Statfs(mediaMount, &fs); err != nil || fs.Bavail != 0 {
		t.Fatalf("expected zero free blocks on synthetic media: %d, %v", fs.Bavail, err)
	}
	return filler.Name()
}

func TestFullTrialMediaPreservesReview(t *testing.T) {
	requireSyntheticTrialMedia(t)
	path, directory := testDirectory(t)
	journal, err := OpenJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	initial, boot, _ := newFixture(t)
	observed, err := initial.ObserveBoot(boot)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Begin(initial); err != nil {
		t.Fatal(err)
	}
	filler := fillTrialMedia(t)
	if err := journal.Advance(initial.Revision(), observed); !errors.Is(err, revisionstore.ErrIO) {
		t.Fatalf("full media did not prevent publication: %v", err)
	}
	pendingPath := filepath.Join(path, pendingName)
	evidence, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatalf("no stage evidence after failed publication: %v", err)
	}
	if err := os.Remove(filler); err != nil {
		t.Fatal(err)
	}
	if _, err := journal.Load(); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("load admitted review state after restoring space: %v", err)
	}
	if err := journal.Advance(initial.Revision(), observed); !errors.Is(err, revisionstore.ErrReview) {
		t.Fatalf("retry admitted after restoring space: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if j, err := OpenJournal(directory); !errors.Is(err, revisionstore.ErrReview) || j != nil {
		t.Fatalf("reopen admitted review state: %v", err)
	}
	retained, err := os.ReadFile(pendingPath)
	if err != nil || string(retained) != string(evidence) {
		t.Fatalf("changed staged evidence: %v", err)
	}
	current, err := os.ReadFile(filepath.Join(path, currentName))
	if err != nil {
		t.Fatal(err)
	}
	record, err := Decode(current)
	if err != nil || record != initial {
		t.Fatalf("failed publication changed the current record: %v", err)
	}
}
