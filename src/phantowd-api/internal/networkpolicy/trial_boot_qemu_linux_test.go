// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package networkpolicy

import (
	"os"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestNetworkTrialAcrossGuestBoots(t *testing.T) {
	phase := os.Getenv("PHANTOWD_NETWORK_TRIAL_GUEST")
	if phase == "" {
		t.Skip("dedicated two-boot fixture")
	}
	const path = "/run/network-trial/journal"
	model, err := os.ReadFile("/sys/firmware/devicetree/base/model")
	var mounted, disk unix.Stat_t
	var root, data unix.Statfs_t
	if runtime.GOARCH != "arm" || err != nil || string(model) != "ARM Versatile PB\x00" ||
		unix.Statfs("/", &root) != nil || root.Flags&unix.ST_RDONLY == 0 ||
		unix.Statfs(path, &data) != nil || data.Type != unix.EXT4_SUPER_MAGIC || data.Blocks*uint64(data.Bsize) > 32<<20 ||
		unix.Stat(path, &mounted) != nil || unix.Stat("/dev/sdb", &disk) != nil || mounted.Dev != disk.Rdev {
		t.Fatal("expected a disposable Versatile PB trial disk")
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer directory.Close()
	journal, err := OpenTrialJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	now, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	switch phase {
	case "prepare":
		previous, candidate := trialPolicies()
		trial, err := NewTrial(previous, candidate, now, 5*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.Begin(trial); err != nil {
			t.Fatal(err)
		}
		_, digest, err := trial.Candidate()
		if err != nil {
			t.Fatal(err)
		}
		observed, err := trial.ObserveApplied(now, digest)
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.Advance(trial.Revision(), observed); err != nil {
			t.Fatal(err)
		}
	case "recover":
		trial, err := journal.Load()
		if err != nil || trial.Phase() != TrialApplied || trial.doc.BootID == now.BootID || now.Elapsed >= trial.doc.Deadline {
			t.Fatalf("expected a different boot while the old trial was open: %v", err)
		}
		_, digest, err := trial.Candidate()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := trial.Confirm(now, digest); err == nil {
			t.Fatal("new boot confirmed the old candidate")
		}
		fallback, err := trial.CheckRecovery(now)
		selected, selectionErr := fallback.BootPolicy()
		if err != nil || selectionErr != nil || fallback.Phase() != TrialUsePrevious || selected.Revision != 1 {
			t.Fatalf("restart failed to select the prior policy: %v %v", err, selectionErr)
		}
		if err := journal.Advance(trial.Revision(), fallback); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unknown two-boot fixture phase")
	}
}
