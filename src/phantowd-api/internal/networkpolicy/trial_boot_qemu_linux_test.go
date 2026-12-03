// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package networkpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

const networkTrialMedia = "/run/phantowd-revisionstore-media"
const networkTrialGuestEnv = "PHANTOWD_NETWORK_TRIAL_GUEST"

func requireNetworkTrialMedia(t *testing.T) {
	t.Helper()
	model, err := os.ReadFile("/sys/firmware/devicetree/base/model")
	var mounted, disk unix.Stat_t
	var root, data unix.Statfs_t
	if runtime.GOARCH != "arm" || err != nil || string(model) != "ARM Versatile PB\x00" ||
		unix.Statfs("/", &root) != nil || root.Flags&unix.ST_RDONLY == 0 ||
		unix.Statfs(networkTrialMedia, &data) != nil || data.Type != unix.EXT4_SUPER_MAGIC || data.Blocks*uint64(data.Bsize) > 32<<20 ||
		unix.Stat(networkTrialMedia, &mounted) != nil || unix.Stat("/dev/sdb", &disk) != nil || mounted.Dev != disk.Rdev {
		t.Fatal("expected a disposable Versatile PB trial disk")
	}
}

func openNetworkTrialFixture(t *testing.T, path string) *TrialJournal {
	t.Helper()
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directory.Close() })
	journal, err := OpenTrialJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	return journal
}

func seedNetworkTrialFixture(t *testing.T, path string) *TrialJournal {
	t.Helper()
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal := openNetworkTrialFixture(t, path)
	now, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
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
	return journal
}

func TestNetworkTrialAcrossGuestBoots(t *testing.T) {
	phase := os.Getenv(networkTrialGuestEnv)
	if phase == "" {
		t.Skip("dedicated two-boot fixture")
	}
	requireNetworkTrialMedia(t)
	path := filepath.Join(networkTrialMedia, "network-trial")
	interrupted := filepath.Join(networkTrialMedia, "interrupted-confirmation")
	switch phase {
	case "prepare":
		exerciseNetworkTrialLease(t)
		seedNetworkTrialFixture(t, path)
		writer := seedNetworkTrialFixture(t, interrupted)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		killNetworkTrialConfirmation(t)
		verifyInterruptedNetworkConfirmation(t, interrupted)
	case "recover":
		journal := openNetworkTrialFixture(t, path)
		now, err := ReadTrialClock()
		if err != nil {
			t.Fatal(err)
		}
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
		retained, err := journal.Load()
		if err != nil || retained.Phase() != TrialUsePrevious || retained.Revision() != fallback.Revision() {
			t.Fatal("previous selection was not retained", err)
		}
		verifyInterruptedNetworkConfirmation(t, interrupted)
	default:
		t.Fatal("unknown two-boot fixture phase")
	}
}

func exerciseNetworkTrialLease(t *testing.T) {
	t.Helper()
	link, err := net.InterfaceByName("eth0")
	expectedMAC := [6]byte{0x52, 0x54, 0, 0x12, 0x34, 1}
	if err != nil || !portMACMatches(*link, expectedMAC) {
		t.Fatal("expected the isolated Versatile PB trial interface", err)
	}
	port := IPv4TrialPort{Slot: "lan-1", IfIndex: uint32(link.Index), MAC: expectedMAC}
	path := filepath.Join(t.TempDir(), "live-lease")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal := openNetworkTrialFixture(t, path)
	previous, candidate := linkTrialPolicies()
	const window = 30 * time.Second
	input, err := json.Marshal(struct {
		Format        string `json:"format"`
		Previous      Policy `json:"previous"`
		Candidate     Policy `json:"candidate"`
		WindowSeconds uint16 `json:"window_seconds"`
	}{ipv4TrialProposalFormat, previous, candidate, uint16(window / time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	clock, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := DecodeIPv4TrialProposal(bytes.NewReader(input), clock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := journal.StartProposal(t.Context(), proposal, port, proposal.offer.Previous.Addr(), proposal.digest); err != nil {
		t.Fatal("could not start the finite guest lease", err)
	}
	applied, err := journal.Load()
	if err != nil || applied.Phase() != TrialApplied {
		t.Fatal("missing observed lease", err)
	}
	assertPhase := func(phase TrialPhase) {
		t.Helper()
		if got, err := journal.ProposalStatus(proposal, port); err != nil || got.Phase != phase {
			t.Fatalf("live address status %q, want %q: %v", got.Phase, phase, err)
		}
	}
	assertReview := func() {
		t.Helper()
		if got, err := journal.ProposalStatus(proposal, port); !errors.Is(err, ErrIPv4TrialReconciliation) || got.Valid() {
			t.Fatal("inconsistent guest lease was accepted", err)
		}
	}
	assertPhase(TrialApplied)
	clock, err = ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	finite, err := NewTrial(previous, candidate, clock, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	permanent, err := applied.Confirm(clock, proposal.digest)
	if err != nil {
		t.Fatal(err)
	}
	prefix := proposal.offer.Candidate
	replaceLease := func(trial Trial) {
		t.Helper()
		if err := updateIPv4Alias(trial, port.IfIndex, prefix, false); err != nil {
			t.Fatal("could not change the test lease", err)
		}
	}
	replaceLease(permanent)
	assertReview()
	replaceLease(finite)
	if _, err := journal.ConfirmIPv4Alias(port, prefix.Addr(), proposal.digest); err != nil {
		t.Fatal("expected promotion after restoring the bounded lease", err)
	}
	assertPhase(TrialConfirmed)
	replaceLease(finite)
	assertReview()
	if err := journal.RecoverIPv4Alias(t.Context(), port); err != nil {
		t.Fatal("replay did not restore the permanent lifetime", err)
	}
	assertPhase(TrialConfirmed)
	changeAlias := func(action string) {
		t.Helper()
		if output, err := exec.CommandContext(t.Context(), "ip", "addr", action, prefix.String(), "dev", link.Name).CombinedOutput(); err != nil {
			t.Fatalf("change the disposable guest address: %v: %s", err, output)
		}
	}
	changeAlias("del")
	changeAlias("add")
	assertReview()
	if err := journal.RecoverIPv4Alias(t.Context(), port); !errors.Is(err, ErrIPv4TrialReconciliation) {
		t.Fatal("replay accepted an existing address with unapproved route flags", err)
	}
	alias, err := applied.boundIPv4Alias(port)
	if err != nil {
		t.Fatal(err)
	}
	if err := observeIPv4Alias(port, alias, true); err != nil {
		t.Fatal("review changed the original or the existing address", err)
	}
	assertReview()
	changeAlias("del")
	if err := journal.RecoverIPv4Alias(t.Context(), port); err != nil {
		t.Fatal("replay did not restore the confirmed address after the mismatch was cleared", err)
	}
	assertPhase(TrialConfirmed)
	t.Log("ARMv5 IPv4 lease verified: finite trial, permanent confirmation, drift refusal and replay")
	t.Log("ARMv5 IPv4 route flags verified: drift preserved, original address retained, absent alias restored")
}

func killNetworkTrialConfirmation(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNetworkTrialConfirmationWriterForQEMU$")
	cmd.Env = append(os.Environ(), networkTrialGuestEnv+"=confirm-writer")
	output, err := cmd.CombinedOutput()
	var exited *exec.ExitError
	if !errors.As(err, &exited) || ctx.Err() != nil {
		t.Fatalf("confirmation writer did not reach the post-rename kill: %v\n%s", err, output)
	}
	status, ok := exited.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL || string(output) != "network trial confirmation renamed\n" {
		t.Fatalf("confirmation writer did not stop at the post-rename barrier: %v\n%s", err, output)
	}
}

func TestNetworkTrialConfirmationWriterForQEMU(t *testing.T) {
	if os.Getenv(networkTrialGuestEnv) != "confirm-writer" {
		t.Skip("dedicated post-rename fixture")
	}
	requireNetworkTrialMedia(t)
	journal := openNetworkTrialFixture(t, filepath.Join(networkTrialMedia, "interrupted-confirmation"))
	trial, err := journal.Load()
	if err != nil || trial.Phase() != TrialApplied {
		t.Fatal("missing observed candidate", err)
	}
	now, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := trial.Candidate()
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := trial.Confirm(now, digest)
	if err != nil {
		t.Fatal(err)
	}
	journal.store.PauseAfterRenameForQEMU(func() {
		if _, err := os.Stdout.WriteString("network trial confirmation renamed\n"); err != nil {
			t.Fatal(err)
		}
		if err := unix.Kill(unix.Getpid(), unix.SIGKILL); err != nil {
			t.Fatal(err)
		}
		t.Fatal("confirmation writer survived SIGKILL")
	})
	t.Fatalf("confirmation returned before the crash barrier: %v", journal.Advance(trial.Revision(), confirmed))
}

func verifyInterruptedNetworkConfirmation(t *testing.T, path string) {
	t.Helper()
	file, err := os.Open(filepath.Join(path, "network-trial.json"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := decodeTrial(file)
	if err := errors.Join(err, file.Close()); err != nil || record.Phase() != TrialConfirmed || record.Revision() != 3 {
		t.Fatal("replacement lacks the interrupted confirmation", err)
	}
	intent, err := os.Lstat(filepath.Join(path, "network-trial.intent"))
	if err != nil || !intent.Mode().IsRegular() || intent.Size() != 0 {
		t.Fatal("missing retained publication intent", err)
	}
	if _, err := os.Lstat(filepath.Join(path, "network-trial.pending")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("interruption occurred before replacement", err)
	}
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if journal, err := OpenTrialJournal(dir); journal != nil || !errors.Is(err, revisionstore.ErrReview) {
		if journal != nil {
			_ = journal.Close()
		}
		t.Fatal("retained intent did not block replay on reopen", err)
	}
}
