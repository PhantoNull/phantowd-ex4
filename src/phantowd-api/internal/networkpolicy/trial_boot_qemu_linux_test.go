// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package networkpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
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
	confirmed := filepath.Join(networkTrialMedia, "confirmed-address")
	expired := filepath.Join(networkTrialMedia, "expired-confirmation")
	linkIndex := filepath.Join(networkTrialMedia, "approved-link-index")
	switch phase {
	case "prepare":
		port := networkGuestTrialPort(t, "eth0")
		if err := os.WriteFile(linkIndex, []byte(strconv.FormatUint(uint64(port.IfIndex), 10)), 0600); err != nil {
			t.Fatal(err)
		}
		alias := exerciseNetworkTrialLease(t, confirmed, port)
		if output, err := exec.CommandContext(t.Context(), "ip", "addr", "del", alias.Added.String(), "dev", "eth0").CombinedOutput(); err != nil {
			t.Fatalf("release the confirmed fixture address before the next trial: %v: %s", err, output)
		}
		exerciseNetworkTrialPublicationDeadline(t, expired, port)
		pending, _ := startNetworkGuestTrial(t, path, port)
		applied, err := pending.Load()
		if err != nil || applied.Phase() != TrialApplied {
			t.Fatal("expected a live finite address before reboot", err)
		}
		if _, err := applied.observeIPv4Lease(port, alias); err != nil {
			t.Fatal("expected a live finite address before reboot", err)
		}
		writer := seedNetworkTrialFixture(t, interrupted)
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		killNetworkTrialConfirmation(t)
		verifyInterruptedNetworkConfirmation(t, interrupted)
	case "recover":
		port := networkGuestTrialPort(t, "eth1")
		originalIndex, err := os.ReadFile(linkIndex)
		if err != nil {
			t.Fatal(err)
		}
		priorIndex, err := strconv.ParseUint(string(originalIndex), 10, 32)
		if err != nil || priorIndex == 0 || uint32(priorIndex) == port.IfIndex {
			t.Fatal("expected the approved MAC at a different kernel interface index", err)
		}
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
		alias, err := trial.boundIPv4Alias(port)
		if err != nil || observePreviousIPv4State(port, alias) != nil {
			t.Fatal("the new kernel started without the original address or inherited a trial alias", err)
		}
		if err := journal.RecoverIPv4Alias(t.Context(), port); err != nil {
			t.Fatal(err)
		}
		retained, err := journal.Load()
		if err != nil || retained.Phase() != TrialUsePrevious || retained.Revision() != trial.Revision()+1 {
			t.Fatal("recovery did not durably select the original policy", err)
		}
		selected, err := retained.BootPolicy()
		if err != nil || selected.Revision != 1 || observePreviousIPv4State(port, alias) != nil {
			t.Fatal("unconfirmed replay changed the original address", err)
		}
		expiredJournal := openNetworkTrialFixture(t, expired)
		expiredRecord, err := expiredJournal.Load()
		if err != nil || expiredRecord.Phase() != TrialUsePrevious || expiredRecord.doc.BootID == now.BootID {
			t.Fatal("new boot did not retain the expired confirmation decision", err)
		}
		if err := expiredJournal.RecoverIPv4Alias(t.Context(), port); err != nil {
			t.Fatal("new boot did not preserve the original address after expiration", err)
		}
		t.Log("ARMv5 IPv4 confirmation expiry survived a new boot with the original address")
		replayConfirmedGuestAddress(t, confirmed, port, now)
		verifyInterruptedNetworkConfirmation(t, interrupted)
		fmt.Println("PHANTOWD_NETWORK_TRIAL_KERNEL_REPLAY port=reindexed original=retained unconfirmed=absent confirmed=permanent")
	default:
		t.Fatal("unknown two-boot fixture phase")
	}
}

func networkGuestTrialPort(t *testing.T, name string) IPv4TrialPort {
	t.Helper()
	link, err := net.InterfaceByName(name)
	expectedMAC := [6]byte{0x52, 0x54, 0, 0x12, 0x34, 1}
	if err != nil || !portMACMatches(*link, expectedMAC) {
		t.Fatal("expected the isolated Versatile PB trial interface", err)
	}
	return IPv4TrialPort{Slot: "lan-1", IfIndex: uint32(link.Index), MAC: expectedMAC}
}

func startNetworkGuestTrial(t *testing.T, path string, port IPv4TrialPort) (*TrialJournal, IPv4TrialProposal) {
	t.Helper()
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
	return journal, proposal
}

func exerciseNetworkTrialPublicationDeadline(t *testing.T, path string, port IPv4TrialPort) {
	t.Helper()
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal := openNetworkTrialFixture(t, path)
	previous, candidate := linkTrialPolicies()
	applied, err := journal.StageIPv4Alias(t.Context(), previous, candidate, port, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := applied.boundIPv4Alias(port)
	if err != nil {
		t.Fatal(err)
	}
	_, digest, err := applied.Candidate()
	if err != nil {
		t.Fatal(err)
	}
	pauseReached := false
	journal.store.PauseAfterRenameForQEMU(func() {
		if pauseReached {
			return
		}
		pauseReached = true
		now, err := ReadTrialClock()
		if err != nil || now.BootID != applied.doc.BootID || now.Elapsed >= applied.doc.Deadline {
			t.Fatal("expected a live boot and deadline at the confirmation rename", err)
		}
		time.Sleep(applied.doc.Deadline - now.Elapsed)
	})
	result, err := journal.ConfirmIPv4Alias(port, alias.Added.Addr(), digest)
	if !pauseReached || result.Phase() != TrialUsePrevious || !errors.Is(err, ErrTrial) {
		t.Fatal("expired confirmation did not preserve the previous address", result.Phase(), err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openNetworkTrialFixture(t, path)
	retained, err := reopened.Load()
	if err != nil || retained.Phase() != TrialUsePrevious || retained.Revision() != result.Revision() {
		t.Fatal("reopen did not retain the previous policy decision", retained.Phase(), err)
	}
	if err := reopened.RecoverIPv4Alias(t.Context(), port); err != nil {
		t.Fatal("original address was lost or expired lease was promoted", err)
	}
	t.Log("ARMv5 IPv4 confirmation expired during publication: previous address retained and candidate absent")
}

func exerciseNetworkTrialLease(t *testing.T, path string, port IPv4TrialPort) IPv4Alias {
	t.Helper()
	journal, proposal := startNetworkGuestTrial(t, path, port)
	previous, candidate := linkTrialPolicies()
	applied, err := journal.Load()
	if err != nil || applied.Phase() != TrialApplied {
		t.Fatal("missing observed lease", err)
	}
	assertPhase := func(phase TrialPhase) {
		t.Helper()
		got, err := journal.ProposalStatus(proposal, port)
		if err != nil || got.Phase != phase {
			t.Fatalf("live address status %q, want %q: %v", got.Phase, phase, err)
		}
		if phase == TrialApplied {
			if got.RemainingSeconds == nil || *got.RemainingSeconds > got.WindowSeconds {
				t.Fatal("an applied address must report a bounded lease sample")
			}
		} else if got.RemainingSeconds != nil {
			t.Fatal("a lease sample is only valid for an applied trial")
		}
	}
	assertReview := func() {
		t.Helper()
		if got, err := journal.ProposalStatus(proposal, port); !errors.Is(err, ErrIPv4TrialReconciliation) || got.Valid() {
			t.Fatal("inconsistent guest lease was accepted", err)
		}
	}
	assertPhase(TrialApplied)
	clock, err := ReadTrialClock()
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
		if output, err := exec.CommandContext(t.Context(), "ip", "addr", action, prefix.String(), "dev", "eth0").CombinedOutput(); err != nil {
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
	return alias
}

func replayConfirmedGuestAddress(t *testing.T, path string, port IPv4TrialPort, now TrialClock) {
	t.Helper()
	journal := openNetworkTrialFixture(t, path)
	confirmed, err := journal.Load()
	if err != nil || confirmed.Phase() != TrialConfirmed || confirmed.doc.BootID == now.BootID {
		t.Fatal("expected a committed address from the previous kernel", err)
	}
	alias, err := confirmed.boundIPv4Alias(port)
	if err != nil || observePreviousIPv4State(port, alias) != nil {
		t.Fatal("confirmed replay did not begin with only the original address", err)
	}
	if err := journal.RecoverIPv4Alias(t.Context(), port); err != nil {
		t.Fatal("replay did not restore the confirmed address on the reindexed port", err)
	}
	if _, err := confirmed.observeIPv4Lease(port, alias); err != nil {
		t.Fatal("replay did not retain the original address and restore the permanent route-neutral alias", err)
	}
	saved, err := journal.Load()
	if err != nil || saved.Phase() != TrialConfirmed || saved.Revision() != confirmed.Revision() {
		t.Fatal("live replay changed the already confirmed journal", err)
	}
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
