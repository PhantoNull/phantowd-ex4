// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

func TestFirstProposalRequiresOriginalIPv4BeforeOfferingTrial(t *testing.T) {
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal := openTrialJournalAt(t, path)
	clock, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	previous, candidate := linkTrialPolicies()
	data, err := json.Marshal(map[string]any{
		"format": ipv4TrialProposalFormat, "window_seconds": 60,
		"previous": previous, "candidate": candidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	proposal, err := DecodeIPv4TrialProposal(bytes.NewReader(data), clock)
	if err != nil {
		t.Fatal(err)
	}
	// An interface index of zero cannot identify a live link.
	port := IPv4TrialPort{Slot: "lan-1", MAC: [6]byte{0x02, 0, 0, 0, 0, 1}}
	if got, err := journal.ProposalStatus(proposal, port); !errors.Is(err, ErrIPv4TrialReconciliation) || got.Valid() {
		t.Fatalf("an unverified previous address produced an offer: %+v %v", got, err)
	}
	offer := proposal.Offer()
	if got, err := journal.StartProposal(t.Context(), proposal, port, offer.Previous.Addr(), proposal.digest); !errors.Is(err, ErrIPv4TrialReconciliation) || got.Valid() {
		t.Fatalf("an unverified previous address allowed a start: %+v %v", got, err)
	}
	if _, err := journal.Load(); !errors.Is(err, revisionstore.ErrNotInitialized) {
		t.Fatalf("refusal changed the empty journal: %v", err)
	}
}

func TestProposalStatusBindsRetainedWindowAndPort(t *testing.T) {
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal := openTrialJournalAt(t, path)
	clock, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	previous, candidate := linkTrialPolicies()
	const window = 60 * time.Second
	trial, err := NewTrial(previous, candidate, clock, window)
	if err != nil {
		t.Fatal(err)
	}
	trial.doc.PortMAC = "02:00:00:00:00:01"
	if err := journal.Begin(trial); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTrialJournalAt(t, path)
	port := IPv4TrialPort{Slot: "lan-1", IfIndex: 1, MAC: [6]byte{0x02, 0, 0, 0, 0, 1}}
	decode := func(duration time.Duration) IPv4TrialProposal {
		t.Helper()
		data, err := json.Marshal(map[string]any{
			"format": ipv4TrialProposalFormat, "window_seconds": int(duration / time.Second),
			"previous": previous, "candidate": candidate,
		})
		if err != nil {
			t.Fatal(err)
		}
		proposal, err := DecodeIPv4TrialProposal(bytes.NewReader(data), clock)
		if err != nil {
			t.Fatal(err)
		}
		return proposal
	}
	approved := decode(window)
	if got, err := reopened.ProposalStatus(approved, port); err != nil || got.Phase != TrialPending || !got.Valid() {
		t.Fatalf("the original proposal did not match its journal: %+v %v", got, err)
	}
	for _, changed := range []time.Duration{window - time.Second, window + time.Second} {
		proposal := decode(changed)
		if proposal.Offer().CandidateSHA256 != approved.Offer().CandidateSHA256 {
			t.Fatal("test duration change unexpectedly changed the candidate policy")
		}
		if got, err := reopened.ProposalStatus(proposal, port); !errors.Is(err, ErrTrial) || got.Valid() {
			t.Fatalf("the changed window read as the original trial: %+v %v", got, err)
		}
	}
	port.MAC[5] = 2
	if got, err := reopened.ProposalStatus(approved, port); !errors.Is(err, ErrTrial) || got.Valid() {
		t.Fatalf("the changed port read as the original trial: %+v %v", got, err)
	}
	if retained, err := reopened.Load(); err != nil || retained.Phase() != TrialPending || retained.Revision() != trial.Revision() ||
		retained.doc.Deadline != trial.doc.Deadline || retained.doc.PortMAC != trial.doc.PortMAC {
		t.Fatalf("a proposal observation changed the retained trial: %+v %v", retained, err)
	}
}

func TestNetworkTrialJournalRetainsTheLastConfirmedPolicy(t *testing.T) {
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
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
	first, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	previous, candidate := trialPolicies()
	pending, err := NewTrial(previous, candidate, first, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Begin(pending); err != nil {
		t.Fatal(err)
	}
	if competing, err := OpenTrialJournal(directory); !errors.Is(err, revisionstore.ErrBusy) || competing != nil {
		t.Fatalf("second writer acquired the journal: %v", err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenTrialJournal(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	pending, err = reopened.Load()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := pending.BootPolicy()
	if err != nil || policy.Revision != previous.Revision {
		t.Fatalf("unconfirmed candidate selected on reopen: %v", err)
	}
	_, digest, err := pending.Candidate()
	if err != nil {
		t.Fatal(err)
	}
	second, err := ReadTrialClock()
	if err != nil || first.BootID != second.BootID || second.Elapsed < first.Elapsed {
		t.Fatalf("unstable Linux boot clock: %v", err)
	}
	applied, err := pending.ObserveApplied(second, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Advance(pending.Revision(), applied); err != nil {
		t.Fatal(err)
	}
	confirmed, err := applied.Confirm(second, digest)
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Advance(pending.Revision(), confirmed); !errors.Is(err, revisionstore.ErrConflict) {
		t.Fatalf("stale confirmation write accepted: %v", err)
	}
	if err := reopened.Advance(applied.Revision(), confirmed); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(path, "network-trial.json")
	confirmedBytes, err := os.ReadFile(current)
	if err != nil {
		t.Fatal(err)
	}
	unknown := filepath.Join(path, "retained-review")
	evidence := []byte("unrecognized publication evidence")
	if err := os.WriteFile(unknown, evidence, 0600); err != nil {
		t.Fatal(err)
	}
	if record, err := reopened.Load(); !errors.Is(err, revisionstore.ErrReview) || record.Revision() != 0 {
		t.Errorf("live journal accepted an unfamiliar entry: revision=%d err=%v", record.Revision(), err)
	}
	if err := reopened.RecoverIPv4Alias(t.Context(), IPv4TrialPort{}); !errors.Is(err, revisionstore.ErrReview) {
		t.Errorf("startup recovery entered IPv4 replay with unfamiliar evidence: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	if journal, err := OpenTrialJournal(directory); !errors.Is(err, revisionstore.ErrReview) || journal != nil {
		if journal != nil {
			_ = journal.Close()
		}
		t.Errorf("restart accepted an unfamiliar entry: %v", err)
	}
	for name, want := range map[string][]byte{current: confirmedBytes, unknown: evidence} {
		got, err := os.ReadFile(name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("journal review changed %s: %v", filepath.Base(name), err)
		}
	}
	if err := os.Remove(unknown); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(path, "network-trial.intent")
	if _, err := os.Lstat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("completed journal retained an intent: %v", err)
	}
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if reopened, err := OpenTrialJournal(directory); !errors.Is(err, revisionstore.ErrReview) || reopened != nil {
		t.Fatalf("restart ignored a retained intent: %v", err)
	}
}
