// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const recoveryTestBoot = "8f5c2dba-6d63-4993-83d6-3bbbcd96c1b2"
const recoveryTestLaterBoot = "9f5c2dba-6d63-4993-83d6-3bbbcd96c1b2"

func recoveryTestWorkspace(t *testing.T) (*os.File, RecoveryIntent) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root to publish private recovery records")
	}
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	work, err := os.Open(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = work.Close() })
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(work.Fd()), &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC {
		t.Skip("requires a temporary directory on ext4")
	}
	intent := RecoveryIntent{
		Format: RecoveryIntentFormat, Installation: "00112233445566778899aabbccddeeff",
		PolicyRevision: 7, PolicyDigest: strings.Repeat("a", 64),
		Evidence: strings.Repeat("b", 64), Counter: 3, NextCounter: 5,
		Peers: []RecoveryIntentPeer{
			{Address: netip.MustParseAddr("192.0.2.2"), Record: []byte("first reviewed peer")},
			{Address: netip.MustParseAddr("198.51.100.2"), Record: []byte("second reviewed peer")},
		},
	}
	data, err := EncodeRecoveryIntent(intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := PublishRecoveryIntent(context.Background(), work, data); err != nil {
		t.Fatal(err)
	}
	return work, intent
}

func TestRecoveryDeliveryDurablePeerOutcomes(t *testing.T) {
	work, intent := recoveryTestWorkspace(t)
	ctx := context.Background()
	open := func(boot string) *RecoveryDelivery {
		t.Helper()
		delivery, err := openRecoveryDelivery(ctx, work, intent, boot)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = delivery.Close() })
		return delivery
	}
	expect := func(delivery *RecoveryDelivery, want RecoveryDeliverySummary) {
		t.Helper()
		got, err := delivery.Summary(ctx)
		if err != nil || got != want {
			t.Fatalf("delivery summary = %+v, %v; want %+v", got, err, want)
		}
	}
	first, second := intent.Peers[0].Address, intent.Peers[1].Address
	delivery := open(recoveryTestBoot)
	expect(delivery, RecoveryDeliverySummary{Unattempted: 2})
	if concurrent, err := openRecoveryDelivery(ctx, work, intent, recoveryTestBoot); !errors.Is(err, ErrReviewRequired) || concurrent != nil {
		t.Fatalf("second writer was admitted: %v", err)
	}
	if _, err := delivery.Begin(ctx, netip.MustParseAddr("203.0.113.1")); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("unknown peer attempt = %v", err)
	}
	pending, err := delivery.Begin(ctx, first)
	if err != nil {
		t.Fatal(err)
	}
	expect(delivery, RecoveryDeliverySummary{Unattempted: 1, Uncertain: 1})
	if err := delivery.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := open(recoveryTestBoot)
	expect(reopened, RecoveryDeliverySummary{Unattempted: 1, Uncertain: 1})
	if _, err := reopened.Begin(ctx, first); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("unsettled notification did not fence a resend: %v", err)
	}
	if err := reopened.Acknowledge(ctx, pending); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("old notification attempt admitted an acknowledgement: %v", err)
	}
	active, err := reopened.Begin(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	copied := *active
	if err := reopened.Acknowledge(ctx, &copied); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("copied notification attempt admitted an acknowledgement: %v", err)
	}
	if err := reopened.Acknowledge(ctx, active); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	confirmed := open(recoveryTestBoot)
	expect(confirmed, RecoveryDeliverySummary{Uncertain: 1, Acknowledged: 1})
	if _, err := confirmed.Begin(ctx, second); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("acknowledged notification admitted a resend: %v", err)
	}
	if err := confirmed.Close(); err != nil {
		t.Fatal(err)
	}
	later := open(recoveryTestLaterBoot)
	expect(later, RecoveryDeliverySummary{Uncertain: 1, Acknowledged: 1, PreviousBoot: true})
	if _, err := later.Begin(ctx, second); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("different boot admitted the same counter: %v", err)
	}
}

func TestRecoveryDeliveryRejectsForeignEvidence(t *testing.T) {
	work, intent := recoveryTestWorkspace(t)
	ctx := context.Background()
	foreign := intent
	foreign.Evidence = strings.Repeat("c", 64)
	if _, err := openRecoveryDelivery(ctx, work, foreign, recoveryTestBoot); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("different intent admitted: %v", err)
	}
	delivery, err := openRecoveryDelivery(ctx, work, intent, recoveryTestBoot)
	if err != nil {
		t.Fatal(err)
	}
	defer delivery.Close()
	attempt, err := delivery.Begin(ctx, intent.Peers[0].Address)
	if err != nil {
		t.Fatal(err)
	}
	if err := delivery.Acknowledge(ctx, attempt); err != nil {
		t.Fatal(err)
	}
	stage := filepath.Join(work.Name(), RecoveryDeliveryRole)
	foreignRole := filepath.Join(stage, "unknown")
	if err := os.WriteFile(foreignRole, []byte("unrecognized role"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := delivery.Summary(ctx); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("unknown journal role accepted: %v", err)
	}
	if err := os.Remove(foreignRole); err != nil {
		t.Fatal(err)
	}
	ackPath := filepath.Join(stage, "000.ack")
	ack, err := os.ReadFile(ackPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ackPath); err != nil {
		t.Fatal(err)
	}
	if _, err := delivery.Summary(ctx); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("acknowledged peer was rolled back to uncertain: %v", err)
	}
	if err := os.WriteFile(ackPath, ack, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(stage, "000.attempt")); err != nil {
		t.Fatal(err)
	}
	if err := delivery.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openRecoveryDelivery(ctx, work, intent, recoveryTestBoot); !errors.Is(err, ErrReviewRequired) {
		t.Fatalf("acknowledgement without attempt accepted: %v", err)
	}
}

func TestInspectRecoveryDeliveryDoesNotArmAndBindsEachOutcome(t *testing.T) {
	ctx := t.Context()
	want := RecoveryDeliverySummary{PreviousBoot: true, Unattempted: 1, Uncertain: 1}
	var earlier string
	for index := range 2 {
		work, intent := recoveryTestWorkspace(t)
		if _, _, err := InspectRecoveryDelivery(ctx, work, intent); !errors.Is(err, ErrReviewRequired) {
			t.Fatalf("missing journal inspection: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(work.Name(), RecoveryDeliveryRole)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("inspection published a missing journal")
		}
		writer, err := openRecoveryDelivery(ctx, work, intent, recoveryTestBoot)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Begin(ctx, intent.Peers[index].Address); err != nil {
			writer.Close()
			t.Fatal(err)
		}
		if _, _, err := InspectRecoveryDelivery(ctx, work, intent); !errors.Is(err, ErrReviewRequired) {
			writer.Close()
			t.Fatalf("inspection admitted a live writer: %v", err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		got, digest, err := InspectRecoveryDelivery(ctx, work, intent)
		if err != nil || got != want || len(digest) != 64 || earlier == digest {
			t.Fatalf("inspection ignored the earlier boot or swapped outcomes: %+v, %v", got, err)
		}
		stable, repeated, err := InspectRecoveryDelivery(ctx, work, intent)
		if err != nil || stable != want || repeated != digest {
			t.Fatal("inspection changed the retained outcome")
		}
		earlier = digest
	}
}

func TestStartRecoveryDeliveryRefusesAnExistingBootBinding(t *testing.T) {
	work, intent := recoveryTestWorkspace(t)
	ctx := t.Context()
	footprint, err := ObserveRecoveryDeliveryPreparation(ctx, work)
	if err != nil || footprint != RecoveryDeliveryAbsent {
		t.Fatalf("new journal footprint: %v, %v", footprint, err)
	}
	if err := os.Mkdir(filepath.Join(work.Name(), RecoveryDeliveryRole), 0700); err != nil {
		t.Fatal(err)
	}
	footprint, err = ObserveRecoveryDeliveryPreparation(ctx, work)
	if err != nil || footprint != RecoveryDeliveryEmpty {
		t.Fatalf("empty journal footprint: %v, %v", footprint, err)
	}
	first, err := StartRecoveryDelivery(ctx, work, intent)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	footprint, err = ObserveRecoveryDeliveryPreparation(ctx, work)
	if err != nil || footprint != RecoveryDeliveryHasEntries {
		t.Fatalf("bound journal footprint: %v, %v", footprint, err)
	}
	if again, err := StartRecoveryDelivery(ctx, work, intent); !errors.Is(err, ErrReviewRequired) || again != nil {
		t.Fatalf("startup reopened a bound journal: %v", err)
	}
	summary, _, err := InspectRecoveryDelivery(ctx, work, intent)
	if err != nil || summary != (RecoveryDeliverySummary{Unattempted: len(intent.Peers)}) {
		t.Fatalf("startup refusal changed the binding: %+v, %v", summary, err)
	}
}
