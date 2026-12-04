// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

func TestRC0NFSRecoveryResumesOnlyUnboundMonitorPreparation(t *testing.T) {
	if os.Geteuid() != 0 || checkRC0NFSMonitorIdentity() != nil {
		t.Skip("requires root and the qualified monitor account")
	}
	cases := []struct {
		name     string
		phase    string
		counter  uint32
		journal  bool
		unknown  bool
		rejected bool
	}{
		{name: "untouched"},
		{name: "workspace-created", phase: "workspace"},
		{name: "stage-created-with-one-child", phase: "stage"},
		{name: "monitor-published", phase: "published"},
		{name: "counter-published", phase: "published", counter: 5},
		{name: "journal-directory-created", phase: "published", counter: 5, journal: true},
		{name: "orphan-journal", journal: true, rejected: true},
		{name: "journal-before-monitor", phase: "workspace", journal: true, rejected: true},
		{name: "journal-before-counter", phase: "published", journal: true, rejected: true},
		{name: "journal-during-staging", phase: "stage", journal: true, rejected: true},
		{name: "unrelated-counter", phase: "published", counter: 7, rejected: true},
		{name: "unexpected-workspace-role", phase: "workspace", unknown: true, rejected: true},
		{name: "populated-provisioning-queue", phase: "stage", unknown: true, rejected: true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			path := t.TempDir()
			if err := os.Chmod(path, 0700); err != nil {
				t.Fatal(err)
			}
			root, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			var fs unix.Statfs_t
			if err := unix.Fstatfs(int(root.Fd()), &fs); err != nil {
				t.Fatal(err)
			}
			if fs.Type != unix.EXT4_SUPER_MAGIC {
				t.Skip("requires ext4 temporary storage")
			}
			intent := nfsowner.RecoveryIntent{
				Format: nfsowner.RecoveryIntentFormat, Installation: "00112233445566778899aabbccddeeff",
				PolicyRevision: 7, PolicyDigest: strings.Repeat("a", 64), Evidence: strings.Repeat("b", 64),
				Counter: 3, NextCounter: 5, Peers: []nfsowner.RecoveryIntentPeer{
					{Address: netip.MustParseAddr("192.0.2.2"), Record: []byte("reviewed private fixture peer")},
				},
			}
			encoded, err := nfsowner.EncodeRecoveryIntent(intent)
			if err != nil {
				t.Fatal(err)
			}
			if err := nfsowner.PublishRecoveryIntent(ctx, root, encoded); err != nil {
				t.Fatal(err)
			}
			intentAt, err := checkRC0NFSRecoveryIntent(root, encoded)
			if err != nil {
				t.Fatal(err)
			}

			active := filepath.Join(path, rc0NFSRecoveryActiveRole)
			if test.phase != "" {
				if err := os.Mkdir(active, 0700); err != nil {
					t.Fatal(err)
				}
			}
			switch test.phase {
			case "published":
				work, err := os.Open(active)
				if err != nil {
					t.Fatal(err)
				}
				defer work.Close()
				if err := provisionRC0NFSState(ctx, work, false); err != nil {
					t.Fatal(err)
				}
				if test.counter != 0 {
					monitor, err := os.Open(filepath.Join(active, rc0NFSStateRole))
					if err != nil {
						t.Fatal(err)
					}
					defer monitor.Close()
					if err := nfsowner.PublishRecoveryCounter(ctx, monitor, test.counter); err != nil {
						t.Fatal(err)
					}
				}
			case "stage":
				if err := os.MkdirAll(filepath.Join(active, rc0NFSStateStage, "sm"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if test.unknown {
				unexpected := active
				if test.phase == "stage" {
					unexpected = filepath.Join(active, rc0NFSStateStage, "sm")
				}
				if err := os.WriteFile(filepath.Join(unexpected, "unknown"), []byte("retain"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if test.journal {
				if err := os.Mkdir(filepath.Join(path, nfsowner.RecoveryDeliveryRole), 0700); err != nil {
					t.Fatal(err)
				}
			}
			journal, err := nfsowner.ObserveRecoveryDeliveryPreparation(ctx, root)
			if err != nil {
				t.Fatal(err)
			}
			err = checkRC0NFSRecoveryPreparation(ctx, root, journal, intent.NextCounter)
			if test.rejected {
				if err == nil {
					t.Fatal("inconsistent preparation could become a delivery writer")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			boot := rc0NFSRecoveryBoot{root: root, intent: intent, intentAt: intentAt}
			defer boot.close()
			if err := boot.prepareMonitor(ctx); err != nil {
				t.Fatal(err)
			}
			if err := checkRC0NFSRecoveryPreparation(ctx, root, journal, intent.NextCounter); err != nil {
				t.Fatal(err)
			}
			boot.journal, err = nfsowner.StartRecoveryDelivery(ctx, root, intent)
			if err != nil {
				t.Fatal(err)
			}
			summary, err := boot.journal.Summary(ctx)
			if err != nil || summary != (nfsowner.RecoveryDeliverySummary{Unattempted: 1}) {
				t.Fatalf("resumed preparation did not bind a new empty journal: %+v, %v", summary, err)
			}
		})
	}
}
