// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

func TestRC0NFSRetryAdoptionResumesEveryMove(t *testing.T) {
	const olderBoot = "8f5c2dba-6d63-4993-83d6-3bbbcd96c1b2"
	policy := []byte(promotionTestPolicy)
	desired, err := naspolicy.Decode(bytes.NewReader(policy))
	if err != nil {
		t.Fatal(err)
	}
	testCases := []struct {
		name    string
		moved   int
		changed string
	}{
		{name: "sealed"},
		{name: "shadow-moved", moved: 1},
		{name: "intent-moved", moved: 2},
		{name: "journal-moved", moved: 3},
		{name: "exchanged", moved: 4},
		{name: "installed", moved: 5},
		{name: "sealed-journal-changed", changed: "journal"},
		{name: "shadow-moved-journal-changed", moved: 1, changed: "journal"},
		{name: "intent-moved-journal-changed", moved: 2, changed: "journal"},
		{name: "shadow-moved-shadow-changed", moved: 1, changed: "shadow"},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			root, _, initial := prepareNFSPromotionTest(t, false)
			bootID, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
			if err != nil {
				t.Fatal(err)
			}
			currentBoot := bytes.TrimSpace(bootID)
			for _, name := range []string{"boot", "000.attempt"} {
				path := filepath.Join(root.Name(), nfsowner.RecoveryDeliveryRole, name)
				raw, err := os.ReadFile(path)
				if err != nil || bytes.Count(raw, currentBoot) != 1 {
					t.Fatalf("fixture delivery receipt has no current boot: %v", err)
				}
				if err := os.WriteFile(path, bytes.ReplaceAll(raw, currentBoot, []byte(olderBoot)), 0600); err != nil {
					t.Fatal(err)
				}
			}
			boot := rc0BootPlan{Installation: promotionTestInstallation, PolicySHA256: fmt.Sprintf("%x", sha256.Sum256(policy))}
			report := rc0NFSRecoveryReview{PolicyRevision: desired.Revision, PolicyDigest: boot.PolicySHA256}
			if err := reviewRC0NFSRetry(ctx, root, desired.FileServices.NFS, boot.Installation, "", &report); err != nil {
				t.Fatal(err)
			}
			boot.NFSRecoverySHA256 = report.Evidence
			if err := reviewRC0NFSRetry(ctx, root, desired.FileServices.NFS, boot.Installation, report.Evidence, &report); err != nil {
				t.Fatal(err)
			}
			plan, err := readRC0NFSRetryPlan(root, boot.NFSRecoverySHA256, boot.Installation)
			if err != nil {
				t.Fatal(err)
			}
			defer clearRC0NFSRetryPeers(plan.Successor.Peers)
			if err := unix.Mkdirat(int(root.Fd()), rc0NFSRetryAdoptingRole, 0700); err != nil {
				t.Fatal(err)
			}
			work, err := openRC0Role(root, rc0NFSRetryAdoptingRole, unix.O_RDONLY|unix.O_DIRECTORY)
			if err != nil {
				t.Fatal(err)
			}
			defer work.Close()
			held, err := observeRC0PrivateStateDirectory(work)
			if err != nil {
				t.Fatal(err)
			}
			if err := moveRC0NFSPromotionRole(ctx, root, work, nfsowner.RecoveryRetryRole); err != nil {
				t.Fatal(err)
			}
			if err := sealRC0NFSRetry(ctx, root, work, desired.FileServices.NFS, boot, plan.Successor); err != nil {
				t.Fatal(err)
			}
			phases := []string{rc0NFSRecoveryActiveRole, nfsowner.RecoveryIntentRole, nfsowner.RecoveryDeliveryRole}
			for _, role := range phases[:min(test.moved, len(phases))] {
				if err := moveRC0NFSPromotionRole(ctx, root, work, role); err != nil {
					t.Fatal(err)
				}
			}
			if test.moved >= 4 {
				if err := unix.Renameat2(int(root.Fd()), rc0NFSStateRole, int(work.Fd()), rc0NFSStateRole, unix.RENAME_EXCHANGE); err != nil {
					t.Fatal(err)
				}
			}
			if test.moved >= 5 {
				data, err := nfsowner.EncodeRecoveryIntent(plan.Successor)
				if err != nil {
					t.Fatal(err)
				}
				if err := nfsowner.PublishRecoveryIntent(ctx, root, data); err != nil {
					t.Fatal(err)
				}
			}
			if !rc0NFSRecoveryPending(root) {
				t.Fatal("incomplete adoption lost its startup fence")
			}
			if test.changed != "" {
				parent := root.Name()
				name := filepath.Join(parent, nfsowner.RecoveryDeliveryRole, "000.attempt")
				if test.changed == "shadow" {
					if test.moved > 0 {
						parent = filepath.Join(parent, rc0NFSRetryAdoptingRole)
					}
					name = filepath.Join(parent, rc0NFSRecoveryActiveRole, "unexpected")
				}
				marker := []byte("changed recovery fixture")
				if err := os.WriteFile(name, marker, 0600); err != nil {
					t.Fatal(err)
				}
				var before [3]unix.Stat_t
				for i, role := range phases {
					parent := root
					if i < test.moved {
						parent = work
					}
					if err := unix.Fstatat(int(parent.Fd()), role, &before[i], unix.AT_SYMLINK_NOFOLLOW); err != nil {
						t.Fatal(err)
					}
				}
				primary, err := rc0NFSMonitorInode(root)
				candidate, otherErr := rc0NFSMonitorInode(work)
				if errors.Join(err, otherErr) != nil {
					t.Fatal(errors.Join(err, otherErr))
				}
				if err := settleRC0NFSRetryAdoption(ctx, root, work, held, desired.FileServices.NFS, boot, plan); err == nil {
					t.Fatal("adoption accepted an altered recovery source")
				}
				for i, role := range phases {
					parent, other := root, work
					if i < test.moved {
						parent, other = work, root
					}
					var current unix.Stat_t
					if err := unix.Fstatat(int(parent.Fd()), role, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil ||
						current.Dev != before[i].Dev || current.Ino != before[i].Ino || !rc0AbsentRole(other, role) {
						t.Fatal("refusal moved a recovery source")
					}
				}
				data, readErr := os.ReadFile(name)
				current, err := rc0NFSMonitorInode(root)
				staged, otherErr := rc0NFSMonitorInode(work)
				if errors.Join(readErr, err, otherErr) != nil || !bytes.Equal(data, marker) ||
					current != primary || staged != candidate || !rc0NFSRecoveryPending(root) ||
					!rc0AbsentRole(root, rc0NFSRetryArchive(plan.Successor.Counter)) {
					t.Fatal("refusal changed recovery evidence or cleared the startup fence")
				}
				return
			}
			if err := settleRC0NFSRetryAdoption(ctx, root, work, held, desired.FileServices.NFS, boot, plan); err != nil {
				t.Fatal(err)
			}
			if err := verifyRC0NFSIntentMonitor(ctx, root, desired.FileServices.NFS, plan.Successor); err != nil {
				t.Fatal(err)
			}
			archivedBase, err := rc0NFSMonitorInode(work)
			archivedShadow, shadowErr := openRC0Role(work, rc0NFSRecoveryActiveRole, unix.O_RDONLY|unix.O_DIRECTORY)
			if errors.Join(err, shadowErr) != nil || archivedBase != initial.Original {
				t.Fatalf("original evidence not retained: %v", errors.Join(err, shadowErr))
			}
			defer archivedShadow.Close()
			shadowInode, err := rc0NFSMonitorInode(archivedShadow)
			if err != nil || shadowInode != initial.Recovered {
				t.Fatal("old shadow was replaced")
			}
			if reopened, err := reopenRC0NFSRetryGrant(ctx, root, boot); err != nil || reopened.NFSRecoverySHA256 != plan.Successor.Evidence {
				t.Fatalf("confirmed plan did not reopen: %v", err)
			}
			boot.NFSRecoverySHA256 = fmt.Sprintf("%064x", 1)
			if _, err := reopenRC0NFSRetryGrant(ctx, root, boot); err == nil {
				t.Fatal("unrelated grant admitted an archived successor")
			}
		})
	}
}
