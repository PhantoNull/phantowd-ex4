// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

const promotionTestInstallation = "00112233445566778899aabbccddeeff"
const promotionTestPolicy = `{
  "format":"phantowd-nas-service-config","schema_version":1,"revision":1,
  "file_services":{"format":"phantowd-file-service-config","schema_version":1,"revision":1,
    "shares":{"format":"phantowd-share-config","schema_version":1,"revision":1,
      "volumes":[{"id":"boot-data","filesystem_uuid":"11111111-2222-3333-4444-555555555555"}],"users":[],"shares":[]},
    "nfs":{"format":"phantowd-nfs-policy","schema_version":1,"revision":1,"volume_revision":1,
      "exports":[{"id":"bbbbbbbb-cccc-dddd-eeee-ffffffffffff","volume_id":"boot-data","relative_path":"data",
        "clients":[{"network":"192.0.2.2/32","access":"rw","squash":"all","anonymous_uid":65534,"anonymous_gid":65534,"security":"sys"}]}]}},
  "iscsi":{"format":"phantowd-iscsi-policy","schema_version":1,"revision":1,"volume_revision":1,"backings":[],"targets":[]}}`

func prepareNFSPromotionTest(t *testing.T, acknowledged bool) (root, work *os.File, proof rc0NFSPromotion) {
	t.Helper()
	if os.Geteuid() != 0 || checkRC0NFSMonitorIdentity() != nil {
		t.Skip("requires root and the qualified monitor account")
	}
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(root.Fd()), &fs); err != nil {
		t.Fatal(err)
	}
	if fs.Type != unix.EXT4_SUPER_MAGIC {
		t.Skip("requires ext4 temporary storage")
	}
	ctx := t.Context()
	if err := provisionRC0NFSState(ctx, root, false); err != nil {
		t.Fatal(err)
	}
	open := func(parent *os.File, role string) *os.File {
		t.Helper()
		f, err := openRC0Role(parent, role, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	old := open(root, rc0NFSStateRole)
	if err := nfsowner.PublishRecoveryCounter(ctx, old, 3); err != nil {
		t.Fatal(err)
	}
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(path, rc0NFSStateRole, "sm", nfsReviewTestPeer)
	if err := os.WriteFile(record, []byte(strings.Replace(nfsReviewTestRecord(), "(none)", hostname, 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(record, rc0NFSMonitorOwner, rc0NFSMonitorOwner); err != nil {
		t.Fatal(err)
	}
	policy := []byte(promotionTestPolicy)
	desired, err := naspolicy.Decode(bytes.NewReader(policy))
	if err != nil {
		t.Fatal(err)
	}
	report := rc0NFSRecoveryReview{PolicyRevision: desired.Revision, PolicyDigest: fmt.Sprintf("%x", sha256.Sum256(policy))}
	if err := inspectRC0NFSRecovery(ctx, root, desired.FileServices.NFS, promotionTestInstallation, "", &report); err != nil {
		t.Fatal(err)
	}
	if err := inspectRC0NFSRecovery(ctx, root, desired.FileServices.NFS, promotionTestInstallation, report.Evidence, &report); err != nil {
		t.Fatal(err)
	}
	raw, err := readRC0NFSRecoveryFile(root, nfsowner.RecoveryIntentRole, nfsowner.MaxRecoveryIntentBytes)
	if err != nil {
		t.Fatal(err)
	}
	proof = rc0NFSPromotion{Format: rc0NFSPromotionFormat, IntentSHA256: fmt.Sprintf("%x", sha256.Sum256(raw))}
	intent, err := proof.readIntent(root, promotionTestInstallation)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(path, rc0NFSRecoveryActiveRole), 0700); err != nil {
		t.Fatal(err)
	}
	work = open(root, rc0NFSRecoveryActiveRole)
	if err := provisionRC0NFSState(ctx, work, false); err != nil {
		t.Fatal(err)
	}
	fresh := open(work, rc0NFSStateRole)
	if err := nfsowner.PublishRecoveryCounter(ctx, fresh, intent.NextCounter); err != nil {
		t.Fatal(err)
	}
	journal, err := nfsowner.OpenRecoveryDelivery(ctx, root, intent)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := journal.Begin(ctx, intent.Peers[0].Address)
	if err != nil {
		t.Fatal(err)
	}
	if acknowledged {
		if err := journal.Acknowledge(ctx, attempt); err != nil {
			t.Fatal(err)
		}
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	proof.Original, err = rc0NFSMonitorInode(root)
	if err != nil {
		t.Fatal(err)
	}
	proof.Recovered, err = rc0NFSMonitorInode(work)
	if err != nil {
		t.Fatal(err)
	}
	return root, work, proof
}

func TestRC0NFSPromotionResumesEveryDurableBoundary(t *testing.T) {
	roles := []string{nfsowner.RecoveryIntentRole, nfsowner.RecoveryDeliveryRole}
	for boundary, name := range []string{"receipt-only", "intent-moved", "journal-moved", "monitors-exchanged"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			root, work, proof := prepareNFSPromotionTest(t, true)
			raw, err := json.Marshal(proof)
			if err != nil {
				t.Fatal(err)
			}
			if err := nfsowner.PublishRecoveryPromotion(ctx, work, raw); err != nil {
				t.Fatal(err)
			}
			for _, role := range roles[:min(boundary, len(roles))] {
				if err := moveRC0NFSPromotionRole(ctx, root, work, role); err != nil {
					t.Fatal(err)
				}
			}
			if boundary > len(roles) {
				if err := unix.Renameat2(int(root.Fd()), rc0NFSStateRole, int(work.Fd()), rc0NFSStateRole, unix.RENAME_EXCHANGE); err != nil {
					t.Fatal(err)
				}
			}
			if err := settleRC0NFSPromotion(ctx, root, promotionTestInstallation, []byte(promotionTestPolicy)); err != nil {
				t.Fatal(err)
			}
			if err := settleRC0NFSPromotion(ctx, root, promotionTestInstallation, []byte(promotionTestPolicy)); err != nil {
				t.Fatalf("completed receipt did not settle idempotently: %v", err)
			}
			archive, err := openRC0Role(root, rc0NFSRecoveryArchivePrefix+"3", unix.O_RDONLY|unix.O_DIRECTORY)
			if err != nil {
				t.Fatal(err)
			}
			defer archive.Close()
			primary, currentErr := rc0NFSMonitorInode(root)
			original, archiveErr := rc0NFSMonitorInode(archive)
			if primary != proof.Recovered || original != proof.Original || rc0NFSRecoveryPending(root) ||
				errors.Join(currentErr, archiveErr) != nil {
				t.Fatalf("wrong retained or current monitor after %s", name)
			}
		})
	}
}

func TestRC0NFSPromotionFencesUncertainDeliveryAndMissingDrain(t *testing.T) {
	for _, publish := range []bool{false, true} {
		t.Run(fmt.Sprintf("receipt-present=%t", publish), func(t *testing.T) {
			ctx := t.Context()
			root, work, proof := prepareNFSPromotionTest(t, false)
			if publish {
				raw, err := json.Marshal(proof)
				if err != nil {
					t.Fatal(err)
				}
				if err := nfsowner.PublishRecoveryPromotion(ctx, work, raw); err != nil {
					t.Fatal(err)
				}
			}
			if err := settleRC0NFSPromotion(ctx, root, promotionTestInstallation, []byte(promotionTestPolicy)); err == nil {
				t.Fatal("incomplete recovery was promoted")
			}
			current, err := rc0NFSMonitorInode(root)
			if err != nil || current != proof.Original || !rc0NFSRecoveryPending(root) ||
				!rc0AbsentRole(root, rc0NFSRecoveryArchivePrefix+"3") {
				t.Fatal("refusal changed the original monitor or cleared the boot fence")
			}
		})
	}
}

func TestRC0NFSPromotionKeepsUncertainSplitJournalInPlace(t *testing.T) {
	ctx := t.Context()
	root, work, proof := prepareNFSPromotionTest(t, false)
	raw, err := json.Marshal(proof)
	if err != nil {
		t.Fatal(err)
	}
	if err := nfsowner.PublishRecoveryPromotion(ctx, work, raw); err != nil {
		t.Fatal(err)
	}
	if err := moveRC0NFSPromotionRole(ctx, root, work, nfsowner.RecoveryIntentRole); err != nil {
		t.Fatal(err)
	}
	journalAtRoot := filepath.Join(root.Name(), nfsowner.RecoveryDeliveryRole)
	original, err := os.Stat(journalAtRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := settleRC0NFSPromotion(ctx, root, promotionTestInstallation, []byte(promotionTestPolicy)); err == nil {
		t.Fatal("an uncertain delivery was accepted after the intent moved")
	}
	retained, err := os.Stat(journalAtRoot)
	if err != nil || !os.SameFile(retained, original) || !rc0AbsentRole(work, nfsowner.RecoveryDeliveryRole) {
		t.Fatal("refusal moved the uncertain delivery journal")
	}
	intent, err := proof.readIntent(work, promotionTestInstallation)
	if err != nil || intent.Counter != 3 || !rc0AbsentRole(root, nfsowner.RecoveryIntentRole) {
		t.Fatal("refusal changed the already moved intent")
	}
	primary, err := rc0NFSMonitorInode(root)
	secondary, otherErr := rc0NFSMonitorInode(work)
	if errors.Join(err, otherErr) != nil || primary != proof.Original || secondary != proof.Recovered ||
		!rc0NFSRecoveryPending(root) || !rc0AbsentRole(root, rc0NFSRecoveryArchivePrefix+"3") {
		t.Fatal("refusal changed either monitor or cleared the boot fence")
	}
}
