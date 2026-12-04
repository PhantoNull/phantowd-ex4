// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync/atomic"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
	"golang.org/x/sys/unix"
)

const rc0NFSRecoveryActiveRole = "nfs-recovery-active"

type rc0NFSRecoveryBoot struct {
	root      *os.File
	workspace *os.File
	monitor   *rc0NFSMonitorState
	journal   *nfsowner.RecoveryDelivery
	intent    nfsowner.RecoveryIntent
	intentAt  unix.Stat_t
	backend   rc0NFSRecoveryBackend
	failed    atomic.Bool
}

func rc0NFSRecoveryGrantAllowed(plan rc0BootPlan, approval *rc0StorageApproval, policy []byte) bool {
	return plan.NFSRecoverySHA256 != "" && approval != nil && approval.NFS != nil &&
		approval.SMB == nil && approval.ISCSI == nil && plan.matchesPolicy(policy)
}

// This reuses the stopped review's full record and policy binding. It must
// run under the state lock at publication and again in the boot supervisor.
func validateRC0NFSRecoveryBoot(ctx context.Context, root *os.File, plan rc0BootPlan,
	approval *rc0StorageApproval, policy []byte) (intent nfsowner.RecoveryIntent, stamp unix.Stat_t, backend rc0NFSRecoveryBackend, result error) {
	if !rc0NFSRecoveryGrantAllowed(plan, approval, policy) ||
		!rc0AbsentRole(root, rc0NFSRecoveryActiveRole) || !rc0AbsentRole(root, nfsowner.RecoveryDeliveryRole) ||
		!rc0AbsentRole(root, nfsowner.RecoveryRetryRole) || !rc0AbsentRole(root, rc0NFSRetryAdoptingRole) {
		return intent, stamp, backend, errRC0Review
	}
	desired, err := naspolicy.Decode(bytes.NewReader(policy))
	if err != nil {
		return intent, stamp, backend, err
	}
	report := rc0NFSRecoveryReview{
		SchemaVersion: 1, State: "not-provisioned", PolicyRevision: desired.Revision, PolicyDigest: plan.PolicySHA256,
	}
	if err := inspectRC0NFSRecovery(ctx, root, desired.FileServices.NFS, plan.Installation, "", &report); err != nil {
		return intent, stamp, backend, err
	}
	if report.State != "recovery-prepared" || report.Evidence != plan.NFSRecoverySHA256 {
		return intent, stamp, backend, errRC0Review
	}
	file, err := openRC0PrivateFile(root, rc0NFSRecoveryIntentRole, nfsowner.MaxRecoveryIntentBytes)
	if err != nil {
		return intent, stamp, backend, err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	data, stamp, err := readPrivateStartupFile(file, 0, nfsowner.MaxRecoveryIntentBytes)
	defer clear(data)
	if err != nil || json.Unmarshal(data, &intent) != nil ||
		intent.Evidence != report.Evidence || intent.Counter != report.Counter || intent.NextCounter != report.NextCounter ||
		intent.Installation != plan.Installation || intent.PolicyDigest != report.PolicyDigest ||
		intent.PolicyRevision != report.PolicyRevision || !matchesRC0InitialStamp(root, rc0NFSRecoveryIntentRole, stamp) {
		return intent, stamp, backend, errRC0Review
	}
	encoded, err := nfsowner.EncodeRecoveryIntent(intent)
	defer clear(encoded)
	if err != nil || !bytes.Equal(encoded, data) {
		return intent, stamp, backend, errRC0Review
	}
	backend, err = admitRC0NFSRecoveryBackend(approval.NFS, intent)
	return intent, stamp, backend, err
}

func openRC0NFSRecoveryBoot(ctx context.Context, root *os.File, plan rc0BootPlan,
	approval *rc0StorageApproval, policy []byte) (_ *rc0NFSRecoveryBoot, result error) {
	intent, stamp, backend, err := validateRC0NFSRecoveryBoot(ctx, root, plan, approval, policy)
	if err != nil {
		return nil, err
	}
	r := &rc0NFSRecoveryBoot{root: root, intent: intent, intentAt: stamp, backend: backend}
	defer func() {
		if result != nil {
			result = errors.Join(result, r.close())
		}
	}()
	parent := int(root.Fd())
	if ctx.Err() != nil || unix.Mkdirat(parent, rc0NFSRecoveryActiveRole, 0700) != nil || unix.Fsync(parent) != nil {
		return nil, errRC0Review
	}
	r.workspace, err = openRC0Role(root, rc0NFSRecoveryActiveRole, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return nil, err
	}
	if err := provisionRC0NFSState(ctx, r.workspace, false); err != nil {
		return nil, err
	}
	r.monitor, err = openRC0NFSMonitorState(ctx, r.workspace)
	if err != nil || r.monitor == nil {
		return nil, errors.Join(errRC0Review, err)
	}
	if err := nfsowner.PublishRecoveryCounter(ctx, r.monitor.directory, intent.NextCounter); err != nil {
		return nil, err
	}
	if counter, _, err := readRC0NFSStateNumber(r.monitor.directory); err != nil || counter != intent.NextCounter {
		return nil, errors.Join(errRC0Review, err)
	}
	r.journal, err = nfsowner.OpenRecoveryDelivery(ctx, root, intent)
	if err != nil {
		return nil, err
	}
	r.monitor.verifyRecovery = r.check
	return r, r.check(ctx)
}

func (r *rc0NFSRecoveryBoot) check(ctx context.Context) error {
	workspace, err := observeRC0PrivateStateDirectory(r.workspace)
	if r.failed.Load() || err != nil || !sameRC0PrivateStateRole(r.root, rc0NFSRecoveryActiveRole, workspace) ||
		!matchesRC0InitialStamp(r.root, rc0NFSRecoveryIntentRole, r.intentAt) {
		return errRC0Review
	}
	return ctx.Err()
}

func (r *rc0NFSRecoveryBoot) notify(ctx context.Context) error {
	if err := r.check(ctx); err != nil {
		return err
	}
	if err := r.backend.notify(ctx, r.intent, r.journal); err != nil {
		return err
	}
	summary, err := r.journal.Summary(ctx)
	if err != nil || summary != (nfsowner.RecoveryDeliverySummary{Acknowledged: len(r.intent.Peers)}) {
		return errors.Join(errRC0Review, err)
	}
	return r.check(ctx)
}

func (r *rc0NFSRecoveryBoot) close() error {
	var err error
	if r.journal != nil {
		err = r.journal.Close()
	}
	if r.monitor != nil {
		err = errors.Join(err, r.monitor.close())
	}
	if r.workspace != nil {
		err = errors.Join(err, r.workspace.Close())
	}
	for i := range r.intent.Peers {
		clear(r.intent.Peers[i].Record)
	}
	return err
}
