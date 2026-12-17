// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"golang.org/x/sys/unix"
)

const fixtureNFSIntent = root + "/nfs-recovery.json"
const fixtureNFSActivePeer = root + "/nfs-status/sm/" + rc0NFSAllowed

func inspectFixtureNFSIntent(report fixtureNFSRecoveryReview) ([]byte, unix.Stat_t, error) {
	var metadata unix.Stat_t
	if err := unix.Lstat(fixtureNFSIntent, &metadata); err != nil {
		return nil, metadata, err
	}
	raw, err := os.ReadFile(fixtureNFSIntent)
	if err != nil {
		return nil, metadata, err
	}
	record, err := os.ReadFile(fixtureNFSActivePeer)
	if err != nil {
		return nil, metadata, err
	}
	var intent struct {
		Format         string `json:"format"`
		Installation   string `json:"installation_id"`
		PolicyRevision uint64 `json:"policy_revision"`
		Policy         string `json:"policy_sha256"`
		Evidence       string `json:"evidence_sha256"`
		Previous       uint32 `json:"previous_state"`
		Next           uint32 `json:"next_state"`
		Peers          []struct {
			Address string `json:"address"`
			Record  []byte `json:"record"`
		} `json:"peers"`
	}
	if err := json.Unmarshal(raw, &intent); err != nil {
		return nil, metadata, err
	}
	if metadata.Mode != unix.S_IFREG|0600 || metadata.Nlink != 1 || metadata.Uid != 0 || metadata.Gid != 0 ||
		intent.Format != "phantowd-rc0-nfs-recovery-intent-v1" || intent.Installation != install ||
		intent.PolicyRevision != report.Revision || intent.Policy != report.Policy ||
		intent.Evidence != report.Evidence || intent.Previous != report.Counter || intent.Next != report.Next ||
		len(intent.Peers) != 1 || intent.Peers[0].Address != rc0NFSAllowed || !bytes.Equal(intent.Peers[0].Record, record) {
		return nil, metadata, errors.New("NFS intent differs from the original approved record")
	}
	return raw, metadata, nil
}

func prepareNFSFixtureRecovery(ctx context.Context, policy string, report fixtureNFSRecoveryReview) error {
	command := "--prepare-rc0-nfs-recovery=" + report.Evidence
	if out, err := runNFSRecoveryCommand(ctx, proof, nil, "--prepare-rc0-nfs-recovery="+fmt.Sprintf("%064d", 0)); err == nil || len(out) != 0 {
		return errors.New("wrong NFS recovery evidence produced a report")
	}
	if _, err := os.Lstat(fixtureNFSIntent); !errors.Is(err, os.ErrNotExist) {
		return errors.New("wrong NFS evidence created an intent")
	}
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, lostReply := runNFSRecoveryCommand(ctx, proof, full, command)
	if err := full.Close(); err != nil {
		return err
	}
	var exit *exec.ExitError
	if !errors.As(lostReply, &exit) || ctx.Err() != nil {
		return fmt.Errorf("expected lost NFS preparation reply: %v", lostReply)
	}
	first, initial, err := inspectFixtureNFSIntent(report)
	if err != nil {
		return err
	}
	out, err := runNFSRecoveryCommand(ctx, proof, nil, command)
	if err != nil {
		return err
	}
	report.State = "recovery-prepared"
	var prepared fixtureNFSRecoveryReview
	if err := json.Unmarshal(out, &prepared); err != nil || prepared != report {
		return errors.Join(errors.New("NFS preparation retry changed its response"), err)
	}
	seen, err := readNFSFixtureRecovery(ctx, policy)
	if err != nil || seen != report {
		return errors.Join(errors.New("NFS review did not recognize the durable intent"), err)
	}
	second, settled, err := inspectFixtureNFSIntent(report)
	if err != nil || initial.Ino != settled.Ino || initial.Dev != settled.Dev || !bytes.Equal(first, second) {
		return errors.Join(errors.New("NFS preparation retry replaced its original intent"), err)
	}
	alias := fixtureNFSIntent + ".fixture-alias"
	if err := os.Link(fixtureNFSIntent, alias); err != nil {
		return err
	}
	out, replayErr := runNFSRecoveryCommand(ctx, proof, nil, command)
	readback, readErr := os.ReadFile(alias)
	removeErr := os.Remove(alias)
	if replayErr == nil || len(out) != 0 || !bytes.Equal(first, readback) || readErr != nil || removeErr != nil {
		return errors.Join(errors.New("NFS retry accepted or changed a conflicting intent alias"), readErr, removeErr)
	}
	if err := syncFixtureFilesystems(root); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_NFS_INTENT evidence=%s exact_record=verified lost_reply=reconciled conflict=preserved\n", report.Evidence)
	return nil
}

func verifyNFSIntentBootFence(ctx context.Context) (result error) {
	hold := root + "/nfs-fixture-held-peer"
	if err := os.Rename(fixtureNFSActivePeer, hold); err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.Rename(hold, fixtureNFSActivePeer)) }()
	var exit *exec.ExitError
	if err := runInitHook(ctx, "start"); !errors.As(err, &exit) || ctx.Err() != nil {
		return fmt.Errorf("NFS startup accepted the intent with an empty monitor queue: %v", err)
	}
	if err := verifyNFSRelease(ctx); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_NFS_INTENT_FENCE queue=empty start=refused runtime=absent")
	return nil
}

func verifyNFSIntentAfterReboot(ctx context.Context, policy string) error {
	report, err := readNFSFixtureRecovery(ctx, policy)
	if err != nil {
		return err
	}
	if report.State != "recovery-prepared" || report.Active != 1 || report.Retired != 0 {
		return errors.New("NFS recovery intent is missing after reboot")
	}
	if _, _, err := inspectFixtureNFSIntent(report); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_NFS_INTENT_REBOOT evidence=%s counter=unchanged record=matched\n", report.Evidence)
	return nil
}
