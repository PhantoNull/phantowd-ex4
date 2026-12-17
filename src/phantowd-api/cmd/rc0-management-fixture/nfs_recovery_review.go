// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

type fixtureNFSRecoveryReview struct {
	Schema   int    `json:"schema_version"`
	State    string `json:"state"`
	Revision uint64 `json:"policy_revision"`
	Policy   string `json:"policy_sha256"`
	Counter  uint32 `json:"state_counter"`
	Next     uint32 `json:"next_state_counter"`
	Active   int    `json:"active_peer_count"`
	Retired  int    `json:"retired_peer_count"`
	Evidence string `json:"evidence_sha256"`
	Reserved uint32 `json:"reserved_state_counter"`
	Delivery struct {
		Unattempted  int `json:"unattempted"`
		Uncertain    int `json:"uncertain"`
		Acknowledged int `json:"acknowledged"`
	} `json:"previous_delivery"`
}

func callNFSRecoveryReview(ctx context.Context, approval string) ([]byte, error) {
	return runNFSRecoveryCommand(ctx, approval, nil, "--review-rc0-nfs-state")
}

func runNFSRecoveryCommand(ctx context.Context, approval string, reply io.Writer, mode string) (output []byte, result error) {
	state, err := os.Open(root)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	confirmation, err := os.Open(approval)
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, confirmation.Close()) }()
	cmd := exec.CommandContext(ctx, api, mode, "--nas-installation-id", install)
	cmd.ExtraFiles = []*os.File{state, confirmation}
	cmd.Stderr = os.Stderr
	if reply != nil {
		cmd.Stdout = reply
		return nil, cmd.Run()
	}
	return cmd.Output()
}

func verifyNFSReviewRefusal(ctx context.Context, approval string) error {
	output, err := callNFSRecoveryReview(ctx, approval)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || ctx.Err() != nil || len(output) != 0 {
		return fmt.Errorf("expected review refusal without a report: %v", err)
	}
	return nil
}

func readNFSFixtureRecovery(ctx context.Context, policy string) (fixtureNFSRecoveryReview, error) {
	raw, err := callNFSRecoveryReview(ctx, proof)
	if err != nil {
		return fixtureNFSRecoveryReview{}, err
	}
	var report fixtureNFSRecoveryReview
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&report); err != nil {
		return fixtureNFSRecoveryReview{}, err
	}
	digest, err := hex.DecodeString(report.Evidence)
	if err != nil || len(digest) != sha256.Size || report.Schema != 1 || report.Revision != 1 ||
		report.Policy != fmt.Sprintf("%x", sha256.Sum256([]byte(policy))) {
		return fixtureNFSRecoveryReview{}, errors.New("NFS review did not bind the independent policy and evidence")
	}
	return report, nil
}

func proveNFSRecoveryReview(ctx context.Context, policy string) error {
	const active = root + "/nfs-status/sm/" + rc0NFSAllowed
	const retired = root + "/nfs-status/sm.bak/" + rc0NFSAllowed
	before, err := interruptedNFSLockFingerprint()
	if err != nil {
		return err
	}
	report, err := readNFSFixtureRecovery(ctx, policy)
	if err != nil {
		return err
	}
	if report.State != "recovery-required" || report.Active != 1 || report.Retired != 0 ||
		report.Counter == 0 || report.Next != report.Counter+2 {
		return errors.New("expected a single active NFS peer and the next counter")
	}
	repeated, err := readNFSFixtureRecovery(ctx, policy)
	if err != nil || repeated != report {
		return errors.Join(errors.New("stopped NFS review was unstable"), err)
	}
	wrong := proof + ".nfs-review"
	if err := os.WriteFile(wrong, []byte(policy+"\n"), 0600); err != nil {
		return err
	}
	if err := errors.Join(verifyNFSReviewRefusal(ctx, wrong), os.Remove(wrong)); err != nil {
		return err
	}
	if err := verifyNFSReviewRefusal(ctx, root+"/nas-policy/nas-services.json"); err != nil {
		return err
	}

	// Model an already retired record without executing any notifier.
	if err := os.Rename(active, retired); err != nil {
		return err
	}
	interrupted, observeErr := readNFSFixtureRecovery(ctx, policy)
	if err := errors.Join(observeErr, os.Rename(retired, active)); err != nil {
		return err
	}
	if interrupted.State != "notification-interrupted" || interrupted.Active != 0 || interrupted.Retired != 1 ||
		interrupted.Counter != report.Counter || interrupted.Next != 0 || interrupted.Evidence == report.Evidence {
		return errors.New("retired NFS record was not kept in interruption review")
	}
	after, err := interruptedNFSLockFingerprint()
	if err != nil || before != after {
		return errors.Join(errors.New("NFS review altered retained monitor bytes"), err)
	}
	fmt.Println("PHANTOWD_RC0_NFS_RECOVERY_REVIEW active=matched retired=reported policy=checked bytes=preserved")
	return prepareNFSFixtureRecovery(ctx, policy, report)
}
