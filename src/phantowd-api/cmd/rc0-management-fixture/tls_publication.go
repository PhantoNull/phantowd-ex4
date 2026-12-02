// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	tlsStage    = root + "/.management-tls.provisioning"
	tlsApproval = storageSource + "/.rc0-fixture-tls-approval"
)

type tlsPublicationApproval struct {
	Previous string
	New      string
}

func writeSyncedTLSFixture(path string, value []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(value)
	return errors.Join(writeErr, unix.Syncfs(int(file.Fd())), file.Close())
}

// Prepare the exact complete pre-rename state on the disposable disk. The
// packaged API performs the review and publication on the next boot.
func stageTLSFixture(ctx context.Context, credentials []byte) error {
	var approval tlsPublicationApproval
	if err := serve(ctx, "verify", credentials, func(fingerprint string) error {
		approval.Previous = fingerprint
		return nil
	}); err != nil {
		return err
	}
	bundle, err := generateCertificate()
	if err != nil {
		return err
	}
	defer clear(bundle)
	approval.New, err = fixtureCertificateFingerprint(bundle)
	if err != nil || approval.New == approval.Previous {
		return errors.New("fixture replacement fingerprint was not distinct")
	}
	receipt, err := json.Marshal(approval)
	if err != nil {
		return err
	}
	// Keep the expected public fingerprints on a separate disk from the
	// state roles that the fallback must review.
	if err := writeSyncedTLSFixture(tlsApproval, receipt); err != nil {
		return err
	}
	if err := writeSyncedTLSFixture(tlsStage, bundle); err != nil {
		return err
	}
	fmt.Printf("PHANTOWD_RC0_TLS_CERTIFICATE phase=staged sha256=%s\n", approval.New)
	fmt.Println("PHANTOWD_RC0_TLS_STAGE_READY previous=authenticated approved=separate-volume stage=synced publication=pending")
	<-ctx.Done()
	return ctx.Err()
}

type tlsPublicationRole struct {
	Status            string `json:"status"`
	CertificateSHA256 string `json:"certificate_sha256"`
}

type tlsPublicationReview struct {
	SchemaVersion        int                `json:"schema_version"`
	Status               string             `json:"status"`
	Current              tlsPublicationRole `json:"current"`
	Staged               tlsPublicationRole `json:"staged"`
	RetainedStagePresent bool               `json:"retained_stage_present"`
}

func checkTLSFixtureReview(ctx context.Context, want tlsPublicationReview) error {
	grant, err := os.Open(root)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, api, "--review-rc0-tls")
	cmd.Env = []string{"PHANTOWD_PUBLIC_ORIGIN=" + origin}
	cmd.ExtraFiles = []*os.File{grant}
	raw, err := cmd.Output()
	if err := errors.Join(err, grant.Close()); err != nil {
		return err
	}
	var report tlsPublicationReview
	if json.Unmarshal(raw, &report) != nil || report != want {
		return errors.New("packaged TLS review does not match the confirmed role state")
	}
	return nil
}

func resumeTLSFixture(ctx context.Context) error {
	raw, err := os.ReadFile(tlsApproval)
	var approval tlsPublicationApproval
	if err != nil || json.Unmarshal(raw, &approval) != nil {
		return errors.New("separate TLS approval record unavailable")
	}
	pending := tlsPublicationReview{SchemaVersion: 1, Status: "review-required",
		Current: tlsPublicationRole{"valid", approval.Previous}, Staged: tlsPublicationRole{"valid", approval.New}}
	if err := checkTLSFixtureReview(ctx, pending); err != nil {
		return err
	}
	if err := expectRefusal(ctx, proof, nil); err != nil {
		return err
	}
	staged, err := os.Stat(tlsStage)
	if err != nil {
		return err
	}
	resume := func(expected string) error {
		cmd := exec.CommandContext(ctx, api, "--resume-rc0-tls",
			"--expected-tls-certificate", approval.Previous,
			"--expected-staged-tls-certificate", expected)
		cmd.Env = []string{"PHANTOWD_PUBLIC_ORIGIN=" + origin}
		return provision(ctx, cmd, root, nil)
	}
	var exit *exec.ExitError
	if err := resume(strings.Repeat("0", 64)); !errors.As(err, &exit) || exit.ExitCode() != 1 || ctx.Err() != nil {
		return errors.New("unapproved TLS publication was not refused")
	}
	if err := checkTLSFixtureReview(ctx, pending); err != nil {
		return err
	}
	if err := resume(approval.New); err != nil {
		return err
	}
	if err := resume(approval.New); err != nil {
		return fmt.Errorf("TLS reconciliation retry: %w", err)
	}
	published, err := os.Stat(tlsRole)
	if err != nil || !os.SameFile(staged, published) {
		return errors.New("resumed TLS identity is not the original staged file")
	}
	final := tlsPublicationReview{SchemaVersion: 1, Status: "current-valid",
		Current: pending.Staged, Staged: tlsPublicationRole{Status: "absent"}}
	if err := checkTLSFixtureReview(ctx, final); err != nil {
		return err
	}
	if err := os.WriteFile(tlsProof, []byte(approval.New), 0600); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_TLS_STAGE_RECOVERY startup=refused wrong_approval=refused resume=verified original_inode=retained retry=verified")
	return nil
}
