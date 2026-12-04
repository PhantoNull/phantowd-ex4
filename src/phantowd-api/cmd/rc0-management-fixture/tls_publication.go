// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	tlsStage    = root + "/.management-tls.provisioning"
	tlsRetained = root + "/.management-tls.retained"
	tlsApproval = storageSource + "/.rc0-fixture-tls-approval"
)

type tlsPublicationApproval struct {
	Previous       string
	New            string
	IncompleteHash [sha256.Size]byte
}

func writeSyncedTLSFixture(path string, value []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(value)
	return errors.Join(writeErr, unix.Syncfs(int(file.Fd())), file.Close())
}

// Prepare pre-rename state on the disposable disk. The packaged API
// reviews the stage and performs the selected recovery on the next boot.
func stageTLSFixture(ctx context.Context, credentials []byte, incomplete bool) error {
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
	staged := bundle
	if incomplete {
		certificate, rest := pem.Decode(bundle)
		if certificate == nil || certificate.Type != "CERTIFICATE" || len(rest) == 0 {
			return errors.New("could not prepare an incomplete certificate pair")
		}
		staged = bundle[:len(bundle)-len(rest)]
		approval.IncompleteHash = sha256.Sum256(staged)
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
	if err := writeSyncedTLSFixture(tlsStage, staged); err != nil {
		return err
	}
	if incomplete {
		fmt.Println("PHANTOWD_RC0_TLS_PARTIAL_READY previous=authenticated approved=separate-volume stage=synced publication=incomplete")
	} else {
		fmt.Printf("PHANTOWD_RC0_TLS_CERTIFICATE phase=staged sha256=%s\n", approval.New)
		fmt.Println("PHANTOWD_RC0_TLS_STAGE_READY previous=authenticated approved=separate-volume stage=synced publication=pending")
	}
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
	RetainedStageCount   int                `json:"retained_stage_count"`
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
	if json.Unmarshal(raw, &report) != nil {
		return errors.New("packaged TLS review could not be decoded")
	}
	if report.RetainedStagePresent && report.RetainedStageCount == 0 {
		// Earlier fallback images only report the first retention slot.
		report.RetainedStageCount = 1
	}
	if report != want {
		return errors.New("packaged TLS review does not match the confirmed role state")
	}
	return nil
}

func readTLSFixtureApproval() (tlsPublicationApproval, error) {
	raw, err := os.ReadFile(tlsApproval)
	var approval tlsPublicationApproval
	if err != nil || json.Unmarshal(raw, &approval) != nil {
		return tlsPublicationApproval{}, errors.New("separate TLS approval record unavailable")
	}
	return approval, nil
}

func runTLSFixtureRecovery(ctx context.Context, action, previous, staged string) error {
	args := []string{action, "--expected-tls-certificate", previous}
	if staged != "" {
		args = append(args, "--expected-staged-tls-certificate", staged)
	}
	cmd := exec.CommandContext(ctx, api, args...)
	cmd.Env = []string{"PHANTOWD_PUBLIC_ORIGIN=" + origin}
	return provision(ctx, cmd, root, nil)
}

func tlsFixtureRecoveryRefused(ctx context.Context, err error) bool {
	var exit *exec.ExitError
	return errors.As(err, &exit) && exit.ExitCode() == 1 && ctx.Err() == nil
}

func resumeTLSFixture(ctx context.Context) error {
	approval, err := readTLSFixtureApproval()
	if err != nil {
		return err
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
		return runTLSFixtureRecovery(ctx, "--resume-rc0-tls", approval.Previous, expected)
	}
	if !tlsFixtureRecoveryRefused(ctx, resume(strings.Repeat("0", 64))) {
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

func retainTLSFixture(ctx context.Context) error {
	approval, err := readTLSFixtureApproval()
	if err != nil {
		return err
	}
	current := tlsPublicationRole{"valid", approval.Previous}
	pending := tlsPublicationReview{SchemaVersion: 1, Status: "review-required",
		Current: current, Staged: tlsPublicationRole{Status: "invalid-bundle"}}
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
	original, err := os.Stat(tlsRole)
	if err != nil {
		return err
	}
	if !tlsFixtureRecoveryRefused(ctx, runTLSFixtureRecovery(ctx, "--resume-rc0-tls", approval.Previous, approval.New)) {
		return errors.New("incomplete TLS stage was not refused for publication")
	}
	retain := func(previous string) error {
		return runTLSFixtureRecovery(ctx, "--retain-incomplete-rc0-tls", previous, "")
	}
	if !tlsFixtureRecoveryRefused(ctx, retain(strings.Repeat("0", 64))) {
		return errors.New("incomplete TLS retention accepted an unconfirmed current leaf")
	}
	if err := checkTLSFixtureReview(ctx, pending); err != nil {
		return err
	}
	if err := retain(approval.Previous); err != nil {
		return err
	}
	if err := retain(approval.Previous); err != nil {
		return fmt.Errorf("incomplete TLS retention retry: %w", err)
	}
	retained, err := os.Stat(tlsRetained)
	if err != nil || !os.SameFile(staged, retained) || staged.Mode() != retained.Mode() {
		return errors.New("retained TLS evidence is not the original staged file")
	}
	raw, err := os.ReadFile(tlsRetained)
	defer clear(raw)
	if err != nil || sha256.Sum256(raw) != approval.IncompleteHash {
		return errors.New("retained incomplete TLS bytes differ from the separately recorded hash")
	}
	published, err := os.Stat(tlsRole)
	if err != nil || !os.SameFile(original, published) {
		return errors.New("retention changed the original TLS identity")
	}
	final := tlsPublicationReview{SchemaVersion: 1, Status: "current-valid", Current: current,
		Staged: tlsPublicationRole{Status: "absent"}, RetainedStagePresent: true, RetainedStageCount: 1}
	if err := checkTLSFixtureReview(ctx, final); err != nil {
		return err
	}
	if err := os.WriteFile(tlsProof, []byte(approval.Previous), 0600); err != nil {
		return err
	}
	fmt.Println("PHANTOWD_RC0_TLS_PARTIAL_RECOVERY startup=refused resume=refused wrong_approval=refused retained=verified original_inode=true retry=verified")
	return nil
}
