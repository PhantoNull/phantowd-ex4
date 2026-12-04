// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
)

type rc0StartupStage string

const (
	rc0StartupGrant            rc0StartupStage = "boot-grant"
	rc0StartupSpawn            rc0StartupStage = "supervisor-spawn"
	rc0StartupReadiness        rc0StartupStage = "readiness"
	rc0StartupAccounts         rc0StartupStage = "administrator-state"
	rc0StartupTLS              rc0StartupStage = "tls-identity"
	rc0StartupEntropy          rc0StartupStage = "entropy"
	rc0StartupAPI              rc0StartupStage = "management-api"
	rc0StartupPolicy           rc0StartupStage = "policy-peer"
	rc0StartupStorageAdmission rc0StartupStage = "storage-admission"
	rc0StartupSMBConfig        rc0StartupStage = "smb-prepare"
	rc0StartupSMBState         rc0StartupStage = "smb-state"
	rc0StartupSMB              rc0StartupStage = "smb-start"
	rc0StartupNFS              rc0StartupStage = "nfs-start"
	rc0StartupNFSConfig        rc0StartupStage = "nfs-prepare"
	rc0StartupNFSRecover       rc0StartupStage = "nfs-recovery"
	rc0StartupISCSI            rc0StartupStage = "iscsi-start"
	rc0StartupISCSICredentials rc0StartupStage = "iscsi-credentials"
)

func (stage rc0StartupStage) valid() bool {
	switch stage {
	case rc0StartupGrant, rc0StartupSpawn, rc0StartupReadiness, rc0StartupAccounts,
		rc0StartupTLS, rc0StartupEntropy, rc0StartupAPI, rc0StartupPolicy, rc0StartupStorageAdmission, rc0StartupSMBConfig,
		rc0StartupSMBState, rc0StartupSMB, rc0StartupNFS, rc0StartupNFSConfig,
		rc0StartupNFSRecover, rc0StartupISCSI, rc0StartupISCSICredentials:
		return true
	default:
		return false
	}
}

// The serial console sees only the built-in stage and reason. The original
// error remains available for review and cleanup decisions in this process.
type rc0StartupError struct {
	stage  rc0StartupStage
	reason string
	cause  error
}

func rc0StartupFailure(stage rc0StartupStage, cause error) *rc0StartupError {
	reason := "refused"
	switch {
	case errors.Is(cause, context.Canceled):
		reason = "canceled"
	case errors.Is(cause, context.DeadlineExceeded), errors.Is(cause, os.ErrDeadlineExceeded):
		reason = "deadline"
	case errors.Is(cause, io.EOF), errors.Is(cause, io.ErrUnexpectedEOF):
		reason = "closed"
	}
	return &rc0StartupError{stage: stage, reason: reason, cause: cause}
}

func (err *rc0StartupError) Error() string {
	result := "stage=" + string(err.stage) + " reason=" + err.reason
	if err.stage == rc0StartupNFS {
		if step := nfsowner.StartupFailureStep(err.cause); step != "" {
			result += " step=" + step
		}
	}
	return result
}

func (err *rc0StartupError) Unwrap() error { return err.cause }
