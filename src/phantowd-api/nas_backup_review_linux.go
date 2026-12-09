// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/fileservice"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"golang.org/x/sys/unix"
)

type nasBackupReview struct {
	SchemaVersion         int    `json:"schema_version"`
	Scope                 string `json:"scope"`
	ExpectedRevision      uint64 `json:"expected_revision"`
	CandidateRevision     uint64 `json:"candidate_revision"`
	CurrentBackupSHA256   string `json:"current_backup_sha256"`
	ProposedBackupSHA256  string `json:"proposed_backup_sha256"`
	CandidatePolicySHA256 string `json:"candidate_policy_sha256"`
	MatchesCurrent        bool   `json:"matches_current"`
}

func writeInheritedNASBackupReview(output io.Writer) error {
	current, err := readNASBackupFile(3)
	if err != nil {
		return err
	}
	defer clear(current)
	proposed, err := readNASBackupFile(4)
	if err != nil {
		return err
	}
	defer clear(proposed)
	baseline, err := naspolicy.DecodeBackup(current)
	if err != nil {
		return err
	}
	candidate, err := naspolicy.RestoreCandidate(proposed, baseline.Revision)
	if err != nil {
		return err
	}
	if err := fileservice.ValidateRetainedNFSBindings(baseline.FileServices, candidate.FileServices); err != nil {
		return err
	}
	wire, err := json.Marshal(candidate)
	if err != nil {
		return err
	}
	defer clear(wire)
	return json.NewEncoder(output).Encode(nasBackupReview{
		SchemaVersion: 1, Scope: "offline-nas-backup-review-only",
		ExpectedRevision: baseline.Revision, CandidateRevision: candidate.Revision,
		CurrentBackupSHA256: backupDigest(current), ProposedBackupSHA256: backupDigest(proposed),
		CandidatePolicySHA256: backupDigest(wire), MatchesCurrent: naspolicy.SameDefinitions(baseline, candidate),
	})
}

func writeInheritedNASBackupPolicy(output io.Writer, expectedRevision, expectedDigest string) error {
	revision, err := strconv.ParseUint(expectedRevision, 10, 64)
	if err != nil || strconv.FormatUint(revision, 10) != expectedRevision || revision < 2 || !validRC0SHA256(expectedDigest) {
		return naspolicy.ErrInvalid
	}
	backup, err := readNASBackupFile(3)
	if err != nil {
		return err
	}
	defer clear(backup)
	if backupDigest(backup) != expectedDigest {
		return naspolicy.ErrInvalid
	}
	policy, err := naspolicy.SavedConfirmation(backup, revision)
	if err != nil {
		return err
	}
	defer clear(policy)
	n, err := output.Write(policy)
	if err == nil && n != len(policy) {
		return io.ErrShortWrite
	}
	return err
}

func readNASBackupFile(descriptor int) ([]byte, error) {
	file, err := takeStartupFile(descriptor, unix.S_IFREG)
	if err != nil {
		return nil, err
	}
	data, _, err := readPrivateStartupFile(file, uint32(os.Geteuid()), naspolicy.MaxBackupBytes)
	if err := errors.Join(err, file.Close()); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

func backupDigest(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}
