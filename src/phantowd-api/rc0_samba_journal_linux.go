// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"golang.org/x/sys/unix"
)

type rc0SambaJournalReview struct {
	SchemaVersion int    `json:"schema_version"`
	State         string `json:"state"`
	Revision      uint64 `json:"revision,omitempty"`
	Phase         string `json:"phase,omitempty"`
	StagePresent  bool   `json:"stage_present"`
}

func writeInheritedRC0SambaJournalReview(ctx context.Context, id string, output io.Writer) error {
	var report rc0SambaJournalReview
	if err := withWithdrawnRC0Boot(ctx, func() error {
		root, err := lockInheritedRC0StateRoot()
		if err != nil {
			return err
		}
		report, err = inspectRC0SambaJournal(root, id)
		return errors.Join(err, root.Close(), ctx.Err())
	}); err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(report)
}

// Review the on-disk files directly. Opening the normal identity Owner can
// advance interrupted command intents before the operator sees them.
func inspectRC0SambaJournal(root *os.File, id string) (rc0SambaJournalReview, error) {
	const identities = "service-identities"
	const registry = identities + "/registry/service-accounts.json"
	const operations = identities + "/operations/"
	if !rc0AbsentRole(root, ".service-identities.provisioning") || !rc0AbsentRole(root, identities+"/registry/.service-accounts.pending") {
		return rc0SambaJournalReview{}, errRC0Review
	}
	ledger, err := readRC0SambaJournalEvidence(root, registry, serviceaccounts.MaxInputBytes, serviceaccounts.Decode)
	if err != nil {
		return rc0SambaJournalReview{}, err
	}
	for index, account := range ledger.Accounts {
		if account.ID == id {
			if account.State != serviceaccounts.Disabled && account.State != serviceaccounts.Enabled {
				return rc0SambaJournalReview{}, errRC0Review
			}
			return inspectRC0AccountSambaJournal(root, operations+account.ID, account, uint64(index)+2, ledger.Revision)
		}
	}
	return rc0SambaJournalReview{}, errRC0Review
}

func inspectRC0AccountSambaJournal(root *os.File, directory string, account serviceaccounts.Account, earliest, latest uint64) (rc0SambaJournalReview, error) {
	if !rc0AbsentRole(root, directory+"/.identity-operation.pending") {
		return rc0SambaJournalReview{}, errRC0Review
	}
	native, err := readRC0SambaJournalEvidence(root, directory+"/identity-operation.json", identityprovision.MaxBytes, identityprovision.Decode)
	if err != nil || native.Phase != identityprovision.UnixConfirmed || native.RegistryRevision < earliest || native.RegistryRevision > latest ||
		!rc0SambaJournalIdentityMatches(account, native.Account) {
		return rc0SambaJournalReview{}, errors.Join(errRC0Review, err)
	}
	report := rc0SambaJournalReview{SchemaVersion: 1, State: "not-provisioned"}
	smb, status := openRC0ReviewDirectory(root, directory+"/smb", 0)
	if status == "absent" {
		return report, nil
	}
	if smb == nil {
		return rc0SambaJournalReview{}, errRC0Review
	}
	defer smb.Close()
	const stage = ".smb-operation.pending"
	var info unix.Stat_t
	if err := unix.Fstatat(int(smb.Fd()), stage, &info, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if info.Mode != unix.S_IFREG|0600 || info.Uid != 0 || info.Gid != 0 || info.Nlink != 1 || info.Size < 0 || info.Size > smbprovision.MaxBytes {
			return rc0SambaJournalReview{}, errRC0Review
		}
		report.StagePresent = true
	} else if !errors.Is(err, unix.ENOENT) {
		return rc0SambaJournalReview{}, errRC0Review
	}
	journal, err := readRC0SambaJournalEvidence(smb, "smb-operation.json", smbprovision.MaxBytes, smbprovision.Decode)
	if errors.Is(err, unix.ENOENT) {
		report.State = "review-required"
		return report, nil
	}
	if err != nil || journal.NativeRevision != native.Revision || !rc0SambaJournalIdentityMatches(account, journal.Account) {
		return rc0SambaJournalReview{}, errors.Join(errRC0Review, err)
	}
	report.State, report.Revision, report.Phase = "journal-observed", journal.Revision, journal.Phase
	switch journal.Phase {
	case smbprovision.CreateIntent, smbprovision.PasswordIntent, smbprovision.EnableIntent, smbprovision.DisableIntent, smbprovision.ReviewRequired:
		report.State = "review-required"
	}
	if report.StagePresent {
		report.State = "review-required"
	}
	return report, nil
}

func rc0SambaJournalIdentityMatches(registered, journal serviceaccounts.Account) bool {
	journal.State = registered.State
	return registered == journal
}

func readRC0SambaJournalEvidence[T any](root *os.File, name string, max int64, decode func(io.Reader) (T, error)) (T, error) {
	var zero T
	file, err := openRC0PrivateFile(root, name, max)
	if err != nil {
		return zero, err
	}
	data, observed, readErr := readPrivateStartupFile(file, 0, max)
	defer clear(data)
	if err := errors.Join(readErr, file.Close()); err != nil {
		return zero, err
	}
	var after unix.Stat_t
	if observed.Gid != 0 || unix.Fstatat(int(root.Fd()), name, &after, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) != nil || observed != after {
		return zero, errRC0Review
	}
	return decode(bytes.NewReader(data))
}
