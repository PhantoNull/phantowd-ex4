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

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"golang.org/x/sys/unix"
)

const (
	rc0CreateSambaAccount   = "create-disabled"
	rc0SetSambaPassword     = "set-password"
	rc0EnableSambaAccount   = "enable"
	rc0ReviewSambaJournal   = "review-journal"
	rc0ReviewSambaPassdb    = "review-passdb"
	rc0ResetReviewedSamba   = "reset-reviewed-password"
	rc0ResetReviewedConsole = "reset-reviewed-password-console"
	rc0DisableReviewedSamba = "disable-reviewed-account"
	rc0ReviewSambaRotation  = "review-rotation"
	rc0DisableForRotation   = "disable-for-rotation"
	rc0ReplaceSambaPassword = "replace-password"
	rc0ReenableSambaAccount = "reenable"
)

func configureInheritedRC0SambaAccount(ctx context.Context, action, id string, expected uint64, input io.Reader, output io.Writer) error {
	if developmentBrowserEnrollment || ctx == nil || ctx.Err() != nil ||
		os.Getuid() != 0 || os.Geteuid() != 0 || (action == rc0ReviewSambaAccounts) != (id == "") {
		return errRC0Review
	}
	if action == rc0ReviewSambaJournal || action == rc0ReviewSambaAccounts {
		if expected != 0 || output == nil {
			return errRC0Review
		}
		return writeInheritedRC0SambaReview(ctx, id, output)
	}
	if action == rc0ReviewSambaPassdb {
		if expected == 0 || output == nil {
			return errRC0Review
		}
		return writeInheritedRC0SambaPassdbReview(ctx, id, expected, output)
	}
	if action == rc0DisableReviewedSamba {
		if expected == 0 {
			return errRC0Review
		}
		return disableInheritedRC0SambaReviewAccount(ctx, id, expected)
	}
	if action == rc0ResetReviewedConsole {
		if expected == 0 {
			return errRC0Review
		}
		return resetInheritedRC0SambaReviewPasswordFromConsole(ctx, id, expected)
	}
	var secret []byte
	var rotation, needsRevision bool
	switch action {
	case rc0ReviewSambaRotation:
		if output == nil {
			return errRC0Review
		}
		rotation = true
	case rc0DisableForRotation, rc0ReplaceSambaPassword, rc0ReenableSambaAccount, rc0ResetReviewedSamba:
		rotation, needsRevision = true, true
	}
	if needsRevision != (expected != 0) {
		return errRC0Review
	}
	switch action {
	case rc0CreateSambaAccount, rc0EnableSambaAccount, rc0ReviewSambaRotation, rc0DisableForRotation, rc0ReenableSambaAccount:
	case rc0SetSambaPassword, rc0ReplaceSambaPassword, rc0ResetReviewedSamba:
		if input == nil {
			return errRC0Review
		}
		raw, err := io.ReadAll(io.LimitReader(input, smbprovision.MaxPasswordBytes+2))
		defer clear(raw)
		secret = bytes.TrimSuffix(raw, []byte{'\n'})
		if err != nil || !smbprovision.ValidPassword(secret) {
			return errRC0Review
		}
	default:
		return errRC0Review
	}
	if action == rc0ResetReviewedSamba {
		return resetInheritedRC0SambaReviewPassword(ctx, id, expected, secret)
	}
	var reject func(*os.File) bool
	if needsRevision || action == rc0SetSambaPassword || action == rc0EnableSambaAccount {
		reject = func(root *os.File) bool {
			journal, err := inspectRC0SambaJournal(root, id)
			return err == nil && sambaAccountRefusedByJournal(action, expected, journal)
		}
	}
	if rotation {
		return withWithdrawnRC0Boot(ctx, func() error {
			stopped := func(ctx context.Context) bool { return ctx.Err() == nil && rc0BootServiceAbsent() }
			return withRC0SambaAccount(ctx, stopped, reject, func(owner *identityowner.Owner) error {
				return rotateRC0SambaAccount(ctx, owner, action, id, expected, secret, output)
			})
		})
	}
	return withRC0SambaAccount(ctx, nil, reject, func(owner *identityowner.Owner) error {
		return configureRC0SambaAccount(ctx, owner, action, id, secret)
	})
}

// A stable journal can establish a mismatch. Matching and incomplete evidence
// still goes through the normal owner and credential backend.
func sambaAccountRefusedByJournal(action string, expected uint64, journal rc0SambaJournalReview) bool {
	if journal.State == "not-provisioned" {
		return action == rc0SetSambaPassword || action == rc0EnableSambaAccount
	}
	if journal.State != "journal-observed" {
		return false
	}
	switch action {
	case rc0SetSambaPassword:
		return journal.Phase != smbprovision.DisabledNoPassword
	case rc0EnableSambaAccount:
		return journal.Phase != smbprovision.CredentialSetDisabled && journal.Phase != smbprovision.Enabled
	case rc0ReplaceSambaPassword:
		return journal.Revision != expected || journal.Phase != smbprovision.Disabled
	case rc0DisableForRotation, rc0ReenableSambaAccount:
		return journal.Revision != expected
	default:
		return false
	}
}

func withRC0SambaAccount(ctx context.Context, stopped func(context.Context) bool, reject func(*os.File) bool,
	operation func(*identityowner.Owner) error) (result error) {
	state, err := takeStartupFile(3, unix.S_IFDIR)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, state.Close()) }()
	root, err := lockRC0StateRoot(state)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	if reject != nil && reject(root) {
		return errRC0Review
	}
	samba, err := openRC0SambaState(root)
	if err != nil || samba == nil {
		return errors.Join(errRC0Review, err)
	}
	defer func() { result = errors.Join(result, samba.Close()) }()
	owner, configuration, _, err := openRC0SambaIdentities(ctx, root, samba, stopped)
	if configuration != nil {
		defer func() { result = errors.Join(result, configuration.Close()) }()
	}
	if owner != nil {
		defer func() { result = errors.Join(result, owner.Close()) }()
	}
	if err != nil {
		return err
	}
	return errors.Join(operation(owner), samba.check(root, rc0SambaStateRole))
}

func rotateRC0SambaAccount(ctx context.Context, owner *identityowner.Owner, action, id string,
	expected uint64, secret []byte, output io.Writer) error {
	evidence, err := owner.FileServiceSnapshot(ctx)
	if err != nil {
		return err
	}
	var enabled bool
	for _, account := range evidence.Registry.Accounts {
		if account.ID == id {
			enabled = account.State == serviceaccounts.Enabled
			break
		}
	}
	if !enabled {
		return errRC0Review
	}
	var journal smbprovision.Journal
	for _, account := range evidence.Samba {
		if account.Journal.Account.ID == id {
			journal = account.Journal
			break
		}
	}
	if journal.Phase != smbprovision.Enabled && journal.Phase != smbprovision.Disabled &&
		journal.Phase != smbprovision.CredentialSetDisabled {
		return errRC0Review
	}
	if action == rc0ReviewSambaRotation {
		return json.NewEncoder(output).Encode(struct {
			Revision uint64 `json:"revision"`
			Phase    string `json:"phase"`
		}{journal.Revision, journal.Phase})
	}
	if journal.Revision != expected {
		return errRC0Review
	}
	operation := owner.SMB(id)
	switch action {
	case rc0DisableForRotation:
		return operation.DisableOffline(ctx, expected)
	case rc0ReplaceSambaPassword:
		if journal.Phase == smbprovision.Disabled {
			return operation.SetPasswordDisabled(ctx, expected, secret)
		}
	case rc0ReenableSambaAccount:
		return operation.Enable(ctx, expected)
	}
	return errRC0Review
}

func configureRC0SambaAccount(ctx context.Context, owner *identityowner.Owner, action, id string, secret []byte) error {
	evidence, err := owner.FileServiceSnapshot(ctx)
	if err != nil {
		return err
	}
	var account serviceaccounts.Account
	var nativeRevision uint64
	for i, candidate := range evidence.Registry.Accounts {
		if candidate.ID == id {
			account = candidate
			nativeRevision = evidence.Native[i].Revision
			break
		}
	}
	if nativeRevision == 0 {
		return errRC0Review
	}
	var journal smbprovision.Journal
	for _, identity := range evidence.Samba {
		if identity.Journal.Account.ID == id {
			journal = identity.Journal
			break
		}
	}
	if account.State == serviceaccounts.Enabled && action == rc0EnableSambaAccount && journal.Phase == smbprovision.Enabled {
		return nil
	}
	if account.State != serviceaccounts.Disabled {
		return errRC0Review
	}
	operation := owner.SMB(id)
	switch action {
	case rc0CreateSambaAccount:
		if journal.Revision == 0 {
			if err := operation.Begin(ctx, nativeRevision); err != nil {
				return err
			}
			journal, err = operation.Load(ctx)
			if err != nil {
				return err
			}
		}
		if journal.Phase == smbprovision.Reserved {
			return operation.Step(ctx, journal.Revision)
		}
		if journal.Phase == smbprovision.DisabledNoPassword {
			return nil
		}
	case rc0SetSambaPassword:
		if journal.Phase == smbprovision.DisabledNoPassword {
			return operation.SetPasswordDisabled(ctx, journal.Revision, secret)
		}
	case rc0EnableSambaAccount:
		if journal.Phase == smbprovision.CredentialSetDisabled {
			if err := operation.Enable(ctx, journal.Revision); err != nil {
				return err
			}
		} else if journal.Phase != smbprovision.Enabled {
			return errRC0Review
		}
		return owner.SetDesiredState(ctx, evidence.Registry.Revision, id, serviceaccounts.Enabled)
	}
	return errRC0Review
}
