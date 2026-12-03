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
	"slices"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyevidence"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/passwordhash"
	"golang.org/x/sys/unix"
)

type rc0InitialConfirmation struct {
	installation          string
	policy, tls           []byte
	policyProof, tlsProof unix.Stat_t
	admin                 setupRequest
	uid, gid              uint32
}

// Reconcile only the original three-role, revision-1 state. The caller holds
// the parent lock. No role is created or repaired and no boot grant is issued.
func resumeRC0State(ctx context.Context, parent *os.File, confirmed rc0InitialConfirmation) (result error) {
	stagedAbsent := rc0AbsentRole(parent, rc0StateStage)
	if stagedAbsent == rc0AbsentRole(parent, rc0StateName) || ctx.Err() != nil {
		return errRC0Review
	}
	name := rc0StateStage
	if stagedAbsent {
		name = rc0StateName
	}
	stage, err := openRC0Role(parent, name, unix.O_PATH|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, stage.Close()) }()
	root, err := lockRC0StateRoot(stage)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, root.Close()) }()
	var rootStamp unix.Stat_t
	if unix.Fstat(int(root.Fd()), &rootStamp) != nil ||
		requireRC0InitialRoles(root, "accounts", rc0TLSIdentity, "nas-policy") != nil {
		return errRC0Review
	}
	policy, err := openRC0Role(root, "nas-policy", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, policy.Close()) }()
	owner, err := admitRC0Policy(ctx, policy, confirmed.installation, confirmed.policy, confirmed.policyProof)
	if owner != nil {
		defer func() { result = errors.Join(result, owner.Close()) }()
	}
	if err != nil || requireRC0InitialRoles(policy, "nas-evidence.json", "nas-services.json") != nil {
		return errRC0Review
	}
	accounts, err := lockRC0Administrator(root, confirmed.uid, confirmed.gid)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, accounts.Close()) }()
	if requireRC0InitialRoles(accounts, "accounts.json") != nil {
		return errRC0Review
	}
	account, err := openRC0OwnedFile(accounts, "accounts.json", confirmed.uid, admincredentials.MaxBytes)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, account.Close()) }()
	accountStamp, err := confirmRC0InitialAdministrator(ctx, account, confirmed)
	if err != nil {
		return err
	}
	identity, err := openRC0TLSIdentity(root)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, identity.Close()) }()
	bundle, tlsStamp, err := readPrivateStartupFile(identity, 0, maxTLSIdentityBytes)
	defer clear(bundle)
	if err != nil || !bytes.Equal(bundle, confirmed.tls) ||
		(tlsStamp.Dev == confirmed.tlsProof.Dev && tlsStamp.Ino == confirmed.tlsProof.Ino) {
		return errRC0Review
	}

	for _, role := range []struct {
		name  string
		limit int64
	}{{"nas-evidence.json", naspolicyevidence.MaxRecordBytes}, {"nas-services.json", naspolicy.MaxInputBytes}} {
		file, err := openRC0PrivateFile(policy, role.name, role.limit)
		if err != nil {
			return err
		}
		if err := errors.Join(file.Sync(), file.Close()); err != nil {
			return err
		}
	}
	for _, file := range []*os.File{account, identity, accounts, policy, root} {
		if err := file.Sync(); err != nil {
			return err
		}
	}
	if _, err := owner.Snapshot(ctx); err != nil {
		return err
	}
	if !matchesRC0InitialStamp(parent, name, rootStamp) || !matchesRC0InitialStamp(root, rc0TLSIdentity, tlsStamp) ||
		!matchesRC0InitialStamp(accounts, "accounts.json", accountStamp) ||
		requireRC0InitialRoles(accounts, "accounts.json") != nil || ctx.Err() != nil {
		return errRC0Review
	}
	if stagedAbsent {
		if !rc0AbsentRole(parent, rc0StateStage) {
			return errRC0Review
		}
		return parent.Sync()
	}
	return publishStagedRC0State(parent)
}

func requireRC0InitialRoles(directory *os.File, expected ...string) error {
	names, err := listRC0InitialRoles(directory, len(expected))
	if err != nil {
		return err
	}
	if !slices.Equal(names, expected) {
		return errRC0Review
	}
	return nil
}

func listRC0InitialRoles(directory *os.File, limit int) ([]string, error) {
	cursor, err := openRC0Role(directory, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOATIME)
	if err != nil {
		return nil, err
	}
	names, readErr := cursor.Readdirnames(limit + 1)
	extra, endErr := cursor.Readdirnames(1)
	if cursor.Close() != nil || (readErr != nil && !errors.Is(readErr, io.EOF)) ||
		len(names) > limit || len(extra) != 0 || !errors.Is(endErr, io.EOF) {
		return nil, errRC0Review
	}
	slices.Sort(names)
	return names, nil
}

func confirmRC0InitialAdministrator(ctx context.Context, account *os.File, confirmed rc0InitialConfirmation) (unix.Stat_t, error) {
	data, stamp, err := readPrivateStartupFile(account, confirmed.uid, admincredentials.MaxBytes)
	defer clear(data)
	if err != nil || stamp.Gid != confirmed.gid {
		return stamp, errRC0Review
	}
	doc, err := admincredentials.Decode(bytes.NewReader(data))
	if err != nil || doc.Revision != 1 || doc.Admin.Username != confirmed.admin.Username {
		return stamp, errRC0Review
	}
	canonical, err := json.Marshal(doc)
	defer clear(canonical)
	if err != nil || !bytes.Equal(data, canonical) {
		return stamp, errRC0Review
	}
	password := []byte(confirmed.admin.Password)
	defer clear(password)
	if matches, err := passwordhash.Verify(ctx, password, doc.Admin.PasswordHash); err != nil || !matches {
		return stamp, errRC0Review
	}
	return stamp, nil
}

func matchesRC0InitialStamp(root *os.File, name string, expected unix.Stat_t) bool {
	var observed unix.Stat_t
	return unix.Fstatat(int(root.Fd()), name, &observed, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT) == nil && observed == expected
}
