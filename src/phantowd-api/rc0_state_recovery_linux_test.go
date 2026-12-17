// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/admincredentials"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/passwordhash"
)

func TestRC0InitialRoleRosterRefusesUnknownEntries(t *testing.T) {
	dir := t.TempDir()
	root := mustOpenRC0Fixture(t, dir)
	for _, name := range []string{"nas-policy", "accounts", rc0TLSIdentity} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := requireRC0InitialRoles(root, "accounts", rc0TLSIdentity, "nas-policy"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".unknown"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := requireRC0InitialRoles(root, "accounts", rc0TLSIdentity, "nas-policy"); err == nil {
		t.Fatal("an unknown role was admitted to initial-state recovery")
	}
}

func TestRC0InitialAdministratorRequiresOriginalRevisionAndCredentials(t *testing.T) {
	ctx := context.Background()
	const password = "initial test passphrase"
	encoded, err := passwordhash.Hash(ctx, []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	account := admincredentials.Account{Username: "fixture-admin", PasswordHash: encoded}
	confirmed := rc0InitialConfirmation{uid: uint32(os.Geteuid()), gid: uint32(os.Getegid())}
	for _, tc := range []struct {
		name     string
		revision uint64
		username string
		password string
		valid    bool
	}{
		{"initial", 1, account.Username, password, true},
		{"different name", 1, "other-admin", password, false},
		{"different password", 1, account.Username, "different fixture passphrase", false},
		{"later revision", 2, account.Username, password, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(admincredentials.Document{Version: admincredentials.Version, Revision: tc.revision, Admin: account})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "accounts.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			confirmed.admin = setupRequest{Username: tc.username, Password: tc.password}
			if _, err := confirmRC0InitialAdministrator(ctx, file, confirmed); (err == nil) != tc.valid {
				t.Fatalf("credential confirmation result: %v", err)
			}
		})
	}
}
