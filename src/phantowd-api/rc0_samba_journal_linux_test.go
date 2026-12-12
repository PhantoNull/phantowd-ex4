// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
)

func TestRC0SambaAccountReviewRetainsUncertainEvidence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires disposable root-owned state")
	}
	rootPath := t.TempDir()
	root, err := os.Open(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	write := func(relative string, value any) {
		t.Helper()
		path := filepath.Join(rootPath, relative)
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	registry := serviceaccounts.Registry{Format: serviceaccounts.Format, SchemaVersion: 1, Revision: 7,
		FirstID: 20000, LastID: 20003, Accounts: []serviceaccounts.Account{
			{ID: "active", Name: "testactive", UID: 20000, GID: 20000, State: serviceaccounts.Enabled},
			{ID: "pending", Name: "testpending", UID: 20001, GID: 20001, State: serviceaccounts.Disabled},
			{ID: "new", Name: "testnew", UID: 20002, GID: 20002, State: serviceaccounts.Disabled},
			{ID: "retired", Name: "testretired", UID: 20003, GID: 20003, State: serviceaccounts.Retired},
		}}
	const registryPath = "service-identities/registry/service-accounts.json"
	const directory = rc0SambaOperationsDirectory + "active/smb/"
	const journalPath = directory + "smb-operation.json"
	const stagePath = directory + ".smb-operation.pending"
	write(registryPath, registry)
	for _, index := range []int{0, 2} {
		account := registry.Accounts[index]
		account.State = serviceaccounts.Disabled
		write(rc0SambaOperationsDirectory+account.ID+"/identity-operation.json", identityprovision.Journal{
			Format: identityprovision.Format, SchemaVersion: 1, Revision: 5, RegistryRevision: uint64(index) + 2,
			Account: account, Phase: identityprovision.UnixConfirmed,
		})
	}
	account := registry.Accounts[0]
	account.State = serviceaccounts.Disabled
	journal := smbprovision.Journal{Format: smbprovision.Format, SchemaVersion: 1, Revision: 8, NativeRevision: 5,
		Account: account, SID: "S-1-5-21-1-2-3-4", Phase: smbprovision.DisableIntent}
	write(journalPath, journal)
	write(stagePath, "interrupted stage")
	read := func(relative string) ([]byte, os.FileInfo) {
		t.Helper()
		path := filepath.Join(rootPath, relative)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return data, info
	}
	beforeJournal, beforeJournalInfo := read(journalPath)
	beforeStage, beforeStageInfo := read(stagePath)

	report, err := inspectRC0SambaAccounts(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	const expected = `{"schema_version":1,"registry_revision":7,"accounts":[` +
		`{"id":"active","registry_state":"enabled","journal":{"schema_version":1,"state":"review-required","revision":8,"phase":"disable-intent","stage_present":true}},` +
		`{"id":"pending","registry_state":"disabled","journal":null},` +
		`{"id":"new","registry_state":"disabled","journal":{"schema_version":1,"state":"not-provisioned","stage_present":false}},` +
		`{"id":"retired","registry_state":"retired","journal":null}]}`
	if string(encoded) != expected {
		t.Fatalf("unexpected inventory: %s", encoded)
	}
	single, err := inspectRC0SambaJournal(root, "active")
	if err != nil || single != *report.Accounts[0].Journal {
		t.Fatalf("single-account review differed: %+v, %v", single, err)
	}
	afterJournal, afterJournalInfo := read(journalPath)
	afterStage, afterStageInfo := read(stagePath)
	if !bytes.Equal(beforeJournal, afterJournal) || !bytes.Equal(beforeStage, afterStage) ||
		!os.SameFile(beforeJournalInfo, afterJournalInfo) || !os.SameFile(beforeStageInfo, afterStageInfo) {
		t.Fatal("review modified the interrupted journal or stage")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := inspectRC0SambaAccounts(ctx, root); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled review returned %v", err)
	}
	const registryStage = "service-identities/registry/.service-accounts.pending"
	write(registryStage, registry)
	if report, err := inspectRC0SambaAccounts(context.Background(), root); !errors.Is(err, errRC0Review) || report.Accounts != nil {
		t.Fatalf("accepted staged registry: %+v, %v", report, err)
	}
	if err := os.Remove(filepath.Join(rootPath, registryStage)); err != nil {
		t.Fatal(err)
	}
	registry.Revision = 1
	write(registryPath, registry)
	if report, err := inspectRC0SambaAccounts(context.Background(), root); !errors.Is(err, errRC0Review) || report.Accounts != nil {
		t.Fatalf("accepted impossible registry revision: %+v, %v", report, err)
	}
}
