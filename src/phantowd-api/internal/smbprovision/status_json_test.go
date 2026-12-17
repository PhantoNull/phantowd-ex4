// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package smbprovision

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
)

func TestSessionCountsRequireCompleteQualifiedAccountEvidence(t *testing.T) {
	registry, err := serviceaccounts.New(21000, 21001)
	if err != nil {
		t.Fatal(err)
	}
	registry.Revision = 3
	registry.Accounts = []serviceaccounts.Account{
		{ID: "writer", Name: "localwriter", UID: 21000, GID: 21000, State: serviceaccounts.Enabled},
		{ID: "peer", Name: "localpeer", UID: 21001, GID: 21001, State: serviceaccounts.Enabled},
	}
	const input = `{"version":"4.25.3","smb_conf":"/etc/samba/smb.conf","sessions":{"5":{"session_id":"5","username":"localwriter","uid":21000,"gid":21000,"server_id":{"pid":"1000","task_id":"0","vnn":"4294967295","unique_id":"7"}}},"tcons":{},"open_files":{},"phantowd_complete":true}`
	report, err := ParseSessionCounts([]byte(input), registry)
	encoded, encodeErr := json.Marshal(report)
	const expected = `{"registry_revision":"3","accounts":[{"id":"writer","recorded_sessions":1},{"id":"peer","recorded_sessions":0}]}`
	if err != nil || encodeErr != nil || string(encoded) != expected {
		t.Fatalf("unexpected projection %s: %v %v", encoded, err, encodeErr)
	}
	for _, change := range [][2]string{
		{`,"phantowd_complete":true`, ""},
		{`"username":"localwriter"`, `"username":"unmanaged"`},
		{`"uid":21000`, `"uid":21001`},
		{`"gid":21000`, `"gid":null`},
		{`"session_id":"5"`, `"session_id":"6"`},
		{`"unique_id":"7"`, `"unique_id":"18446744073709551615"`},
		{`"task_id":"0"`, `"task_id":"1"`},
	} {
		got, err := ParseSessionCounts([]byte(strings.Replace(input, change[0], change[1], 1)), registry)
		if err == nil || got.Accounts != nil || got.RegistryRevision != 0 {
			t.Fatalf("uncertain evidence produced a count: %v, %v", got, err)
		}
	}
}

func TestSambaActivityRequiresCompleteReport(t *testing.T) {
	const header = `{"version":"4.22.11","smb_conf":"/etc/samba/smb.conf",`
	const sections = `"sessions":{},"tcons":{},"open_files":{}`
	const rc0Idle = `{"timestamp":"2026-11-29T03:44:26.296210+0000","version":"4.25.1","smb_conf":"/etc/samba/smb.conf","sessions":{},"tcons":{},"open_files":{},"phantowd_complete":true}`
	for _, tc := range []struct {
		name, data string
		want       Activity
		bad        bool
	}{
		{"empty", header + sections + `,"phantowd_complete":true}`, Activity{Complete: true}, false},
		{"RC0 4.25.1 idle capture", rc0Idle, Activity{Complete: true}, false},
		{"RC0 4.25.3 complete census", strings.Replace(rc0Idle, "4.25.1", "4.25.3", 1), Activity{Complete: true}, false},
		{"RC0 unmarked census", strings.Replace(rc0Idle, `,"phantowd_complete":true`, "", 1), Activity{}, false},
		{"legacy", header + sections + `}`, Activity{}, false},
		{"active", header + `"sessions":{"a":{}},"tcons":{"b":{}},"open_files":{"c":{},"d":{}},"phantowd_complete":true}`,
			Activity{Sessions: 1, Trees: 1, OpenFiles: 2, Complete: true}, false},
		{"missing locks", header + `"sessions":{},"tcons":{},"phantowd_complete":true}`, Activity{}, true},
		{"null locks", header + `"sessions":{},"tcons":{},"open_files":null,"phantowd_complete":true}`, Activity{}, true},
		{"duplicate", header + sections + `,"phantowd_complete":false,"phantowd_complete":true}`, Activity{}, true},
		{"trailing", header + sections + `,"phantowd_complete":true}{}`, Activity{}, true},
		{"wrong marker type", header + sections + `,"phantowd_complete":"true"}`, Activity{}, true},
		{"wrong config", strings.Replace(header, "/etc/samba/smb.conf", "/etc/smb.conf", 1) + sections + `}`, Activity{}, true},
		{"unknown version", strings.Replace(header, "4.22.11", "4.23.0", 1) + sections + `}`, Activity{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseActivity([]byte(tc.data))
			if (err != nil) != tc.bad || got != tc.want {
				t.Fatalf("census = %+v, error = %v", got, err)
			}
		})
	}
}
