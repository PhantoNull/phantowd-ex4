// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
)

func TestRC0SambaPassdbReviewRequiresTheRecordedIdentity(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	account := serviceaccounts.Account{ID: "test-writer", Name: "writer", UID: 23000, GID: 23000, State: serviceaccounts.Disabled}
	journal := smbprovision.Journal{Format: smbprovision.Format, SchemaVersion: 1, Revision: 9,
		NativeRevision: 5, Account: account, SID: sid, Phase: smbprovision.ReviewRequired}
	enabled := smbprovision.Observation{Present: true, Name: account.Name, UID: account.UID, GID: account.GID, SID: sid}
	disabled := enabled
	disabled.Disabled = true
	wrong := enabled
	wrong.SID = "S-1-5-21-1-2-3-1002"
	for _, control := range []struct {
		name        string
		observation smbprovision.Observation
		want        string
	}{
		{"missing entry", smbprovision.Observation{}, "absent"},
		{"same enabled entry", enabled, "enabled"},
		{"same disabled entry", disabled, "disabled"},
		{"different SID", wrong, ""},
	} {
		t.Run(control.name, func(t *testing.T) {
			got, err := rc0SambaPassdbObservation(journal, control.observation)
			if control.want == "" {
				if got != (rc0SambaPassdbReview{}) || !errors.Is(err, errRC0Review) {
					t.Fatalf("unexpected result %+v (%v)", got, err)
				}
				return
			}
			if want := (rc0SambaPassdbReview{1, 9, control.want}); got != want || err != nil {
				t.Fatalf("got %+v (%v), want %+v", got, err, want)
			}
		})
	}
	journal.Revision, journal.SID = 3, ""
	if got, err := rc0SambaPassdbObservation(journal, disabled); got != (rc0SambaPassdbReview{}) || !errors.Is(err, errRC0Review) {
		t.Fatalf("unbound entry claimed as known: %+v (%v)", got, err)
	}
}
