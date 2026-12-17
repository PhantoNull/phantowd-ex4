// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
)

func TestSambaAccountJournalPreflightOnlyRefusesKnownMismatches(t *testing.T) {
	tests := []struct {
		name, action, state, phase string
		expected                   uint64
		refused                    bool
	}{
		{"stale disable", rc0DisableForRotation, "journal-observed", smbprovision.Enabled, 6, true},
		{"replace while enabled", rc0ReplaceSambaPassword, "journal-observed", smbprovision.Enabled, 7, true},
		{"stale reenable", rc0ReenableSambaAccount, "journal-observed", smbprovision.CredentialSetDisabled, 6, true},
		{"current disable", rc0DisableForRotation, "journal-observed", smbprovision.Enabled, 7, false},
		{"current replacement", rc0ReplaceSambaPassword, "journal-observed", smbprovision.Disabled, 7, false},
		{"current reenable", rc0ReenableSambaAccount, "journal-observed", smbprovision.CredentialSetDisabled, 7, false},
		{"uncertain intent", rc0ReplaceSambaPassword, "review-required", smbprovision.PasswordIntent, 6, false},
		{"absent journal", rc0DisableForRotation, "not-provisioned", "", 6, false},
		{"enable before account creation", rc0EnableSambaAccount, "not-provisioned", "", 0, true},
		{"set password before account creation", rc0SetSambaPassword, "not-provisioned", "", 0, true},
		{"enable before setting password", rc0EnableSambaAccount, "journal-observed", smbprovision.DisabledNoPassword, 0, true},
		{"set initial password", rc0SetSambaPassword, "journal-observed", smbprovision.DisabledNoPassword, 0, false},
		{"repeat initial password", rc0SetSambaPassword, "journal-observed", smbprovision.CredentialSetDisabled, 0, true},
		{"enable provisioned account", rc0EnableSambaAccount, "journal-observed", smbprovision.CredentialSetDisabled, 0, false},
		{"idempotent enable", rc0EnableSambaAccount, "journal-observed", smbprovision.Enabled, 0, false},
		{"preserve the existing enable recovery path", rc0EnableSambaAccount, "review-required", smbprovision.EnableIntent, 0, false},
		{"create a new account", rc0CreateSambaAccount, "not-provisioned", "", 0, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report := rc0SambaJournalReview{State: test.state, Phase: test.phase, Revision: 7}
			if got := sambaAccountRefusedByJournal(test.action, test.expected, report); got != test.refused {
				t.Fatalf("refused = %t, want %t", got, test.refused)
			}
		})
	}
}
