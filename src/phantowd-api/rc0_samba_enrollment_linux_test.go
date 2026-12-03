// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
)

func TestSambaRotationJournalPreflightOnlyRefusesKnownMismatches(t *testing.T) {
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
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			report := rc0SambaJournalReview{State: test.state, Phase: test.phase, Revision: 7}
			if got := sambaRotationRefusedByJournal(test.action, test.expected, report); got != test.refused {
				t.Fatalf("refused = %t, want %t", got, test.refused)
			}
		})
	}
}
