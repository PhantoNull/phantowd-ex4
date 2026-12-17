//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package identityowner

import (
	"context"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

const (
	accountPending        = "pending"
	accountConfirmed      = "confirmed"
	accountReviewRequired = "review-required"
	sambaNotEnrolled      = "not-enrolled"
)

// AccountsReview shows the desired registry and last journal decisions. It
// describes persisted evidence, not the current passdb, sessions or grants.
type AccountsReview struct {
	RegistryRevision uint64          `json:"registry_revision,string"`
	Accounts         []AccountReview `json:"accounts"`
}

type AccountReview struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	DesiredState  string `json:"desired_state"`
	NativeStatus  string `json:"native_status"`
	SambaStatus   string `json:"samba_status"`
	SambaRevision uint64 `json:"samba_revision,string,omitempty"`
}

func (r AccountsReview) Valid() bool {
	if r.Accounts == nil || len(r.Accounts) > serviceaccounts.MaxLive ||
		r.RegistryRevision < uint64(len(r.Accounts))+1 {
		return false
	}
	identities := shareconfig.Config{
		Format: shareconfig.Format, SchemaVersion: 1, Revision: 1,
		Volumes: []shareconfig.Volume{}, Shares: []shareconfig.Share{},
		Users: make([]shareconfig.User, 0, len(r.Accounts)),
	}
	for _, row := range r.Accounts {
		if row.DesiredState != serviceaccounts.Disabled && row.DesiredState != serviceaccounts.Enabled {
			return false
		}
		switch row.NativeStatus {
		case accountPending, accountConfirmed, accountReviewRequired:
		default:
			return false
		}
		switch row.SambaStatus {
		case sambaNotEnrolled:
			if row.SambaRevision != 0 {
				return false
			}
		case accountPending, serviceaccounts.Disabled, serviceaccounts.Enabled, accountReviewRequired:
			if row.NativeStatus != accountConfirmed || row.SambaRevision == 0 {
				return false
			}
		default:
			return false
		}
		identities.Users = append(identities.Users, shareconfig.User{ID: row.ID, Name: row.Name})
	}
	return identities.Validate() == nil
}

// ReviewAccounts reads the admitted stores under the Owner gate. It leaves
// interrupted intents and the Samba backend untouched.
func (o *Owner) ReviewAccounts(ctx context.Context) (AccountsReview, error) {
	if err := o.enter(ctx); err != nil {
		return AccountsReview{}, err
	}
	defer o.mu.Unlock()
	registry, native, samba, err := o.scanSnapshot(loadedSnapshot)
	if err != nil {
		return AccountsReview{}, err
	}
	if ctx.Err() != nil {
		return AccountsReview{}, ErrUnavailable
	}
	sambaByID := make(map[string]smbprovision.Journal, len(samba))
	for _, journal := range samba {
		sambaByID[journal.Account.ID] = journal
	}
	view := AccountsReview{
		RegistryRevision: registry.Revision,
		Accounts:         make([]AccountReview, 0, len(registry.Accounts)),
	}
	for index, account := range registry.Accounts {
		row := AccountReview{
			ID: account.ID, Name: account.Name, DesiredState: account.State, SambaStatus: sambaNotEnrolled,
		}
		switch native[index].Phase {
		case identityprovision.UnixConfirmed:
			row.NativeStatus = accountConfirmed
		case identityprovision.Reserved, identityprovision.GroupConfirmed:
			row.NativeStatus = accountPending
		default:
			row.NativeStatus = accountReviewRequired
		}
		if journal, ok := sambaByID[account.ID]; ok {
			row.SambaRevision = journal.Revision
			switch journal.Phase {
			case smbprovision.Reserved:
				row.SambaStatus = accountPending
			case smbprovision.DisabledNoPassword, smbprovision.CredentialSetDisabled, smbprovision.Disabled:
				row.SambaStatus = serviceaccounts.Disabled
			case smbprovision.Enabled:
				row.SambaStatus = serviceaccounts.Enabled
			default:
				row.SambaStatus = accountReviewRequired
			}
		}
		view.Accounts = append(view.Accounts, row)
	}
	if !view.Valid() || ctx.Err() != nil {
		return AccountsReview{}, ErrUnavailable
	}
	return view, nil
}
