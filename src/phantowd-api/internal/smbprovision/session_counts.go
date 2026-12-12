// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package smbprovision

import (
	"encoding/json"
	"strconv"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/serviceaccounts"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/shareconfig"
)

// SessionCounts is the redacted projection of one complete status traversal.
// The unfiltered status worker can include disconnected or stale records.
type SessionCounts struct {
	RegistryRevision uint64                `json:"registry_revision,string"`
	Accounts         []AccountSessionCount `json:"accounts"`
	ControlVerified  bool                  `json:"control_verified,omitempty"`
}

type AccountSessionCount struct {
	ID       string `json:"id"`
	Recorded int    `json:"recorded_sessions"`
}

func (s SessionCounts) Valid() bool {
	if s.Accounts == nil || len(s.Accounts) > serviceaccounts.MaxLive ||
		s.RegistryRevision < uint64(len(s.Accounts))+1 {
		return false
	}
	seen := make(map[string]bool, len(s.Accounts))
	total := 0
	for _, row := range s.Accounts {
		if !shareconfig.ValidUserID(row.ID) || seen[row.ID] || row.Recorded < 0 ||
			row.Recorded > MaxStatusBytes-total {
			return false
		}
		seen[row.ID] = true
		total += row.Recorded
	}
	return true
}

// ParseSessionCounts accepts only the complete census and attributes every row
// to an identity in the admitted registry using all three Unix identity fields.
// Unrecognized or unqualified rows prevent reporting zero for any account.
func ParseSessionCounts(data []byte, registry serviceaccounts.Registry) (SessionCounts, error) {
	if registry.Validate() != nil || len(registry.Accounts) > serviceaccounts.MaxLive {
		return SessionCounts{}, ErrInvalid
	}
	activity, sessions, err := parseStatusActivity(data)
	if err != nil || !activity.Complete {
		return SessionCounts{}, ErrObservation
	}
	report := SessionCounts{
		RegistryRevision: registry.Revision, Accounts: make([]AccountSessionCount, 0, len(registry.Accounts)),
	}
	byName := make(map[string]int, len(registry.Accounts))
	for i, account := range registry.Accounts {
		if account.State == serviceaccounts.Retired {
			return SessionCounts{}, ErrInvalid
		}
		byName[account.Name] = i
		report.Accounts = append(report.Accounts, AccountSessionCount{ID: account.ID})
	}
	for key, raw := range sessions {
		var row struct {
			ID     string  `json:"session_id"`
			Name   string  `json:"username"`
			UID    *uint32 `json:"uid"`
			GID    *uint32 `json:"gid"`
			Server struct {
				PID      string `json:"pid"`
				Task     string `json:"task_id"`
				Node     string `json:"vnn"`
				UniqueID string `json:"unique_id"`
			} `json:"server_id"`
		}
		if json.Unmarshal(raw, &row) != nil || row.ID != key || canonicalSessionNumber(key, 64) == 0 ||
			canonicalSessionNumber(row.Server.PID, 32) <= 1 || row.Server.Task != "0" ||
			row.Server.Node != "4294967295" || canonicalSessionNumber(row.Server.UniqueID, 64) == 0 ||
			row.Server.UniqueID == "18446744073709551615" || row.UID == nil || row.GID == nil {
			return SessionCounts{}, ErrObservation
		}
		index, ok := byName[row.Name]
		if !ok {
			return SessionCounts{}, ErrObservation
		}
		account := registry.Accounts[index]
		if *row.UID != account.UID || *row.GID != account.GID {
			return SessionCounts{}, ErrObservation
		}
		report.Accounts[index].Recorded++
	}
	if !report.Valid() {
		return SessionCounts{}, ErrObservation
	}
	return report, nil
}

func canonicalSessionNumber(raw string, bits int) uint64 {
	value, err := strconv.ParseUint(raw, 10, bits)
	if err != nil || strconv.FormatUint(value, 10) != raw {
		return 0
	}
	return value
}
