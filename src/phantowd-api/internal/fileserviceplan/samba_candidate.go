// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package fileserviceplan

import (
	"errors"
	"slices"
)

// SambaIsolatedCandidate binds private lookup, isolated grant sections and
// exact root requests to ONE complete Plan. It is immutable candidate evidence,
// not a mount lease or launch authority. No caller-selected document may replace
// one part while preserving this candidate's freshness.
type SambaIsolatedCandidate struct {
	passwd, group, nss, sections string
	roots                        []SambaShareRoot
	freshness                    Freshness
	valid                        bool
}

func (p Plan) SambaIsolatedCandidate() (SambaIsolatedCandidate, error) {
	passwd, group, nss, err := p.SambaNSSCandidates()
	if err != nil {
		return SambaIsolatedCandidate{}, err
	}
	sections, roots, err := p.SambaShareCandidates()
	if err != nil || len(roots) == 0 {
		return SambaIsolatedCandidate{}, ErrNotReady
	}
	return SambaIsolatedCandidate{passwd: passwd, group: group, nss: nss,
		sections: sections, roots: roots, freshness: p.freshness, valid: true}, nil
}

// Documents returns fresh caller-owned containers. Globals, code/state/profile
// admission and runtime validation remain the service constructor's job.
func (c SambaIsolatedCandidate) Documents() (passwd, group, nss, sections string, roots []SambaShareRoot, err error) {
	if !c.valid {
		return "", "", "", "", nil, ErrNotReady
	}
	return c.passwd, c.group, c.nss, c.sections, slices.Clone(c.roots), nil
}

func (c SambaIsolatedCandidate) FreshAgainst(current Freshness) bool {
	return c.valid && c.freshness == current
}

// WithDisabledAccount accepts fresh identity proof for a verified passdb
// disable while keeping every input already installed in the original daemon.
func (c SambaIsolatedCandidate) WithDisabledAccount(plan Plan) (SambaIsolatedCandidate, error) {
	next, err := plan.SambaIsolatedCandidate()
	if err != nil || !c.valid {
		return SambaIsolatedCandidate{}, ErrNotReady
	}
	current := next.freshness
	current.IdentityFingerprint = c.freshness.IdentityFingerprint
	if !c.FreshAgainst(current) || c.freshness.IdentityFingerprint == next.freshness.IdentityFingerprint ||
		c.passwd != next.passwd || c.group != next.group || c.nss != next.nss ||
		c.sections != next.sections || !slices.Equal(c.roots, next.roots) {
		return SambaIsolatedCandidate{}, ErrNotReady
	}
	return next, nil
}

func (SambaIsolatedCandidate) MarshalJSON() ([]byte, error) {
	return nil, errors.New("internal isolated Samba candidate is not serializable")
}

func (*SambaIsolatedCandidate) UnmarshalJSON([]byte) error {
	return errors.New("internal isolated Samba candidate cannot be deserialized")
}
