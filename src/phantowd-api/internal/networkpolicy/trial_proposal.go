// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"encoding/hex"
	"io"
	"maps"
	"net/netip"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/configjson"
)

const MaxIPv4TrialProposalBytes = maxTrialBytes
const ipv4TrialProposalFormat = "phantowd-ipv4-trial-proposal-v1"

// IPv4TrialOffer is the bounded view an administrator reviews before starting.
type IPv4TrialOffer struct {
	Slot             string       `json:"slot"`
	Previous         netip.Prefix `json:"previous"`
	Candidate        netip.Prefix `json:"candidate"`
	CandidateSHA256  string       `json:"candidate_sha256"`
	WindowSeconds    uint16       `json:"window_seconds"`
	RemainingSeconds *uint16      `json:"remaining_seconds,omitempty"`
	Phase            TrialPhase   `json:"phase"`
}

const TrialAvailable TrialPhase = "available"

func (o IPv4TrialOffer) Valid() bool {
	if !slot(o.Slot) || o.WindowSeconds < 15 || o.WindowSeconds > 300 ||
		!o.Previous.Addr().Is4() || !o.Candidate.Addr().Is4() || o.Previous == o.Candidate ||
		o.Previous.Bits() == 0 || o.Previous.Masked() != o.Candidate.Masked() ||
		!unicast(o.Previous.Addr(), false) || !unicast(o.Candidate.Addr(), false) ||
		!ipv4Host(o.Previous) || !ipv4Host(o.Candidate) {
		return false
	}
	if _, ok := ParseTrialDigest(o.CandidateSHA256); !ok {
		return false
	}
	if o.RemainingSeconds != nil && (o.Phase != TrialApplied || *o.RemainingSeconds > o.WindowSeconds) {
		return false
	}
	switch o.Phase {
	case TrialAvailable, TrialPending, TrialApplied, TrialConfirmed, TrialUsePrevious:
		return true
	default:
		return false
	}
}

func ParseTrialDigest(value string) ([32]byte, bool) {
	var digest [32]byte
	if len(value) != hex.EncodedLen(len(digest)) || value != strings.ToLower(value) {
		return digest, false
	}
	_, err := hex.Decode(digest[:], []byte(value))
	return digest, err == nil
}

type IPv4TrialProposal struct {
	previous, candidate Policy
	offer               IPv4TrialOffer
	digest              [32]byte
}

var proposalFields = func() map[string]bool {
	keys := maps.Clone(fields)
	for _, key := range []string{"previous", "candidate", "window_seconds"} {
		keys[key] = true
	}
	return keys
}()

// DecodeIPv4TrialProposal validates the launcher's independently approved
// additive policy and returns an immutable proposal.
func DecodeIPv4TrialProposal(reader io.Reader, now TrialClock) (IPv4TrialProposal, error) {
	var raw struct {
		Format        string `json:"format"`
		Previous      Policy `json:"previous"`
		Candidate     Policy `json:"candidate"`
		WindowSeconds uint16 `json:"window_seconds"`
	}
	if reader == nil || configjson.Decode(reader, &raw, MaxIPv4TrialProposalBytes, 9, proposalFields) != nil ||
		raw.Format != ipv4TrialProposalFormat {
		return IPv4TrialProposal{}, ErrTrial
	}
	trial, err := NewTrial(raw.Previous, raw.Candidate, now, time.Duration(raw.WindowSeconds)*time.Second)
	if err != nil {
		return IPv4TrialProposal{}, err
	}
	alias, err := trial.AdditiveIPv4Alias()
	if err != nil {
		return IPv4TrialProposal{}, err
	}
	_, digest, err := trial.Candidate()
	if err != nil {
		return IPv4TrialProposal{}, err
	}
	offer := IPv4TrialOffer{Slot: alias.Slot, Previous: alias.Previous, Candidate: alias.Added,
		CandidateSHA256: hex.EncodeToString(digest[:]), WindowSeconds: raw.WindowSeconds, Phase: TrialAvailable}
	if !offer.Valid() {
		return IPv4TrialProposal{}, ErrTrial
	}
	return IPv4TrialProposal{previous: trial.doc.Previous, candidate: trial.doc.Candidate, offer: offer, digest: digest}, nil
}

func (p IPv4TrialProposal) Offer() IPv4TrialOffer { return p.offer }
