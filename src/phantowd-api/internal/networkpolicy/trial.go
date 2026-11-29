// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"math"
	"net"
	"reflect"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/configjson"
)

const trialFormat = "phantowd-network-trial"
const maxTrialBytes = 2*MaxInputBytes + 1024

var ErrTrial = errors.New("network trial record or transition refused")
var ErrIPv4AddressConflict = errors.New("candidate IPv4 address is already in use on this link")

type TrialPhase string

const (
	TrialPending     TrialPhase = "pending"
	TrialApplied     TrialPhase = "candidate-observed"
	TrialConfirmed   TrialPhase = "confirmed"
	TrialUsePrevious TrialPhase = "restore-previous"
)

// TrialClock is elapsed time on a trusted, independently identified boot.
type TrialClock struct {
	BootID  string
	Elapsed time.Duration
}

type trialDocument struct {
	Format    string        `json:"format"`
	Schema    int           `json:"schema_version"`
	Revision  uint64        `json:"revision"`
	Phase     TrialPhase    `json:"phase"`
	BootID    string        `json:"boot_id"`
	Started   time.Duration `json:"started_ns"`
	Deadline  time.Duration `json:"deadline_ns"`
	Applied   time.Duration `json:"applied_ns"`
	PortMAC   string        `json:"port_mac,omitempty"`
	Previous  Policy        `json:"previous"`
	Candidate Policy        `json:"candidate"`
}

// Trial retains independent, immutable policy values after construction.
// Its outcome selects declared policy only; it does not change the kernel.
type Trial struct{ doc trialDocument }

func NewTrial(previous, candidate Policy, now TrialClock, window time.Duration) (Trial, error) {
	if !now.valid() || window <= 0 || now.Elapsed > time.Duration(math.MaxInt64)-window {
		return Trial{}, ErrTrial
	}
	t := Trial{trialDocument{Format: trialFormat, Schema: 1, Revision: 1, Phase: TrialPending,
		BootID: now.BootID, Started: now.Elapsed, Deadline: now.Elapsed + window, Previous: previous, Candidate: candidate}}
	if t.validate() != nil {
		return Trial{}, ErrTrial
	}
	data, err := json.Marshal(t)
	if err != nil {
		return Trial{}, ErrTrial
	}
	return decodeTrial(bytes.NewReader(data))
}

func (t Trial) Revision() uint64  { return t.doc.Revision }
func (t Trial) Phase() TrialPhase { return t.doc.Phase }

// BootPolicy returns the previous policy for an active or failed trial.
// Only a recorded confirmation allows selecting the candidate on another boot.
func (t Trial) BootPolicy() (Policy, error) {
	if t.validate() != nil {
		return Policy{}, ErrTrial
	}
	policy := t.doc.Previous
	if t.Phase() == TrialConfirmed {
		policy = t.doc.Candidate
	}
	return copyTrialPolicy(policy)
}

// Candidate supplies the exact proposed policy and its digest to the owner
// during a trial. The owner independently proves interface binding and applies it.
func (t Trial) Candidate() (Policy, [sha256.Size]byte, error) {
	if t.validate() != nil || t.Phase() != TrialPending && t.Phase() != TrialApplied {
		return Policy{}, [sha256.Size]byte{}, ErrTrial
	}
	data, err := json.Marshal(t.doc.Candidate)
	if err != nil {
		return Policy{}, [sha256.Size]byte{}, ErrTrial
	}
	policy, err := Decode(bytes.NewReader(data))
	return policy, sha256.Sum256(data), err
}

// ObserveApplied records an owner's independent observation of the candidate.
func (t Trial) ObserveApplied(now TrialClock, digest [sha256.Size]byte) (Trial, error) {
	if t.Phase() != TrialPending || !t.admits(now, digest) {
		return Trial{}, ErrTrial
	}
	t.doc.Revision++
	t.doc.Phase, t.doc.Applied = TrialApplied, now.Elapsed
	return t, nil
}

// Confirm consumes evidence of authenticated management access through the
// exact candidate. The owner supplies the observation from that connection.
func (t Trial) Confirm(now TrialClock, digest [sha256.Size]byte) (Trial, error) {
	if t.Phase() != TrialApplied || !t.admits(now, digest) {
		return Trial{}, ErrTrial
	}
	t.doc.Revision++
	t.doc.Phase = TrialConfirmed
	return t, nil
}

// CheckRecovery selects the prior policy after a restart or at the exact
// deadline inclusive. An unchanged result leaves a live trial open.
func (t Trial) CheckRecovery(now TrialClock) (Trial, error) {
	if t.validate() != nil || !now.valid() || t.Phase() != TrialPending && t.Phase() != TrialApplied {
		return Trial{}, ErrTrial
	}
	if now.BootID == t.doc.BootID && now.Elapsed < t.doc.Deadline {
		if now.Elapsed < max(t.doc.Started, t.doc.Applied) {
			return Trial{}, ErrTrial
		}
		return t, nil
	}
	t.doc.Revision++
	t.doc.Phase = TrialUsePrevious
	return t, nil
}

func (t Trial) admits(now TrialClock, digest [sha256.Size]byte) bool {
	if t.validate() != nil || !now.valid() || now.BootID != t.doc.BootID || now.Elapsed < max(t.doc.Started, t.doc.Applied) ||
		now.Elapsed >= t.doc.Deadline {
		return false
	}
	data, err := json.Marshal(t.doc.Candidate)
	return err == nil && digest == sha256.Sum256(data)
}

func (c TrialClock) valid() bool {
	return c.Elapsed >= 0 && len(c.BootID) == 36 && c.BootID[8] == '-' && c.BootID[13] == '-' &&
		c.BootID[18] == '-' && c.BootID[23] == '-' && strings.Count(c.BootID, "-") == 4 &&
		strings.Trim(c.BootID, "0123456789abcdef-") == "" && strings.Trim(c.BootID, "0-") != ""
}

func (t Trial) validate() error {
	d := t.doc
	if d.Format != trialFormat || d.Schema != 1 || !(TrialClock{d.BootID, d.Started}).valid() ||
		d.Deadline <= d.Started || d.Previous.Validate() != nil || d.Candidate.Validate() != nil ||
		d.Previous.Revision == math.MaxUint64 || d.Candidate.Revision != d.Previous.Revision+1 {
		return ErrTrial
	}
	if d.PortMAC != "" {
		if _, err := ParseIPv4TrialMAC(d.PortMAC); err != nil {
			return ErrTrial
		}
	}
	applied := d.Applied >= d.Started && d.Applied < d.Deadline
	switch d.Phase {
	case TrialPending:
		if d.Revision == 1 && d.Applied == 0 {
			return nil
		}
	case TrialApplied:
		if d.Revision == 2 && applied {
			return nil
		}
	case TrialConfirmed:
		if d.Revision == 3 && applied {
			return nil
		}
	case TrialUsePrevious:
		if d.Revision == 2 && d.Applied == 0 || d.Revision == 3 && applied {
			return nil
		}
	}
	return ErrTrial
}

func validateTrialTransition(current, next Trial) error {
	a, b := current.doc, next.doc
	if current.validate() != nil || next.validate() != nil || b.Revision != a.Revision+1 ||
		a.BootID != b.BootID || a.Started != b.Started || a.Deadline != b.Deadline || a.PortMAC != b.PortMAC ||
		!reflect.DeepEqual(a.Previous, b.Previous) || !reflect.DeepEqual(a.Candidate, b.Candidate) {
		return ErrTrial
	}
	if a.Phase == TrialPending && (b.Phase == TrialApplied || b.Phase == TrialUsePrevious) ||
		a.Phase == TrialApplied && (b.Phase == TrialConfirmed || b.Phase == TrialUsePrevious) && a.Applied == b.Applied {
		return nil
	}
	return ErrTrial
}

var trialFields = func() map[string]bool {
	keys := maps.Clone(fields)
	for _, key := range []string{"phase", "boot_id", "started_ns", "deadline_ns", "applied_ns", "port_mac", "previous", "candidate"} {
		keys[key] = true
	}
	return keys
}()

// ParseIPv4TrialMAC accepts the canonical unicast Ethernet identity used in
// trusted boot grants and durable trial records.
func ParseIPv4TrialMAC(value string) ([6]byte, error) {
	raw, err := net.ParseMAC(value)
	if err != nil || len(raw) != 6 || raw.String() != value || raw[0]&1 != 0 || [6]byte(raw) == [6]byte{} {
		return [6]byte{}, ErrTrial
	}
	return [6]byte(raw), nil
}

func decodeTrial(reader io.Reader) (Trial, error) {
	var raw struct {
		trialDocument
		Started *time.Duration `json:"started_ns"`
		Applied *time.Duration `json:"applied_ns"`
	}
	if reader == nil || configjson.Decode(reader, &raw, maxTrialBytes, 9, trialFields) != nil || raw.Started == nil || raw.Applied == nil {
		return Trial{}, ErrTrial
	}
	raw.trialDocument.Started, raw.trialDocument.Applied = *raw.Started, *raw.Applied
	t := Trial{raw.trialDocument}
	if err := t.validate(); err != nil {
		return Trial{}, err
	}
	return t, nil
}

func copyTrialPolicy(policy Policy) (Policy, error) {
	data, err := json.Marshal(policy)
	if err != nil {
		return Policy{}, ErrTrial
	}
	return Decode(bytes.NewReader(data))
}

func (t Trial) MarshalJSON() ([]byte, error) {
	if err := t.validate(); err != nil {
		return nil, err
	}
	return json.Marshal(t.doc)
}
