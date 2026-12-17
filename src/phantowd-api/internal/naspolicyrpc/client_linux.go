//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package naspolicyrpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/netip"
	"sync"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
)

// Client owns one connection. It never dials/reconnects or changes authority.
// An uncertain exchange makes further operations refuse until explicit disposal.
// Config inputs remain caller-owned; do not mutate them concurrently.
type Client struct {
	self           *Client
	conn           net.Conn
	mu             sync.Mutex
	review, closed bool
}

// NewClient transfers a connected root-peer stream only on success. Dialing,
// protected socket provisioning and product process placement are separate.
func NewClient(conn *net.UnixConn) (*Client, error) {
	if conn == nil || !peer(conn, 0) {
		return nil, naspolicystore.ErrInvalid
	}
	return newClient(conn), nil
}

func newClient(conn net.Conn) *Client {
	c := &Client{conn: conn}
	c.self = c
	return c
}

func (c *Client) Snapshot(ctx context.Context) (naspolicy.Config, error) {
	var result naspolicy.Config
	err := c.call(ctx, policySnapshot, 0, nil, func(revision uint64, payload []byte) bool {
		got, err := naspolicy.Decode(bytes.NewReader(payload))
		if err != nil || got.Revision != revision {
			return false
		}
		result = got
		return true
	})
	if err != nil {
		return naspolicy.Config{}, err
	}
	return result, nil
}

func (c *Client) Commit(ctx context.Context, expected uint64, next naspolicy.Config) error {
	if expected == 0 || expected == ^uint64(0) || next.Revision != expected+1 || next.Validate() != nil {
		return naspolicystore.ErrInvalid
	}
	payload, err := json.Marshal(next)
	if err != nil || len(payload) > naspolicy.MaxInputBytes {
		return naspolicystore.ErrInvalid
	}
	return c.call(ctx, policyCommit, expected, payload, func(revision uint64, payload []byte) bool {
		return revision == next.Revision && len(payload) == 0
	})
}

func (c *Client) RuntimeStatus(ctx context.Context) (RuntimeObservation, error) {
	var result RuntimeObservation
	err := c.call(ctx, runtimeStatus, 0, nil, func(revision uint64, payload []byte) bool {
		withUsage := len(payload) == runtimeStatusWithUsageSize
		if revision != 0 || len(payload) < 6 || len(payload) > 9 && !withUsage {
			return false
		}
		got := servicestatus.Snapshot{
			SMB: servicestatus.State(payload[0]), NFS: servicestatus.State(payload[1]), ISCSI: servicestatus.State(payload[2]),
			Reasons: servicestatus.ReviewReasons{SMB: servicestatus.Reason(payload[3]),
				NFS: servicestatus.Reason(payload[4]), ISCSI: servicestatus.Reason(payload[5])},
		}
		if !got.Valid() {
			return false
		}
		observed := RuntimeObservation{Services: got}
		if len(payload) >= 7 {
			observed.UpdateTrial = updatetrial.RuntimeStatus(payload[6])
			// A zero slot is reserved when a later observation is present.
			if observed.UpdateTrial.Label() == "" && (len(payload) == 7 || observed.UpdateTrial != 0) {
				return false
			}
		}
		if len(payload) >= 8 {
			observed.StateMedia = StateMedia(payload[7])
			if observed.StateMedia.Label() == "" && (len(payload) == 8 || observed.StateMedia != 0) {
				return false
			}
		}
		if len(payload) >= 9 {
			observed.Services.CoolingGate = servicestatus.CoolingGate(payload[8])
			if observed.Services.CoolingGate.Label() == "" && (!withUsage || observed.Services.CoolingGate != 0) {
				return false
			}
		}
		if withUsage {
			usage := StateMediaUsage{AvailableBytes: binary.BigEndian.Uint64(payload[9:17]), FreeInodes: binary.BigEndian.Uint64(payload[17:25])}
			if !usage.Valid(observed.StateMedia) {
				return false
			}
			observed.StateMediaUsage = &usage
		}
		result = observed
		return true
	})
	if err != nil {
		return RuntimeObservation{}, err
	}
	return result, nil
}

func (c *Client) VolumeCapacities(ctx context.Context) ([]VolumeCapacity, error) {
	var report []VolumeCapacity
	err := c.call(ctx, volumeCapacity, 0, nil, func(revision uint64, payload []byte) bool {
		if revision != 0 || len(payload) > maxVolumeCapacityBytes ||
			json.Unmarshal(payload, &report) != nil || !ValidVolumeCapacities(report) {
			return false
		}
		canonical, err := json.Marshal(report)
		return err == nil && bytes.Equal(canonical, payload)
	})
	if err != nil {
		return nil, err
	}
	return report, nil
}

// Account review is small enough to fit one bounded reply at the registry's
// current live-user limit, including maximum-length IDs and names.
const maxAccountReviewBytes = 64 << 10

func (c *Client) ReviewAccounts(ctx context.Context) (identityowner.AccountsReview, error) {
	var report identityowner.AccountsReview
	err := c.call(ctx, accountReview, 0, nil, func(revision uint64, payload []byte) bool {
		if len(payload) > maxAccountReviewBytes || json.Unmarshal(payload, &report) != nil ||
			revision != report.RegistryRevision || !report.Valid() {
			return false
		}
		canonical, err := json.Marshal(report)
		return err == nil && bytes.Equal(canonical, payload)
	})
	if err != nil {
		return identityowner.AccountsReview{}, err
	}
	return report, nil
}

const maxSambaCountsBytes = 16 << 10

func (c *Client) SambaSessionCounts(ctx context.Context) (smbprovision.SessionCounts, error) {
	var report smbprovision.SessionCounts
	err := c.call(ctx, sambaCounts, 0, nil, func(revision uint64, payload []byte) bool {
		if len(payload) > maxSambaCountsBytes || json.Unmarshal(payload, &report) != nil ||
			revision != report.RegistryRevision || !report.Valid() {
			return false
		}
		canonical, err := json.Marshal(report)
		return err == nil && bytes.Equal(canonical, payload)
	})
	if err != nil {
		return smbprovision.SessionCounts{}, err
	}
	return report, nil
}

func (c *Client) ConfirmIPv4Trial(ctx context.Context, local netip.Addr, digest [32]byte) (bool, error) {
	if !local.Is4() || !local.IsGlobalUnicast() {
		return false, networkpolicy.ErrTrial
	}
	var outcome byte
	err := c.call(ctx, networkConfirm, 0, networkTrialEvidence(local, digest), func(revision uint64, result []byte) bool {
		if revision != 0 || len(result) != 1 || result[0] < networkApplied || result[0] > networkUnavailable {
			return false
		}
		outcome = result[0]
		return true
	})
	if err != nil {
		return false, err
	}
	switch outcome {
	case networkApplied:
		return true, nil
	case networkReconcile:
		return true, naspolicystore.ErrReview
	case networkRefused:
		return false, networkpolicy.ErrTrial
	default:
		return false, naspolicystore.ErrBusy
	}
}

func (c *Client) IPv4TrialOffer(ctx context.Context) (networkpolicy.IPv4TrialOffer, error) {
	return c.networkTrialOffer(ctx, networkOffer, nil)
}

func (c *Client) StartIPv4Trial(ctx context.Context, local netip.Addr, digest [32]byte) (networkpolicy.IPv4TrialOffer, error) {
	if !local.Is4() || !local.IsGlobalUnicast() {
		return networkpolicy.IPv4TrialOffer{}, networkpolicy.ErrTrial
	}
	return c.networkTrialOffer(ctx, networkStart, networkTrialEvidence(local, digest))
}

func networkTrialEvidence(local netip.Addr, digest [32]byte) []byte {
	address := local.As4()
	return append(address[:], digest[:]...)
}

func (c *Client) networkTrialOffer(ctx context.Context, action byte, evidence []byte) (networkpolicy.IPv4TrialOffer, error) {
	var offer networkpolicy.IPv4TrialOffer
	var outcome byte
	err := c.call(ctx, action, 0, evidence, func(revision uint64, reply []byte) bool {
		if revision != 0 || len(reply) == 0 {
			return false
		}
		outcome = reply[0]
		switch outcome {
		case networkApplied:
			return json.Unmarshal(reply[1:], &offer) == nil && offer.Valid()
		case networkRefused, networkUnavailable, networkAddressConflict, networkReconcile:
			return len(reply) == 1
		default:
			return false
		}
	})
	if err != nil {
		return networkpolicy.IPv4TrialOffer{}, err
	}
	switch outcome {
	case networkApplied:
		return offer, nil
	case networkRefused:
		return networkpolicy.IPv4TrialOffer{}, networkpolicy.ErrTrial
	case networkAddressConflict:
		return networkpolicy.IPv4TrialOffer{}, networkpolicy.ErrIPv4AddressConflict
	case networkReconcile:
		return networkpolicy.IPv4TrialOffer{}, networkpolicy.ErrIPv4TrialReconciliation
	default:
		return networkpolicy.IPv4TrialOffer{}, naspolicystore.ErrBusy
	}
}

func (c *Client) Close() error {
	if c == nil || c.self != c {
		return naspolicystore.ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.conn.Close()
}

func (c *Client) call(ctx context.Context, action byte, expected uint64, payload []byte,
	decode func(uint64, []byte) bool) error {
	if c == nil || c.self != c || ctx == nil {
		return naspolicystore.ErrInvalid
	}
	if !c.mu.TryLock() {
		return naspolicystore.ErrBusy
	}
	defer c.mu.Unlock()
	if c.closed {
		return naspolicystore.ErrClosed
	}
	if c.review {
		return naspolicystore.ErrReview
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	callBudget := budget
	if action == networkStart {
		callBudget = networkStartBudget
	} else if action == sambaCounts {
		callBudget = sambaCountsWireBudget
	} else if action == sambaDisable {
		callBudget = sambaDisableWireBudget
	}
	readOnly := action == policySnapshot || action == runtimeStatus || action == networkOffer ||
		action == volumeCapacity || action == accountReview || action == sambaCounts
	exchange := ctx
	if readOnly || action == sambaDisable {
		// Finish the admitted exchange within its wire budget if HTTP goes
		// away. For disable this preserves the journal outcome and keeps
		// account review available after the caller reconnects.
		exchange = context.WithoutCancel(ctx)
	}
	op, cancel := context.WithTimeout(exchange, callBudget)
	defer cancel()
	deadline, _ := op.Deadline()
	if c.conn.SetDeadline(deadline) != nil {
		c.review = true
		return naspolicystore.ErrReview
	}
	joined := interrupt(op, c.conn)
	defer joined()
	fail := func() error { c.review = true; return naspolicystore.ErrReview }
	if writeFrame(c.conn, message(action, expected, payload)) != nil {
		return fail()
	}
	reply, err := readFrame(c.conn)
	if err != nil || op.Err() != nil || len(reply) < 10 || reply[0] != 1 || int(reply[1]) >= len(statuses) {
		return fail()
	}
	r := binary.BigEndian.Uint64(reply[2:10])
	if reply[1] != 0 {
		prewriteRefusal := policyPrewriteRefusal(reply[1])
		capacityReview := reply[1] == volumeCapacityReviewReply
		if r != 0 || len(reply) != 10 || (prewriteRefusal && action != policyCommit) || (capacityReview && action != volumeCapacity) {
			return fail()
		}
		if reply[1] >= 4 && !prewriteRefusal && !capacityReview {
			c.review = true
		}
		return statuses[reply[1]]
	}
	if !decode(r, reply[10:]) {
		return fail()
	}
	if readOnly {
		return ctx.Err()
	}
	return nil
}
