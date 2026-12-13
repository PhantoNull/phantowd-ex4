//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package naspolicyrpc provides a retained local channel for desired policy
// and read-only supervisor status. It borrows the original Owner and leaves
// state admission, activation and lifetime management to the caller.
package naspolicyrpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
	"golang.org/x/sys/unix"
)

const budget = 5 * time.Second
const networkStartBudget = 12 * time.Second

// A Samba census starts two short-lived workers in sequence. Leave room for
// the sampled result to cross the private channel and HTTPS independently.
const SambaCountsSampleTimeout = 7 * time.Second
const sambaCountsBudget = SambaCountsSampleTimeout + time.Second
const sambaCountsWireBudget = sambaCountsBudget + time.Second
const SambaCountsResponseTimeout = sambaCountsWireBudget + time.Second
const maxFrame = 10 + naspolicy.MaxInputBytes

// Private wire v1: uint32 BE frame length, version byte, action/status byte,
// uint64 BE revision, then optional strictly decoded complete policy JSON.
// Actions 1 and 2 read and commit policy. Action 3 reports six service status
// and reason bytes, optionally followed by one update-trial status byte, with
// revision zero. Action 4 carries an IPv4
// connection destination and a SHA-256 policy digest with revision zero.
const (
	policySnapshot byte = 1
	policyCommit   byte = 2
	runtimeStatus  byte = 3
	networkConfirm byte = 4
	networkOffer   byte = 5
	networkStart   byte = 6
	volumeCapacity byte = 7
	accountReview  byte = 8
	sambaCounts    byte = 9
	sambaDisable   byte = 10
)

const (
	networkApplied byte = iota + 1
	networkRefused
	networkReconcile
	networkUnavailable
	networkAddressConflict
)

// NetworkConfirmation accepts evidence from the admitted management peer.
// A true result records a durable decision even if applying it needs review.
type NetworkConfirmation func(context.Context, netip.Addr, [32]byte) (bool, error)

type NetworkTrials struct {
	Confirm NetworkConfirmation
	Offer   func(context.Context) (networkpolicy.IPv4TrialOffer, error)
	Start   func(context.Context, netip.Addr, [32]byte) (networkpolicy.IPv4TrialOffer, error)
}

type RuntimeObservation struct {
	Services        servicestatus.Snapshot
	UpdateTrial     updatetrial.RuntimeStatus
	StateMedia      StateMedia
	StateMediaUsage *StateMediaUsage
}

type channelActions struct {
	status      func() servicestatus.Snapshot
	trials      NetworkTrials
	updateTrial func(context.Context) updatetrial.RuntimeStatus
	stateMedia  func(context.Context) (StateMedia, *StateMediaUsage)
	volumes     func(context.Context) ([]VolumeCapacity, error)
	accounts    func(context.Context) (identityowner.AccountsReview, error)
	sessions    func(context.Context) (smbprovision.SessionCounts, error)
	disableSMB  func(context.Context, SambaDisableRequest) error
}

const policyReadOnlyReply byte = 6
const policyNoFreeInodesReply byte = 7
const policyNoAvailableBlocksReply byte = 8
const volumeCapacityReviewReply byte = 9
const runtimeStatusWithUsageSize = 9 + 2*8

var statuses = [...]error{nil, naspolicystore.ErrBusy, naspolicystore.ErrConflict,
	naspolicystore.ErrInvalid, naspolicystore.ErrReview, naspolicystore.ErrClosed,
	policyReadOnlyReply: naspolicystore.ErrReadOnly, policyNoFreeInodesReply: naspolicystore.ErrNoFreeInodes,
	policyNoAvailableBlocksReply: naspolicystore.ErrNoAvailableBlocks, volumeCapacityReviewReply: ErrVolumeCapacityReview}

func policyPrewriteRefusal(status byte) bool {
	return status == policyReadOnlyReply || status == policyNoFreeInodesReply || status == policyNoAvailableBlocksReply
}

// ErrCommitReviewDelivered means the owner required reconciliation and the
// server wrote the review reply to its peer before closing the policy channel.
var ErrCommitReviewDelivered = fmt.Errorf("NAS policy commit review reply delivered: %w", naspolicystore.ErrReview)

type Server struct {
	self    *Server
	owner   *naspolicystore.Owner
	uid     uint32
	used    atomic.Bool
	actions channelActions
}

func NewServer(owner *naspolicystore.Owner, apiUID uint32) (*Server, error) {
	return NewServerWithStatus(owner, apiUID, nil)
}

// NewServerWithStatus optionally reports a bounded snapshot from the parent.
func NewServerWithStatus(owner *naspolicystore.Owner, apiUID uint32,
	status func() servicestatus.Snapshot) (*Server, error) {
	return NewServerWithNetworkConfirmation(owner, apiUID, status, nil)
}

func NewServerWithNetworkConfirmation(owner *naspolicystore.Owner, apiUID uint32,
	status func() servicestatus.Snapshot, confirm NetworkConfirmation) (*Server, error) {
	return NewServerWithNetworkTrials(owner, apiUID, status, NetworkTrials{Confirm: confirm})
}

func NewServerWithNetworkTrials(owner *naspolicystore.Owner, apiUID uint32,
	status func() servicestatus.Snapshot, trials NetworkTrials) (*Server, error) {
	return NewServerWithObservations(owner, apiUID, status, trials, nil, nil, nil, nil, nil, nil)
}

func NewServerWithObservations(owner *naspolicystore.Owner, apiUID uint32,
	status func() servicestatus.Snapshot, trials NetworkTrials,
	updateTrial func(context.Context) updatetrial.RuntimeStatus, stateMedia func(context.Context) (StateMedia, *StateMediaUsage),
	volumes func(context.Context) ([]VolumeCapacity, error),
	accounts func(context.Context) (identityowner.AccountsReview, error),
	sessions func(context.Context) (smbprovision.SessionCounts, error),
	disableSMB func(context.Context, SambaDisableRequest) error) (*Server, error) {
	if owner == nil || os.Getuid() != 0 || os.Geteuid() != 0 || apiUID == 0 || apiUID > 65534 {
		return nil, naspolicystore.ErrInvalid
	}
	s := &Server{owner: owner, uid: apiUID, actions: channelActions{
		status: status, trials: trials, updateTrial: updateTrial, stateMedia: stateMedia, volumes: volumes,
		accounts: accounts, sessions: sessions, disableSMB: disableSMB,
	}}
	s.self = s
	return s, nil
}

// Serve consumes one already-connected Unix stream once, admitting the kernel
// peer before reading bytes. Credentials identify a UID, not an executable.
func (s *Server) Serve(ctx context.Context, conn *net.UnixConn) error {
	if s == nil || s.self != s || ctx == nil || conn == nil || !s.used.CompareAndSwap(false, true) {
		return naspolicystore.ErrInvalid
	}
	if !peer(conn, s.uid) {
		conn.Close()
		return naspolicystore.ErrInvalid
	}
	return serve(ctx, conn, s.owner, s.actions)
}

func serve(ctx context.Context, conn net.Conn, owner *naspolicystore.Owner, actions channelActions) error {
	defer conn.Close()
	joined := interrupt(ctx, conn)
	defer joined()
	for {
		// Idle is bounded by the service lifetime, not the operation budget.
		conn.SetDeadline(time.Time{})
		if ctx.Err() != nil {
			return naspolicystore.ErrReview
		}
		var first [1]byte
		if _, err := io.ReadFull(conn, first[:]); err != nil {
			return naspolicystore.ErrReview
		}
		op, cancel := context.WithTimeout(ctx, budget)
		deadline, _ := op.Deadline()
		conn.SetDeadline(deadline)
		request, err := readFrame(io.MultiReader(bytes.NewReader(first[:]), conn))
		if err != nil {
			cancel()
			return naspolicystore.ErrReview
		}
		// Only fully received, valid operations get their longer worker budgets.
		opBudget := budget
		if len(request) == 46 && request[0] == 1 && request[1] == networkStart &&
			binary.BigEndian.Uint64(request[2:10]) == 0 {
			opBudget = networkStartBudget
		} else if len(request) == 10 && request[0] == 1 && request[1] == sambaCounts &&
			binary.BigEndian.Uint64(request[2:10]) == 0 {
			opBudget = sambaCountsBudget
		} else if request, ok := readSambaDisableFrame(request); ok && request.Valid() {
			opBudget = sambaDisableBudget
		}
		if opBudget != budget && op.Err() == nil {
			cancel()
			op, cancel = context.WithTimeout(ctx, opBudget)
			deadline, _ := op.Deadline()
			if opBudget == sambaDisableBudget {
				deadline = deadline.Add(time.Second)
			}
			conn.SetDeadline(deadline)
		}
		response, commitReview := dispatch(op, owner, actions, request)
		err = writeFrame(conn, response)
		cancel()
		if commitReview && err == nil {
			return ErrCommitReviewDelivered
		}
		capacityReview := len(request) >= 2 && request[1] == volumeCapacity && response[1] == volumeCapacityReviewReply
		if err != nil || (response[1] >= 4 && !policyPrewriteRefusal(response[1]) && !capacityReview) {
			return naspolicystore.ErrReview
		}
	}
}

func dispatch(ctx context.Context, owner *naspolicystore.Owner, actions channelActions, request []byte) ([]byte, bool) {
	var err error = naspolicystore.ErrInvalid
	var revision uint64
	var payload []byte
	if len(request) >= 10 && request[0] == 1 {
		expected := binary.BigEndian.Uint64(request[2:10])
		if request[1] == policySnapshot && expected == 0 && len(request) == 10 {
			var c naspolicy.Config
			c, err = owner.Snapshot(ctx)
			if err == nil {
				revision = c.Revision
				payload, err = json.Marshal(c)
			}
		} else if request[1] == policyCommit && expected > 0 && expected != ^uint64(0) {
			c, decodeErr := naspolicy.Decode(bytes.NewReader(request[10:]))
			if decodeErr == nil && c.Revision == expected+1 {
				err = owner.Commit(ctx, expected, c)
				if err == nil {
					revision = c.Revision
				} else if errors.Is(err, naspolicystore.ErrReview) {
					return message(4, 0, nil), true
				}
			}
		} else if request[1] == runtimeStatus && expected == 0 && len(request) == 10 {
			err = naspolicystore.ErrBusy
			if actions.status != nil && ctx.Err() == nil {
				observed := actions.status()
				if observed.Valid() {
					payload := []byte{
						byte(observed.SMB), byte(observed.NFS), byte(observed.ISCSI),
						byte(observed.Reasons.SMB), byte(observed.Reasons.NFS), byte(observed.Reasons.ISCSI),
					}
					if actions.updateTrial != nil {
						status := actions.updateTrial(ctx)
						if status.Label() == "" {
							status = updatetrial.StatusUnavailable
						}
						payload = append(payload, byte(status))
					} else if actions.stateMedia != nil || observed.CoolingGate != 0 {
						payload = append(payload, 0)
					}
					var usage *StateMediaUsage
					if actions.stateMedia != nil {
						state, measured := actions.stateMedia(ctx)
						if state.Label() == "" {
							state = StateMediaUnavailable
						}
						payload = append(payload, byte(state))
						if measured != nil && measured.Valid(state) {
							usage = measured
						}
					} else if observed.CoolingGate != 0 {
						payload = append(payload, 0)
					}
					if observed.CoolingGate != 0 || usage != nil {
						payload = append(payload, byte(observed.CoolingGate))
					}
					if usage != nil {
						payload = binary.BigEndian.AppendUint64(payload, usage.AvailableBytes)
						payload = binary.BigEndian.AppendUint64(payload, usage.FreeInodes)
					}
					return message(0, 0, payload), false
				}
			}
		} else if request[1] == volumeCapacity && expected == 0 && len(request) == 10 {
			err = naspolicystore.ErrBusy
			if actions.volumes != nil && ctx.Err() == nil {
				report, observeErr := actions.volumes(ctx)
				if errors.Is(observeErr, ErrVolumeCapacityReview) && ctx.Err() == nil {
					return message(volumeCapacityReviewReply, 0, nil), false
				}
				if observeErr == nil && ctx.Err() == nil && ValidVolumeCapacities(report) {
					encoded, encodeErr := json.Marshal(report)
					if encodeErr == nil && len(encoded) <= maxVolumeCapacityBytes {
						return message(0, 0, encoded), false
					}
				}
			}
		} else if request[1] == accountReview && expected == 0 && len(request) == 10 {
			err = naspolicystore.ErrBusy
			if actions.accounts != nil && ctx.Err() == nil {
				report, observeErr := actions.accounts(ctx)
				if observeErr == nil && ctx.Err() == nil && report.Valid() {
					encoded, encodeErr := json.Marshal(report)
					if encodeErr == nil && len(encoded) <= maxAccountReviewBytes {
						return message(0, report.RegistryRevision, encoded), false
					}
				}
			}
		} else if request[1] == sambaCounts && expected == 0 && len(request) == 10 {
			err = naspolicystore.ErrBusy
			if actions.sessions != nil && ctx.Err() == nil {
				report, observeErr := actions.sessions(ctx)
				if observeErr == nil && ctx.Err() == nil && report.Valid() {
					encoded, encodeErr := json.Marshal(report)
					if encodeErr == nil && len(encoded) <= maxSambaCountsBytes {
						return message(0, report.RegistryRevision, encoded), false
					}
				}
			}
		} else if disable, ok := readSambaDisableFrame(request); ok {
			return sambaDisableReply(ctx, actions.disableSMB, disable), false
		} else if request[1] == networkConfirm && expected == 0 && len(request) == 10+4+32 {
			return message(0, 0, []byte{confirmNetwork(ctx, actions.trials.Confirm, request[10:])}), false
		} else if request[1] == networkOffer && expected == 0 && len(request) == 10 {
			if actions.trials.Offer == nil || ctx.Err() != nil {
				return message(0, 0, []byte{networkUnavailable}), false
			}
			offer, err := actions.trials.Offer(ctx)
			return networkOfferReply(offer, err), false
		} else if request[1] == networkStart && expected == 0 && len(request) == 10+4+32 {
			local := netip.AddrFrom4([4]byte(request[10:14]))
			if !local.IsGlobalUnicast() {
				return message(0, 0, []byte{networkRefused}), false
			}
			if actions.trials.Start == nil || ctx.Err() != nil {
				return message(0, 0, []byte{networkUnavailable}), false
			}
			offer, err := actions.trials.Start(ctx, local, [32]byte(request[14:]))
			return networkOfferReply(offer, err), false
		}
	}
	if err == nil {
		return message(0, revision, payload), false
	}
	code := byte(4)
	for i := 1; i < len(statuses); i++ {
		if errors.Is(err, statuses[i]) {
			code = byte(i)
			break
		}
	}
	return message(code, 0, nil), false
}

func networkOfferReply(offer networkpolicy.IPv4TrialOffer, err error) []byte {
	if errors.Is(err, networkpolicy.ErrIPv4TrialReconciliation) {
		return message(0, 0, []byte{networkReconcile})
	}
	if errors.Is(err, networkpolicy.ErrIPv4AddressConflict) {
		return message(0, 0, []byte{networkAddressConflict})
	}
	if errors.Is(err, networkpolicy.ErrTrial) {
		return message(0, 0, []byte{networkRefused})
	}
	if err != nil || !offer.Valid() {
		return message(0, 0, []byte{networkUnavailable})
	}
	payload, err := json.Marshal(offer)
	if err != nil {
		return message(0, 0, []byte{networkUnavailable})
	}
	return message(0, 0, append([]byte{networkApplied}, payload...))
}

func confirmNetwork(ctx context.Context, confirm NetworkConfirmation, payload []byte) byte {
	local := netip.AddrFrom4([4]byte(payload[:4]))
	if !local.IsGlobalUnicast() {
		return networkRefused
	}
	if confirm == nil || ctx.Err() != nil {
		return networkUnavailable
	}
	recorded, err := confirm(ctx, local, [32]byte(payload[4:]))
	switch {
	case recorded && err == nil:
		return networkApplied
	case recorded:
		return networkReconcile
	case errors.Is(err, networkpolicy.ErrTrial):
		return networkRefused
	default:
		return networkUnavailable
	}
}

func message(code byte, revision uint64, payload []byte) []byte {
	b := make([]byte, 10+len(payload))
	b[0], b[1] = 1, code
	binary.BigEndian.PutUint64(b[2:10], revision)
	copy(b[10:], payload)
	return b
}

func readFrame(r io.Reader) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[:])
	if n < 10 || n > maxFrame {
		return nil, naspolicystore.ErrInvalid
	}
	data := make([]byte, n)
	_, err := io.ReadFull(r, data)
	return data, err
}

func writeFrame(w io.Writer, data []byte) error {
	if len(data) < 10 || len(data) > maxFrame {
		return naspolicystore.ErrInvalid
	}
	b := make([]byte, 4+len(data))
	binary.BigEndian.PutUint32(b, uint32(len(data)))
	copy(b[4:], data)
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return err
}

func interrupt(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()); close(done) })
	return func() {
		if !stop() {
			<-done
		}
	}
}

func peer(conn *net.UnixConn, uid uint32) bool {
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		kind, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		cred, e2 := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		ok = e == nil && e2 == nil && kind == unix.SOCK_STREAM && cred.Pid > 0 && cred.Uid == uid
	})
	return err == nil && ok
}
