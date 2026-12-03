// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
	"golang.org/x/sys/unix"
)

const rc0NetworkTrialRole = "network-ipv4-trial"
const rc0NetworkTrialProposalRole = "network-ipv4-proposal.json"

type rc0IPv4TrialOwner struct {
	journal  *networkpolicy.TrialJournal
	port     networkpolicy.IPv4TrialPort
	proposal networkpolicy.IPv4TrialProposal
}

func (owner *rc0IPv4TrialOwner) offer(ctx context.Context) (networkpolicy.IPv4TrialOffer, error) {
	if err := ctx.Err(); err != nil {
		return networkpolicy.IPv4TrialOffer{}, err
	}
	return owner.journal.ProposalStatus(owner.proposal, owner.port)
}

func (owner *rc0IPv4TrialOwner) start(ctx context.Context, local netip.Addr, digest [32]byte) (networkpolicy.IPv4TrialOffer, error) {
	if err := ctx.Err(); err != nil {
		return networkpolicy.IPv4TrialOffer{}, err
	}
	return owner.journal.StartProposal(ctx, owner.proposal, owner.port, local, digest)
}

func (owner *rc0IPv4TrialOwner) confirm(ctx context.Context, local netip.Addr, digest [32]byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	record, err := owner.journal.ConfirmIPv4Alias(owner.port, local, digest)
	return record.Phase() == networkpolicy.TrialConfirmed, err
}

// The trusted boot publisher supplies both parts of the binding only after
// establishing exclusive network configuration and LAN address ownership.
// A wildcard IPv4 listener keeps the original management address available.
func (plan rc0BootPlan) validNetworkTrial() bool {
	if plan.NetworkTrialSlot == "" && plan.NetworkTrialMAC == "" {
		return plan.NetworkTrialProposalSHA256 == ""
	}
	host, _, wildcard, err := parseListenAddress(plan.Address)
	if err != nil || !wildcard || host != "0.0.0.0" ||
		plan.NetworkTrialSlot != "lan-1" && plan.NetworkTrialSlot != "lan-2" {
		return false
	}
	_, err = networkpolicy.ParseIPv4TrialMAC(plan.NetworkTrialMAC)
	return err == nil && (plan.NetworkTrialProposalSHA256 == "" || validRC0SHA256(plan.NetworkTrialProposalSHA256))
}

func openRC0IPv4Trial(state *os.File, plan rc0BootPlan) (*rc0IPv4TrialOwner, error) {
	if !plan.validNetworkTrial() {
		return nil, errRC0Review
	}
	if plan.NetworkTrialSlot == "" {
		return nil, nil
	}
	mac, err := networkpolicy.ParseIPv4TrialMAC(plan.NetworkTrialMAC)
	if err != nil {
		return nil, err
	}
	links, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var match uint32
	for _, link := range links {
		if len(link.HardwareAddr) == len(mac) && [6]byte(link.HardwareAddr) == mac {
			if match != 0 || link.Index <= 0 {
				return nil, errRC0Review
			}
			match = uint32(link.Index)
		}
	}
	if match == 0 {
		return nil, errRC0Review
	}
	role, err := openRC0Role(state, rc0NetworkTrialRole, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	journal, err := networkpolicy.OpenTrialJournal(role)
	err = errors.Join(err, role.Close())
	if err != nil {
		if journal != nil {
			err = errors.Join(err, journal.Close())
		}
		return nil, err
	}
	port := networkpolicy.IPv4TrialPort{Slot: plan.NetworkTrialSlot, IfIndex: match, MAC: mac}
	owner := &rc0IPv4TrialOwner{journal: journal, port: port}
	if plan.NetworkTrialProposalSHA256 != "" {
		proposal, err := readRC0IPv4TrialProposal(state, plan)
		if err != nil {
			return nil, errors.Join(err, journal.Close())
		}
		if _, err := journal.ProposalStatus(proposal, port); err != nil {
			return nil, errors.Join(err, journal.Close())
		}
		owner.proposal = proposal
	}
	return owner, nil
}

func readRC0IPv4TrialProposal(state *os.File, plan rc0BootPlan) (networkpolicy.IPv4TrialProposal, error) {
	file, err := openRC0PrivateFile(state, rc0NetworkTrialProposalRole, networkpolicy.MaxIPv4TrialProposalBytes)
	if err != nil {
		return networkpolicy.IPv4TrialProposal{}, err
	}
	data, _, readErr := readPrivateStartupFile(file, 0, networkpolicy.MaxIPv4TrialProposalBytes)
	digest := sha256.Sum256(data)
	if err := errors.Join(readErr, file.Close()); err != nil || hex.EncodeToString(digest[:]) != plan.NetworkTrialProposalSHA256 {
		return networkpolicy.IPv4TrialProposal{}, errRC0Review
	}
	now, err := networkpolicy.ReadTrialClock()
	if err != nil {
		return networkpolicy.IPv4TrialProposal{}, err
	}
	proposal, err := networkpolicy.DecodeIPv4TrialProposal(bytes.NewReader(data), now)
	if err != nil || proposal.Offer().Slot != plan.NetworkTrialSlot {
		return networkpolicy.IPv4TrialProposal{}, errRC0Review
	}
	return proposal, nil
}
