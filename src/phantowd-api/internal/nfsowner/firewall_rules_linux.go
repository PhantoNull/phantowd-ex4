// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nftguard"
)

const (
	nfsTable    = "phantowd_nfs"
	nfsInput    = "input"
	nfsPriority = -10
	statdPort   = 20050
	nsmLoopback = "127.0.0.1"
)

type nfsFirewallRules struct {
	index      int
	name       string
	address    netip.Addr
	sources    []netip.Prefix
	token      string
	guardLockd bool
}

func (r nfsFirewallRules) install() string {
	var b strings.Builder
	ingressPorts := nfsPortSet(r.peerPorts())
	dropPorts := nfsPortSet(r.ports())
	fmt.Fprintf(&b, "create table inet %s { comment %q; }\n", nfsTable, r.token)
	fmt.Fprintf(&b, "add chain inet %s %s { type filter hook input priority %d; policy accept; }\n", nfsTable, nfsInput, nfsPriority)
	fmt.Fprintf(&b, "add rule inet %s %s meta iifname \"lo\" ip saddr %s ip daddr %s tcp dport %s accept\n",
		nfsTable, nfsInput, r.address, r.address, ingressPorts)
	if r.guardLockd {
		for _, protocol := range []string{"tcp", "udp"} {
			fmt.Fprintf(&b, "add rule inet %s %s meta iifname \"lo\" ip saddr %s ip daddr %s %s dport %s accept\n",
				nfsTable, nfsInput, nsmLoopback, nsmLoopback, protocol, nfsPortSet([]int{111, statdPort}))
		}
	}
	for _, source := range r.sources {
		fmt.Fprintf(&b, "add rule inet %s %s meta iif %d ip saddr %s ip daddr %s tcp dport %s accept\n",
			nfsTable, nfsInput, r.index, source, r.address, ingressPorts)
	}
	for _, protocol := range []string{"tcp", "udp"} {
		fmt.Fprintf(&b, "add rule inet %s %s %s dport %s drop\n", nfsTable, nfsInput, protocol, dropPorts)
	}
	return b.String()
}

func (r nfsFirewallRules) peerPorts() []int {
	ports := []int{111, 2049, mountdPort}
	if r.guardLockd {
		ports = append(ports, lockdPort)
	}
	return ports
}

func (r nfsFirewallRules) ports() []int {
	ports := r.peerPorts()
	if r.guardLockd {
		ports = append(ports, statdPort)
	}
	return ports
}

func nfsPortSet(ports []int) string {
	names := make([]string, len(ports))
	for i, port := range ports {
		names[i] = strconv.Itoa(port)
	}
	return "{" + strings.Join(names, ", ") + "}"
}

func nfsPortExpression(protocol string, ports []int) nftguard.Object {
	values := make([]any, len(ports))
	for i, port := range ports {
		values[i] = json.Number(strconv.Itoa(port))
	}
	return nftguard.Match(nftguard.Payload(protocol, "dport"), nftguard.Object{"set": values})
}

func nfsIngress(protocol, key, value string, source any, destination string, ports []int) []any {
	return []any{
		nftguard.Match(nftguard.Object{"meta": nftguard.Object{"key": key}}, value),
		nftguard.Match(nftguard.Payload("ip", "saddr"), source),
		nftguard.Match(nftguard.Payload("ip", "daddr"), destination),
		nfsPortExpression(protocol, ports),
		nftguard.Object{"accept": nil},
	}
}

func (r nfsFirewallRules) snapshot(objects []nftguard.Object, quarantined bool) ([]uint64, error) {
	var rules [][]any
	if !quarantined {
		address := r.address.String()
		peerPorts := r.peerPorts()
		rules = append(rules, nfsIngress("tcp", "iifname", "lo", address, address, peerPorts))
		if r.guardLockd {
			for _, protocol := range []string{"tcp", "udp"} {
				rules = append(rules, nfsIngress(protocol, "iifname", "lo", nsmLoopback, nsmLoopback, []int{111, statdPort}))
			}
		}
		for _, prefix := range r.sources {
			var source any = prefix.Addr().String()
			if prefix.Bits() != 32 {
				source = nftguard.Object{"prefix": nftguard.Object{"addr": source, "len": json.Number(strconv.Itoa(prefix.Bits()))}}
			}
			rules = append(rules, nfsIngress("tcp", "iif", r.name, source, address, peerPorts))
		}
	}
	for _, protocol := range []string{"tcp", "udp"} {
		rules = append(rules, []any{nfsPortExpression(protocol, r.ports()), nftguard.Object{"drop": nil}})
	}
	if len(objects) != 2+len(rules) {
		return nil, ErrState
	}
	table, err := nftguard.MatchObject(objects[0], "table", nftguard.Object{
		"family": "inet", "name": nfsTable, "comment": r.token,
	})
	if err != nil {
		return nil, ErrState
	}
	chain, err := nftguard.MatchObject(objects[1], "chain", nftguard.Object{
		"family": "inet", "table": nfsTable, "name": nfsInput,
		"type": "filter", "hook": "input", "prio": json.Number(strconv.Itoa(nfsPriority)), "policy": "accept",
	})
	if err != nil {
		return nil, ErrState
	}
	handles := []uint64{table, chain}
	for i, expr := range rules {
		handle, err := nftguard.MatchObject(objects[i+2], "rule", nftguard.Object{
			"family": "inet", "table": nfsTable, "chain": nfsInput, "expr": expr,
		})
		if err != nil {
			return nil, ErrState
		}
		handles = append(handles, handle)
	}
	return handles, nil
}

func normalizeNFSSources(sources []netip.Prefix) ([]netip.Prefix, error) {
	if len(sources) == 0 {
		return nil, ErrInvalid
	}
	out := slices.Clone(sources)
	for _, p := range out {
		if !p.Addr().Is4() || p.Bits() <= 0 || p != p.Masked() {
			return nil, ErrInvalid
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out), nil
}
