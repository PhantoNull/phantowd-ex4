// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nftguard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/processowner"
)

const (
	ingressInput    = "input"
	ingressPriority = -10
	maxISCSISources = 16
)

var ErrReviewRequired = errors.New("Samba ingress requires review")
var ErrISCSIReviewRequired = errors.New("iSCSI ingress requires review")

type ingressPhase uint8

const (
	ingressFresh ingressPhase = iota
	ingressSealed
	ingressPublished
	ingressFenced
	ingressQuarantined
	ingressClosed
	ingressReview
)

type ingressPolicy struct {
	table   string
	port    int
	udp     bool
	sources []netip.Addr
	review  error
}

// Samba retains the existing API for a direct SMB ingress lifetime.
type Samba = Ingress

// Ingress owns a fixed service port for one selected IPv4 interface in a network
// domain reserved by the caller. The boot owner stages the filter before the
// listener binds, publishes after listener admission, and closes it after service
// settlement. Ambiguous filter mutations require an independent review.
type Ingress struct {
	mu       sync.Mutex
	self     *Ingress
	policy   ingressPolicy
	code     *os.File
	domain   func(context.Context) error
	address  netip.Addr
	index    int
	name     string
	hardware string
	loopback bool
	token    string
	phase    ingressPhase
	handles  []uint64
}

func NewSamba(ctx context.Context, domain func(context.Context) error, address netip.Addr, index int, code *os.File) (*Samba, error) {
	return newSamba(ctx, domain, address, index, code, false)
}

func newSamba(ctx context.Context, domain func(context.Context) error, address netip.Addr, index int, code *os.File, loopback bool) (*Samba, error) {
	return newIngress(ctx, domain, address, index, code, ingressPolicy{
		table: "phantowd_smb", port: 445, udp: true, review: ErrReviewRequired,
	}, loopback)
}

// NewISCSI pins a direct TCP/3260 ingress policy to an Ethernet interface and
// requires a bounded allowlist of explicit IPv4 initiator addresses.
func NewISCSI(ctx context.Context, domain func(context.Context) error, address netip.Addr, index int, sources []netip.Addr, code *os.File) (*Ingress, error) {
	if !ValidISCSISources(address, sources) {
		return nil, ErrState
	}
	sources = slices.Clone(sources)
	slices.SortFunc(sources, netip.Addr.Compare)
	return newIngress(ctx, domain, address, index, code, ingressPolicy{
		table: "phantowd_iscsi", port: 3260, sources: sources, review: ErrISCSIReviewRequired,
	}, false)
}

func ValidISCSISources(address netip.Addr, sources []netip.Addr) bool {
	if len(sources) == 0 || len(sources) > maxISCSISources {
		return false
	}
	seen := make(map[netip.Addr]bool, len(sources))
	for _, source := range sources {
		if !source.Is4() || !source.IsGlobalUnicast() || source == address || seen[source] {
			return false
		}
		seen[source] = true
	}
	return true
}
func newIngress(ctx context.Context, domain func(context.Context) error, address netip.Addr, index int, code *os.File, policy ingressPolicy, loopback bool) (*Ingress, error) {
	if ctx == nil || domain == nil || !address.Is4() || !address.IsGlobalUnicast() || index <= 0 {
		return nil, ErrState
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := domain(ctx); err != nil {
		return nil, err
	}
	device, err := ingressInterface(address, index, loopback)
	if err != nil {
		return nil, err
	}
	pin, err := processowner.RetainExecutable(code)
	if err != nil {
		return nil, err
	}
	f := &Ingress{policy: policy, code: pin, domain: domain, address: address, index: index, name: device.Name,
		hardware: device.HardwareAddr.String(), loopback: loopback, token: "phantowd:" + rand.Text()}
	f.self = f
	return f, nil
}

func ingressInterface(address netip.Addr, index int, loopback bool) (*net.Interface, error) {
	device, err := net.InterfaceByIndex(index)
	if err != nil || device.Flags&net.FlagUp == 0 {
		return nil, ErrState
	}
	if (device.Flags&net.FlagLoopback != 0) != loopback ||
		loopback && device.Name != "lo" || !loopback && len(device.HardwareAddr) != 6 {
		return nil, ErrState
	}
	addrs, err := device.Addrs()
	if err != nil {
		return nil, err
	}
	for _, value := range addrs {
		prefix, err := netip.ParsePrefix(value.String())
		if err != nil {
			return nil, err
		}
		if prefix.Addr() == address {
			return device, nil
		}
	}
	return nil, ErrState
}

func (f *Ingress) Address() netip.Addr {
	if f == nil || f.self != f {
		return netip.Addr{}
	}
	return f.address
}

func (f *Ingress) Stage(ctx context.Context) error {
	return f.change(ctx, ingressFresh, ingressSealed)
}

func (f *Ingress) Publish(ctx context.Context) error {
	return f.change(ctx, ingressSealed, ingressPublished)
}

func (f *Ingress) CheckStaged(ctx context.Context) error {
	return f.checkPhase(ctx, ingressSealed)
}

func (f *Ingress) CheckPublished(ctx context.Context) error {
	return f.checkPhase(ctx, ingressPublished)
}

// Fence rejects incoming SYNs on the service port and preserves established traffic
// on the selected path. Pending and live connections still require drain
// checks from the daemon owner before graceful shutdown.
func (f *Ingress) Fence(ctx context.Context) error {
	return f.change(ctx, ingressPublished, ingressFenced)
}

// CheckFenced verifies that the filter still blocks new TCP connections.
// The stop coordinator combines this proof with protocol and transport drain.
func (f *Ingress) CheckFenced(ctx context.Context) error {
	return f.checkPhase(ctx, ingressFenced)
}

// Quarantine blocks all covered ingress after a failed service lifetime. The verified table stays installed for review.
func (f *Ingress) Quarantine(ctx context.Context) error {
	if f == nil || f.self != f || ctx == nil {
		return ErrState
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch f.phase {
	case ingressPublished, ingressFenced:
		return f.changeLocked(ctx, f.phase, ingressQuarantined)
	case ingressQuarantined:
		return f.check(ctx)
	default:
		return f.policy.review
	}
}

func (f *Ingress) checkPhase(ctx context.Context, phase ingressPhase) error {
	if f == nil || f.self != f || ctx == nil {
		return ErrState
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.phase == ingressReview {
		return f.policy.review
	}
	if f.phase != phase {
		return ErrState
	}
	return f.check(ctx)
}

// Close releases a fresh guard, or removes a sealed or fenced filter after
// the caller proves the original process group has settled.
func (f *Ingress) Close(ctx context.Context) error {
	if f == nil || f.self != f || ctx == nil {
		return ErrState
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch f.phase {
	case ingressClosed:
		return nil
	case ingressReview:
		return f.policy.review
	case ingressFresh:
	case ingressSealed, ingressFenced:
		if err := f.check(ctx); err != nil {
			return err
		}
		if _, err := f.run(ctx, "", "delete", "table", "inet", "handle", strconv.FormatUint(f.handles[0], 10)); err != nil {
			return f.review(err)
		}
		if err := f.requireAbsent(ctx); err != nil {
			return f.review(err)
		}
	default:
		return ErrState
	}
	if err := f.code.Close(); err != nil {
		return f.review(err)
	}
	f.phase = ingressClosed
	return nil
}

func (f *Ingress) change(ctx context.Context, from, to ingressPhase) error {
	if f == nil || f.self != f || ctx == nil {
		return ErrState
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.changeLocked(ctx, from, to)
}

func (f *Ingress) changeLocked(ctx context.Context, from, to ingressPhase) error {
	if f.phase == ingressReview {
		return f.policy.review
	}
	if f.phase != from {
		return ErrState
	}
	if err := f.check(ctx); err != nil {
		return err
	}
	if _, err := f.run(ctx, f.request(to), "-f", "-"); err != nil {
		return f.review(err)
	}
	handles, err := f.inspect(ctx, to)
	if err != nil || from != ingressFresh && !slices.Equal(handles[:2], f.handles[:2]) {
		return f.review(err)
	}
	f.phase, f.handles = to, handles
	return nil
}

func (f *Ingress) check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if f.phase == ingressFresh {
		return f.requireAbsent(ctx)
	}
	handles, err := f.inspect(ctx, f.phase)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil || !slices.Equal(handles, f.handles) {
		return f.review(err)
	}
	return nil
}

func (f *Ingress) request(phase ingressPhase) string {
	var b strings.Builder
	chain := "inet " + f.policy.table + " " + ingressInput
	if phase == ingressSealed {
		fmt.Fprintf(&b, "create table inet %s { comment %q; }\n", f.policy.table, f.token)
		fmt.Fprintf(&b, "add chain %s { type filter hook input priority %d; policy accept; }\n", chain, ingressPriority)
	} else {
		fmt.Fprintf(&b, "flush chain %s\n", chain)
	}
	if phase == ingressFenced {
		fmt.Fprintf(&b, "add rule %s tcp dport %d tcp flags & syn == syn drop\n", chain, f.policy.port)
	}
	if phase == ingressPublished || phase == ingressFenced {
		if len(f.policy.sources) == 0 {
			fmt.Fprintf(&b, "add rule %s meta iif %d ip daddr %s tcp dport %d accept\n", chain, f.index, f.address, f.policy.port)
		}
		for _, source := range f.policy.sources {
			fmt.Fprintf(&b, "add rule %s meta iif %d ip saddr %s ip daddr %s tcp dport %d accept\n", chain, f.index, source, f.address, f.policy.port)
		}
	}
	fmt.Fprintf(&b, "add rule %s tcp dport %d drop\n", chain, f.policy.port)
	if f.policy.udp {
		fmt.Fprintf(&b, "add rule %s udp dport %d drop\n", chain, f.policy.port)
	}
	return b.String()
}

func (f *Ingress) requireAbsent(ctx context.Context) error {
	out, err := f.run(ctx, "", "-a", "-j", "-n", "list", "tables")
	if err != nil {
		return err
	}
	objects, err := ParseObjects(out)
	if err != nil {
		return err
	}
	return RequireAbsent(objects, "inet", f.policy.table)
}

func (f *Ingress) inspect(ctx context.Context, phase ingressPhase) ([]uint64, error) {
	out, err := f.run(ctx, "", "-a", "-j", "-n", "list", "table", "inet", f.policy.table)
	if err != nil {
		return nil, err
	}
	objects, err := ParseObjects(out)
	if err != nil {
		return nil, err
	}
	want := []Object{
		{"table": Object{"family": "inet", "name": f.policy.table, "comment": f.token}},
		{"chain": Object{"family": "inet", "table": f.policy.table, "name": ingressInput,
			"type": "filter", "hook": "input", "prio": json.Number(strconv.Itoa(ingressPriority)), "policy": "accept"}},
	}
	port := json.Number(strconv.Itoa(f.policy.port))
	tcpPort := Match(Payload("tcp", "dport"), port)
	drop := Object{"drop": nil}
	rule := func(expressions ...any) Object {
		return Object{"rule": Object{"family": "inet", "table": f.policy.table, "chain": ingressInput, "expr": expressions}}
	}
	if phase == ingressFenced {
		synBit := json.Number("2")
		syn := Match(Object{"&": []any{Payload("tcp", "flags"), synBit}}, synBit)
		want = append(want, rule(tcpPort, syn, drop))
	}
	if phase == ingressPublished || phase == ingressFenced {
		device := Match(Object{"meta": Object{"key": "iif"}}, f.name)
		destination := Match(Payload("ip", "daddr"), f.address.String())
		accept := Object{"accept": nil}
		if len(f.policy.sources) == 0 {
			want = append(want, rule(device, destination, tcpPort, accept))
		}
		for _, source := range f.policy.sources {
			want = append(want, rule(device, Match(Payload("ip", "saddr"), source.String()), destination, tcpPort, accept))
		}
	}
	want = append(want, rule(tcpPort, drop))
	if f.policy.udp {
		want = append(want, rule(Match(Payload("udp", "dport"), port), drop))
	}
	if len(objects) != len(want) {
		return nil, ErrState
	}
	handles := make([]uint64, len(want))
	for index, entry := range want {
		for kind, fields := range entry {
			handle, err := MatchObject(objects[index], kind, fields.(Object))
			if err != nil {
				return nil, err
			}
			handles[index] = handle
		}
	}
	return handles, nil
}

func (f *Ingress) review(err error) error {
	f.phase = ingressReview
	return errors.Join(f.policy.review, err)
}

func (f *Ingress) run(ctx context.Context, input string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := f.domain(ctx); err != nil {
		return nil, err
	}
	device, err := ingressInterface(f.address, f.index, f.loopback)
	if err != nil || device.Name != f.name || device.HardwareAddr.String() != f.hardware {
		return nil, errors.Join(ErrState, err)
	}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.Args[0], cmd.Dir = "/usr/sbin/nft", "/"
	cmd.Env, cmd.ExtraFiles = []string{"LC_ALL=C"}, []*os.File{f.code}
	cmd.Stdin = strings.NewReader(input)
	cmd.WaitDelay = time.Second
	var output ingressOutput
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		return nil, errors.Join(err, ctx.Err())
	}
	return output.Bytes(), f.domain(ctx)
}

type ingressOutput struct{ bytes.Buffer }

func (o *ingressOutput) Write(data []byte) (int, error) {
	if len(data) > 1<<20-o.Len() {
		return 0, ErrState
	}
	return o.Buffer.Write(data)
}
