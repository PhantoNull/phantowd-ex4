// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nftguard"
)

// Run with support/test-nfs-firewall.sh.
func TestSambaFirewallKernel(t *testing.T) {
	testTCPFirewallKernel(t, false)
}

func TestISCSIFirewallKernel(t *testing.T) {
	testTCPFirewallKernel(t, true)
}

func testTCPFirewallKernel(t *testing.T, iscsi bool) {
	t.Helper()
	port, table, review := 445, "phantowd_smb", nftguard.ErrReviewRequired
	if iscsi {
		port, table, review = 3260, "phantowd_iscsi", nftguard.ErrISCSIReviewRequired
	}
	endpoint := func(address string) string {
		return net.JoinHostPort(address, strconv.Itoa(port))
	}
	path := os.Getenv("PHANTOWD_NFT_FIXTURE")
	if path == "" {
		t.Skip("isolated packet fixture was not requested")
	}
	peer := os.Getenv("PHANTOWD_NFT_PEER_PID")
	pid, err := strconv.Atoi(peer)
	if err != nil || pid <= 0 {
		t.Fatal("missing separate peer network namespace")
	}
	selfNS, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	peerNS, err := os.Stat("/proc/" + peer + "/ns/net")
	if err != nil || os.SameFile(selfNS, peerNS) {
		t.Fatal("peer shares the test process network namespace")
	}
	device, err := net.InterfaceByName("pwnfs")
	if err != nil {
		t.Fatal(err)
	}
	code, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer code.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	domain := func(ctx context.Context) error {
		current, err := os.Stat("/proc/thread-self/ns/net")
		if err != nil || !os.SameFile(current, selfNS) {
			return nftguard.ErrState
		}
		return ctx.Err()
	}
	newGuard := func() *nftguard.Ingress {
		t.Helper()
		address := netip.MustParseAddr("192.0.2.1")
		var guard *nftguard.Ingress
		var err error
		if iscsi {
			sources := []netip.Addr{netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("192.0.2.2")}
			guard, err = nftguard.NewISCSI(ctx, domain, address, device.Index, sources, code)
			sources[1] = netip.MustParseAddr("192.0.2.3")
		} else {
			guard, err = nftguard.NewSamba(ctx, domain, address, device.Index, code)
		}
		if err != nil {
			t.Fatal(err)
		}
		return guard
	}
	peerCommand := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "/usr/bin/nsenter", append([]string{"-t", peer, "-n", "--"}, args...)...)
	}
	probe := func(local, remote, expectation string) {
		t.Helper()
		cmd := peerCommand(os.Args[0], "-test.run=^TestNFSFirewallFixturePeer$", "--", local, remote, expectation)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s to %s expected %s: %v %s", local, remote, expectation, err, out)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{Port: port})
	must(err)
	defer listener.Close()
	probe("192.0.2.2", endpoint("192.0.2.1"), "connected")
	probe("198.51.100.2", endpoint("198.51.100.1"), "connected")
	guard := newGuard()
	must(guard.Stage(ctx))
	probe("192.0.2.2", endpoint("192.0.2.1"), "blocked")
	other := newGuard()
	if !errors.Is(other.Stage(ctx), nftguard.ErrState) {
		t.Fatal("another owner adopted the staged table")
	}
	must(other.Close(ctx))
	must(guard.Publish(ctx))
	if iscsi {
		probe("192.0.2.3", endpoint("192.0.2.1"), "blocked")
	}
	probe("192.0.2.2", endpoint("192.0.2.5"), "blocked")
	probe("198.51.100.2", endpoint("198.51.100.1"), "blocked")
	if out, err := peerCommand("/usr/sbin/ip", "route", "replace", "192.0.2.1/32", "via", "198.51.100.1", "dev", "pwother").CombinedOutput(); err != nil {
		t.Fatalf("force nonapproved ingress: %v %s", err, out)
	}
	probe("198.51.100.2", endpoint("192.0.2.1"), "blocked")
	if out, err := peerCommand("/usr/sbin/ip", "route", "del", "192.0.2.1/32").CombinedOutput(); err != nil {
		t.Fatalf("restore approved ingress: %v %s", err, out)
	}

	// Discard the successful baseline probes from the listener backlog.
	must(listener.Close())
	listener, err = net.ListenTCP("tcp4", &net.TCPAddr{Port: port})
	must(err)
	defer listener.Close()
	stream := peerCommand(os.Args[0], "-test.run=^TestTCPFirewallFixtureStream$")
	stream.Env = append(os.Environ(), "PHANTOWD_FIREWALL_STREAM_PORT="+strconv.Itoa(port))
	stream.Stdout, stream.Stderr = os.Stdout, os.Stderr
	control, err := stream.StdinPipe()
	must(err)
	must(stream.Start())
	defer func() {
		_ = control.Close()
		_ = stream.Process.Kill()
		_ = stream.Wait()
	}()
	must(listener.SetDeadline(time.Now().Add(2 * time.Second)))
	conn, err := listener.AcceptTCP()
	must(err)
	defer conn.Close()
	must(guard.Fence(ctx))
	must(guard.CheckFenced(ctx))
	probe("192.0.2.2", endpoint("192.0.2.1"), "blocked")
	must(control.Close())
	must(conn.SetDeadline(time.Now().Add(2 * time.Second)))
	var data [1]byte
	_, err = io.ReadFull(conn, data[:])
	must(err)
	if data[0] != 42 {
		t.Fatalf("established stream lost data after fence: %v", data)
	}
	must(stream.Wait())
	must(conn.Close())
	must(listener.Close())
	must(guard.Close(ctx))

	guard = newGuard()
	must(guard.Stage(ctx))
	if out, err := exec.CommandContext(ctx, path, "add", "rule", "inet", table, "input", "counter").CombinedOutput(); err != nil {
		t.Fatalf("simulate rule drift: %v %s", err, out)
	}
	if !errors.Is(guard.Publish(ctx), review) || !errors.Is(guard.Close(ctx), review) {
		t.Fatal("rule drift did not preserve hold for review")
	}
	must(exec.CommandContext(ctx, path, "list", "table", "inet", table).Run())
}

func TestTCPFirewallFixtureStream(t *testing.T) {
	port := os.Getenv("PHANTOWD_FIREWALL_STREAM_PORT")
	if port != "445" && port != "3260" {
		t.Skip("not the isolated peer process")
	}
	conn, err := net.DialTimeout("tcp4", net.JoinHostPort("192.0.2.1", port), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{42}); err != nil {
		t.Fatal(err)
	}
}
