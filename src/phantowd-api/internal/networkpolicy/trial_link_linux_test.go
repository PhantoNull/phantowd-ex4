// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestNetworkTrialOverPrivateLink(t *testing.T) {
	peer := os.Getenv("PHANTOWD_NETWORK_TRIAL_PEER")
	if peer == "" {
		t.Skip("dedicated two-namespace fixture")
	}
	outside := os.Getenv("PHANTOWD_NETWORK_TRIAL_OUTSIDE")
	local, localErr := os.Readlink("/proc/self/ns/net")
	peerID, peerErr := strconv.Atoi(peer)
	remote, remoteErr := os.Readlink(fmt.Sprintf("/proc/%d/ns/net", peerID))
	interfaces, linksErr := net.Interfaces()
	if localErr != nil || peerErr != nil || remoteErr != nil || outside == "" ||
		local == outside || remote == outside || remote == local || linksErr != nil || len(interfaces) != 2 {
		t.Fatal("expected two isolated network namespaces")
	}
	selected, err := net.InterfaceByName("trial-server")
	if err != nil || selected.Flags&net.FlagUp == 0 {
		t.Fatal("test interface unavailable", err)
	}
	for _, confirm := range []bool{false, true} {
		t.Run(fmt.Sprintf("confirm=%t", confirm), func(t *testing.T) {
			management := startTrialManagement(t, peer)
			journal := openLinkTrialJournal(t)
			previous, candidate := linkTrialPolicies()
			start, err := ReadTrialClock()
			if err != nil {
				t.Fatal(err)
			}
			const window = 3 * time.Second
			pending, err := NewTrial(previous, candidate, start, window)
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.Begin(pending); err != nil {
				t.Fatal(err)
			}
			alias, err := pending.AdditiveIPv4Alias()
			if err != nil || alias.Slot != "lan-1" {
				t.Fatal("trial alias was refused", err)
			}
			old, added := alias.Previous.Addr().String(), alias.Added.Addr().String()
			assertReachable := func(addr string) {
				t.Helper()
				if err := management.probe(t, addr); err != nil {
					t.Fatalf("RC0 HTTPS login and diagnostics failed: %v", err)
				}
			}
			assertReachable(old)
			if out, err := exec.Command("ip", "addr", "add", alias.Added.String(), "dev", selected.Name).CombinedOutput(); err != nil {
				t.Fatalf("test alias add failed: %v %s", err, out)
			}
			remove := func() error {
				return exec.Command("ip", "addr", "del", alias.Added.String(), "dev", selected.Name).Run()
			}
			removed := false
			defer func() {
				if !removed {
					_ = remove()
				}
			}()
			_, digest, err := pending.Candidate()
			if err != nil {
				t.Fatal(err)
			}
			clock, err := ReadTrialClock()
			if err != nil {
				t.Fatal(err)
			}
			applied, err := pending.ObserveApplied(clock, digest)
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.Advance(pending.Revision(), applied); err != nil {
				t.Fatal(err)
			}
			assertReachable(old)
			assertReachable(added)
			if !confirm {
				time.Sleep(window)
				assertReachable(added)
			}
			clock, err = ReadTrialClock()
			if err != nil {
				t.Fatal(err)
			}
			var next Trial
			wantRevision := previous.Revision
			if confirm {
				next, err = applied.Confirm(clock, digest)
				wantRevision = candidate.Revision
			} else {
				if _, err := applied.Confirm(clock, digest); err == nil {
					t.Fatal("late management confirmation was admitted")
				}
				next, err = applied.CheckRecovery(clock)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := journal.Advance(applied.Revision(), next); err != nil {
				t.Fatal(err)
			}
			stored, err := journal.Load()
			if err != nil || stored.Phase() != next.Phase() {
				t.Fatalf("trial outcome was not retained: %v", err)
			}
			if policy, err := stored.BootPolicy(); err != nil || policy.Revision != wantRevision {
				t.Fatalf("unexpected selected policy after trial: %v", err)
			}
			if confirm {
				assertReachable(added)
			} else {
				if err := remove(); err != nil {
					t.Fatal(err)
				}
				removed = true
				var status *exec.ExitError
				if err := management.probe(t, added); !errors.As(err, &status) || status.ExitCode() != 7 && status.ExitCode() != 28 {
					t.Fatalf("expected a transport failure at the expired address: %v", err)
				}
			}
			assertReachable(old)
		})
	}
}

func openLinkTrialJournal(t *testing.T) *TrialJournal {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	directory, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := OpenTrialJournal(directory)
	closeErr := directory.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("could not open trial journal: %v %v", err, closeErr)
	}
	t.Cleanup(func() { journal.Close() })
	return journal
}

func linkTrialPolicies() (Policy, Policy) {
	previous, candidate := fixture(), fixture()
	for _, policy := range []*Policy{&previous, &candidate} {
		policy.Interfaces[0].IPv4 = Family{Mode: "static", Addresses: []string{"192.0.2.10/24"}}
		policy.Interfaces[0].IPv6 = disabled()
		policy.Routes = []Route{}
	}
	candidate.Revision++
	candidate.Interfaces[0].IPv4.Addresses = append(candidate.Interfaces[0].IPv4.Addresses, "192.0.2.11/24")
	return previous, candidate
}
