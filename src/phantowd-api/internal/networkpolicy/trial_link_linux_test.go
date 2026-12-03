// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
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
	t.Run("kernel lease survives owner loss", func(t *testing.T) {
		testIPv4AliasOwnerLoss(t, peer)
	})
	t.Run("unconfirmed candidate cannot replay on another boot", func(t *testing.T) {
		journal := openLinkTrialJournal(t)
		previous, candidate := linkTrialPolicies()
		oldBoot := TrialClock{BootID: trialBoot, Elapsed: time.Second}
		now, err := ReadTrialClock()
		if err != nil || now.BootID == oldBoot.BootID {
			t.Fatal("fixture expected its recorded and current boot IDs to differ", err)
		}
		const recoveryWindow = 15 * time.Second
		trial, err := NewTrial(previous, candidate, oldBoot, recoveryWindow)
		if err != nil {
			t.Fatal(err)
		}
		binding := IPv4TrialPort{Slot: "lan-1", IfIndex: uint32(selected.Index), MAC: [6]byte(selected.HardwareAddr)}
		trial.doc.PortMAC = selected.HardwareAddr.String()
		if err := journal.Begin(trial); err != nil {
			t.Fatal(err)
		}
		_, digest, err := trial.Candidate()
		if err != nil {
			t.Fatal(err)
		}
		applied, err := trial.ObserveApplied(oldBoot, digest)
		if err != nil {
			t.Fatal(err)
		}
		if err := journal.Advance(trial.Revision(), applied); err != nil {
			t.Fatal(err)
		}
		alias, err := trial.AdditiveIPv4Alias()
		if err != nil {
			t.Fatal(err)
		}
		proposalJSON, err := json.Marshal(map[string]any{
			"format": ipv4TrialProposalFormat, "window_seconds": int(recoveryWindow / time.Second),
			"previous": previous, "candidate": candidate,
		})
		if err != nil {
			t.Fatal(err)
		}
		proposal, err := DecodeIPv4TrialProposal(bytes.NewReader(proposalJSON), now)
		if err != nil {
			t.Fatal(err)
		}
		management := startTrialManagement(t, peer)
		setCandidate := func(action string) {
			t.Helper()
			if raw, err := exec.Command("ip", "addr", action, alias.Added.String(), "dev", selected.Name).CombinedOutput(); err != nil {
				t.Fatalf("fixture candidate %s failed: %s %v", action, raw, err)
			}
		}
		setCandidate("add")
		if err := journal.RecoverIPv4Alias(t.Context(), binding); !errors.Is(err, errPreviousIPv4Unconfirmed) {
			t.Fatal("startup reported rollback while the unconfirmed address was still present")
		}
		if offer, err := journal.ProposalStatus(proposal, binding); !errors.Is(err, errPreviousIPv4Unconfirmed) || offer.Valid() {
			t.Fatal("status reported rollback while the unconfirmed address was still present", err)
		}
		retained, err := journal.Load()
		if err != nil || retained.Phase() != TrialApplied || observeIPv4Alias(binding, alias, true) != nil {
			t.Fatal("unverified rollback changed the journal or the address", err)
		}
		if err := management.probe(t, alias.Previous.Addr().String()); err != nil {
			t.Fatal("the previous HTTPS endpoint became unavailable", err)
		}
		setCandidate("del")
		if offer, err := journal.ProposalStatus(proposal, binding); err != nil || offer.Phase != TrialUsePrevious {
			t.Fatal("status did not recognize the verified original address", err)
		}
		if retained, err := journal.Load(); err != nil || retained.Phase() != TrialApplied {
			t.Fatal("read-only status advanced the journal", err)
		}
		if err := journal.RecoverIPv4Alias(t.Context(), binding); err != nil {
			t.Fatal(err)
		}
		recovered, err := journal.Load()
		if err != nil || recovered.Phase() != TrialUsePrevious {
			t.Fatal("startup did not restore the previous policy", err)
		}
		if err := observeIPv4Alias(binding, alias, false); err != nil {
			t.Fatal("startup installed an unconfirmed candidate", err)
		}
		setCandidate("add")
		if err := journal.RecoverIPv4Alias(t.Context(), binding); !errors.Is(err, errPreviousIPv4Unconfirmed) {
			t.Fatal("retained rollback was accepted despite a changed live address", err)
		}
		if offer, err := journal.ProposalStatus(proposal, binding); !errors.Is(err, errPreviousIPv4Unconfirmed) || offer.Valid() {
			t.Fatal("status accepted a retained rollback despite a changed live address", err)
		}
		setCandidate("del")
		if err := journal.RecoverIPv4Alias(t.Context(), binding); err != nil {
			t.Fatal("verified recovery could not be repeated", err)
		}
		if err := management.probe(t, alias.Previous.Addr().String()); err != nil {
			t.Fatal("the previous HTTPS endpoint became unavailable after recovery", err)
		}
		t.Log("IPV4_TRIAL_PREVIOUS_ADDRESS_VERIFIED unconfirmed=retained status=read-only restored=verified drift=refused https=available")
	})
}

const ownerLeaseWindow = 5 * time.Second

func testIPv4AliasOwnerLoss(t *testing.T, peer string) {
	management := startTrialManagement(t, peer)
	if err := management.probe(t, "192.0.2.10"); err != nil {
		t.Fatal("original RC0 endpoint was unavailable before the lease", err)
	}
	mainRoute := func() []byte {
		t.Helper()
		raw, err := exec.Command("ip", "-j", "-4", "route", "show", "table", "main").Output()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	originalRoutes := mainRoute()
	path := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), ownerLeaseWindow+11*time.Second)
	t.Cleanup(cancel)
	owner := exec.CommandContext(ctx, binary, "-test.run", "^TestStageIPv4AliasLeaseChild$")
	owner.Env = append(os.Environ(), "PHANTOWD_NETWORK_TRIAL_OWNER_JOURNAL="+path)
	stdout, err := owner.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	owner.Stderr = os.Stderr
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if owner.ProcessState == nil {
			owner.Process.Kill()
			owner.Wait()
		}
	})
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() || scanner.Text() != "IPV4_TRIAL_LEASE_OBSERVED" {
		first := scanner.Text()
		for scanner.Scan() {
			t.Log(scanner.Text())
		}
		t.Fatalf("owner failed to publish observed trial: %s %v", first, scanner.Err())
	}
	info, err := exec.Command("ip", "-j", "-4", "addr", "show", "dev", "trial-server").Output()
	var links []struct {
		Addrs []struct {
			Local string `json:"local"`
			Valid uint32 `json:"valid_life_time"`
		} `json:"addr_info"`
	}
	if err != nil || json.Unmarshal(info, &links) != nil || len(links) != 1 {
		t.Fatalf("could not read actual kernel address lifetimes: %s %v", info, err)
	}
	var originalValid, addedValid uint32
	for _, address := range links[0].Addrs {
		switch address.Local {
		case "192.0.2.10":
			originalValid = address.Valid
		case "192.0.2.11":
			addedValid = address.Valid
		}
	}
	if originalValid != ^uint32(0) || addedValid == 0 || addedValid > uint32(ownerLeaseWindow/time.Second) ||
		!bytes.Equal(mainRoute(), originalRoutes) {
		t.Fatalf("lease altered original routes or lifetime: %s", info)
	}
	if err := management.probe(t, "192.0.2.11"); err != nil {
		t.Fatal("leased address did not reach the real RC0 HTTPS endpoint", err)
	}
	if err := owner.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	var killed *exec.ExitError
	if err := owner.Wait(); !errors.As(err, &killed) {
		t.Fatalf("owner was not stopped abruptly: %v", err)
	}
	deadline := time.Now().Add(ownerLeaseWindow + time.Second)
	for {
		raw, err := exec.Command("ip", "-o", "-4", "addr", "show", "dev", "trial-server").Output()
		if err != nil || !strings.Contains(string(raw), "192.0.2.10/24") {
			t.Fatalf("original address disappeared: %s %v", raw, err)
		}
		if !strings.Contains(string(raw), "192.0.2.11/24") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("candidate remained installed after owner loss and kernel lease expiry")
		}
		time.Sleep(75 * time.Millisecond)
	}
	reopened := openTrialJournalAt(t, path)
	stored, err := reopened.Load()
	if err != nil || stored.Phase() != TrialApplied {
		t.Fatal("last observed state was not retained after owner loss", err)
	}
	clock, err := ReadTrialClock()
	if err != nil {
		t.Fatal(err)
	}
	// The kernel lifetime is rounded down to avoid extending the decision window.
	if previous, err := stored.BootPolicy(); err != nil || previous.Revision != 1 {
		t.Fatal("restart did not select the previous policy", err)
	}
	for clock.Elapsed < stored.doc.Deadline {
		time.Sleep(75 * time.Millisecond)
		clock, err = ReadTrialClock()
		if err != nil {
			t.Fatal(err)
		}
	}
	recovered, err := stored.CheckRecovery(clock)
	if err != nil || recovered.Phase() != TrialUsePrevious || reopened.Advance(stored.Revision(), recovered) != nil {
		t.Fatal("could not persist expiry after reopening the trial", err)
	}
	if !bytes.Equal(mainRoute(), originalRoutes) {
		t.Fatal("main routes changed after lease expiry")
	}
	if err := management.probe(t, "192.0.2.10"); err != nil {
		t.Fatal("original RC0 endpoint did not remain reachable", err)
	}
}

func TestStageIPv4AliasLeaseChild(t *testing.T) {
	path := os.Getenv("PHANTOWD_NETWORK_TRIAL_OWNER_JOURNAL")
	if path == "" {
		t.Skip("dedicated two-namespace fixture child")
	}
	outside := os.Getenv("PHANTOWD_NETWORK_TRIAL_OUTSIDE")
	current, err := os.Readlink("/proc/self/ns/net")
	links, linksErr := net.Interfaces()
	if outside == "" || current == outside || err != nil || linksErr != nil || len(links) != 2 {
		t.Fatal("refusing to stage an address outside the dedicated fixture")
	}
	link, err := net.InterfaceByName("trial-server")
	if err != nil || len(link.HardwareAddr) != 6 {
		t.Fatal("fixture binding unavailable", err)
	}
	journal := openTrialJournalAt(t, path)
	previous, candidate := linkTrialPolicies()
	binding := IPv4TrialPort{Slot: "lan-1", IfIndex: uint32(link.Index), MAC: [6]byte(link.HardwareAddr)}
	wrong := binding
	wrong.MAC[5] ^= 0xff
	if _, err := journal.StageIPv4Alias(t.Context(), previous, candidate, wrong, ownerLeaseWindow); !errors.Is(err, ErrTrial) {
		t.Fatal("wrong interface binding was not refused", err)
	}
	conflict := []string{"192.0.2.11/32", "dev", link.Name}
	if err := exec.Command("ip", append([]string{"addr", "add"}, conflict...)...).Run(); err != nil {
		t.Fatal("could not set up conflicting address", err)
	}
	_, conflictErr := journal.StageIPv4Alias(t.Context(), previous, candidate, binding, ownerLeaseWindow)
	if !errors.Is(conflictErr, ErrTrial) {
		t.Fatal("an existing address with a different prefix was not refused", conflictErr)
	}
	if err := exec.Command("ip", append([]string{"addr", "del"}, conflict...)...).Run(); err != nil {
		t.Fatal("could not clear the fixture's existing address", err)
	}
	trial, err := journal.StageIPv4Alias(t.Context(), previous, candidate, binding, ownerLeaseWindow)
	if err != nil || trial.Phase() != TrialApplied {
		t.Fatal("could not stage a bounded live IPv4 trial", err)
	}
	fmt.Println("IPV4_TRIAL_LEASE_OBSERVED")
	time.Sleep(time.Minute)
	t.Fatal("parent did not stop the trial owner")
}

func openLinkTrialJournal(t *testing.T) *TrialJournal {
	t.Helper()
	path := filepath.Join(t.TempDir(), "journal")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	return openTrialJournalAt(t, path)
}

func openTrialJournalAt(t *testing.T, path string) *TrialJournal {
	t.Helper()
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
