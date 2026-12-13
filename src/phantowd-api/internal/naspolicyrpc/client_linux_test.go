//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package naspolicyrpc

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
)

func TestRootServerIPv4ConfirmationPeer(t *testing.T) {
	const apiID = 65534
	address := netip.MustParseAddr("192.0.2.11")
	digest := [32]byte{1, 9, 3}
	conflictDigest := [32]byte{1, 9, 4}
	offer := networkpolicy.IPv4TrialOffer{Slot: "lan-1", Previous: netip.MustParsePrefix("192.0.2.10/24"),
		Candidate: netip.PrefixFrom(address, 24), CandidateSHA256: hex.EncodeToString(digest[:]),
		WindowSeconds: 60, Phase: networkpolicy.TrialAvailable}
	if path := os.Getenv("PHANTOWD_TEST_TRIAL_CHANNEL"); path != "" {
		if os.Getuid() != apiID || os.Geteuid() != apiID {
			t.Fatal("expected the unprivileged API identity")
		}
		conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		client, err := NewClient(conn)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		if observed, err := client.IPv4TrialOffer(t.Context()); err != nil || observed != offer {
			t.Fatal("root supervisor did not return the exact approved candidate", err)
		}
		if _, err := client.StartIPv4Trial(t.Context(), address, digest); !errors.Is(err, networkpolicy.ErrTrial) {
			t.Fatal("root supervisor accepted a trial from the candidate address", err)
		}
		if _, err := client.StartIPv4Trial(t.Context(), offer.Previous.Addr(), conflictDigest); !errors.Is(err, networkpolicy.ErrIPv4AddressConflict) {
			t.Fatal("root supervisor did not report the address conflict", err)
		}
		if started, err := client.StartIPv4Trial(t.Context(), offer.Previous.Addr(), digest); err != nil ||
			started.Phase != networkpolicy.TrialApplied || started.Candidate != offer.Candidate {
			t.Fatal("root supervisor did not start the approved trial", err)
		}
		if recorded, err := client.ConfirmIPv4Trial(t.Context(), address, digest); err != nil || !recorded {
			t.Fatal("root supervisor did not confirm the exact evidence", err)
		}
		return
	}
	scratch := os.Getenv("PHANTOWD_TEST_TRIAL_ROOT")
	if scratch == "" {
		t.Skip("dedicated root and non-root Unix credential fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("fixture needs its private root supervisor")
	}
	dir, err := os.MkdirTemp(scratch, "peer-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0711); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	store, err := naspolicystore.Open(state)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(store.Commit(0, policy(1)), store.Close()); err != nil {
		t.Fatal(err)
	}
	owner, err := naspolicystore.OpenOwner(state)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	server, err := NewServerWithNetworkTrials(owner, apiID, nil, NetworkTrials{
		Offer: func(context.Context) (networkpolicy.IPv4TrialOffer, error) { return offer, nil },
		Start: func(ctx context.Context, local netip.Addr, proposed [32]byte) (networkpolicy.IPv4TrialOffer, error) {
			deadline, _ := ctx.Deadline()
			if remaining := time.Until(deadline); remaining < 8*time.Second || remaining > networkStartBudget {
				return networkpolicy.IPv4TrialOffer{}, naspolicystore.ErrInvalid
			}
			if local == offer.Previous.Addr() && proposed == conflictDigest {
				return networkpolicy.IPv4TrialOffer{}, networkpolicy.ErrIPv4AddressConflict
			}
			if local != offer.Previous.Addr() || proposed != digest {
				return networkpolicy.IPv4TrialOffer{}, networkpolicy.ErrTrial
			}
			result := offer
			result.Phase = networkpolicy.TrialApplied
			return result, nil
		},
		Confirm: func(_ context.Context, local netip.Addr, proposed [32]byte) (bool, error) {
			if local != address || proposed != digest {
				return false, networkpolicy.ErrTrial
			}
			return true, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "channel")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := errors.Join(os.Chown(path, 0, apiID), os.Chmod(path, 0660), listener.SetDeadline(time.Now().Add(4*time.Second))); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, binary, "-test.run", "^TestRootServerIPv4ConfirmationPeer$")
	child.Env = []string{"PHANTOWD_TEST_TRIAL_CHANNEL=" + path}
	child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: apiID, Gid: apiID, Groups: []uint32{}}}
	child.Stderr = os.Stderr
	child.Stdout = os.Stdout
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			cancel()
			child.Wait()
		}
	}()
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Serve(ctx, conn); err != naspolicystore.ErrReview {
		t.Fatal("supervisor teardown after its admitted peer returned", err)
	}
	if err := child.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestIPv4ConfirmationOverRetainedUnixChannel(t *testing.T) {
	a, b := pair(t)
	client := newClient(a)
	t.Cleanup(func() { client.Close() })
	address := netip.MustParseAddr("192.0.2.11")
	digest := [32]byte{0x21, 0x35, 0xa9}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	status := servicestatus.Snapshot{SMB: servicestatus.Admitted, NFS: servicestatus.Inactive, ISCSI: servicestatus.Inactive}
	actions := channelActions{
		status: func() servicestatus.Snapshot { return status },
		trials: NetworkTrials{Offer: func(context.Context) (networkpolicy.IPv4TrialOffer, error) {
			return networkpolicy.IPv4TrialOffer{}, networkpolicy.ErrIPv4TrialReconciliation
		}, Confirm: func(ctx context.Context, observed netip.Addr, proposed [32]byte) (bool, error) {
			if _, bounded := ctx.Deadline(); !bounded || observed != address {
				return false, naspolicystore.ErrInvalid
			}
			switch proposed[31] {
			case 1:
				return true, naspolicystore.ErrReview
			case 2:
				return false, naspolicystore.ErrReview
			default:
				if proposed != digest {
					return false, networkpolicy.ErrTrial
				}
				return true, nil
			}
		}},
	}
	go func() { done <- serve(ctx, b, nil, actions) }()
	for _, tc := range []struct {
		modify   byte
		recorded bool
		err      error
	}{
		{0, true, nil}, {1, true, naspolicystore.ErrReview}, {2, false, naspolicystore.ErrBusy}, {3, false, networkpolicy.ErrTrial},
	} {
		request := digest
		request[31] = tc.modify
		recorded, err := client.ConfirmIPv4Trial(ctx, address, request)
		if recorded != tc.recorded || !errors.Is(err, tc.err) {
			t.Fatalf("owner outcome %d: recorded=%t, error=%v", tc.modify, recorded, err)
		}
	}
	if recorded, err := client.ConfirmIPv4Trial(ctx, netip.IPv4Unspecified(), digest); recorded || !errors.Is(err, networkpolicy.ErrTrial) {
		t.Fatal("wildcard destination forwarded", err)
	}
	payload := make([]byte, 4+32)
	for _, input := range [][]byte{payload[:len(payload)-1], append(payload, 0)} {
		if reply := exchange(t, a, networkConfirm, 0, input); reply[1] != 3 {
			t.Fatalf("invalid confirmation length accepted: %v", reply)
		}
	}
	if reply := exchange(t, a, networkConfirm, 1, payload); reply[1] != 3 {
		t.Fatalf("invalid confirmation revision accepted: %v", reply)
	}
	if offer, err := client.IPv4TrialOffer(ctx); !errors.Is(err, networkpolicy.ErrIPv4TrialReconciliation) || offer.Valid() {
		t.Fatal("address reconciliation did not survive the private status channel", err)
	}
	if got, err := client.RuntimeStatus(ctx); err != nil || got != (RuntimeObservation{Services: status}) {
		t.Fatal("network refusal impaired the original status channel", got, err)
	}
	cancel()
	if err := <-done; err != naspolicystore.ErrReview {
		t.Fatal("canceled server returned unexpected result", err)
	}
}

func TestClientPeerExitAfterSnapshotRefusesUntilCleanClose(t *testing.T) {
	a, b := net.Pipe()
	c := newClient(a)
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		defer b.Close()
		if _, err := readFrame(b); err != nil {
			done <- err
			return
		}
		payload, err := json.Marshal(policy(1))
		if err == nil {
			err = writeFrame(b, message(0, 1, payload))
		}
		done <- err
	}()
	if got, err := c.Snapshot(context.Background()); err != nil || got.Revision != 1 {
		t.Fatal("original stream not admitted", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if got, err := c.Snapshot(context.Background()); !errors.Is(err, naspolicystore.ErrReview) || got.Revision != 0 {
			t.Fatal("lost provider reused or returned a fallback", got, err)
		}
	}
	if err := c.Close(); err != nil || c.Close() != nil {
		t.Fatal("lost provider prevented clean disposal", err)
	}
}

func TestClientUncertainReplyRefusesFurtherOperations(t *testing.T) {
	a, b := net.Pipe()
	c := newClient(a) // Transport failure seam; root peer is qualified in QEMU.
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Snapshot(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer b.Close()
		if _, err := readFrame(b); err != nil {
			return
		}
		_ = writeFrame(b, message(0, 0, []byte("{}")))
	}()
	if got, err := c.Snapshot(context.Background()); !errors.Is(err, naspolicystore.ErrReview) || got.Revision != 0 {
		t.Fatal(got, err)
	}
	<-done
	if _, err := c.Snapshot(context.Background()); !errors.Is(err, naspolicystore.ErrReview) {
		t.Fatal("uncertain channel reused", err)
	}
	if c.Close() != nil || c.Close() != nil {
		t.Fatal("channel disposal failed")
	}
}

func TestClientPrewriteCommitRefusalKeepsChannel(t *testing.T) {
	for _, test := range []struct {
		name  string
		reply byte
		want  error
	}{
		{"read-only", policyReadOnlyReply, naspolicystore.ErrReadOnly},
		{"no-free-inodes", policyNoFreeInodesReply, naspolicystore.ErrNoFreeInodes},
		{"no-available-blocks", policyNoAvailableBlocksReply, naspolicystore.ErrNoAvailableBlocks},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, b := net.Pipe()
			c := newClient(a)
			defer c.Close()
			defer b.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				if _, err := readFrame(b); err != nil {
					done <- err
					return
				}
				if err := writeFrame(b, message(test.reply, 0, nil)); err != nil {
					done <- err
					return
				}
				if _, err := readFrame(b); err != nil {
					done <- err
					return
				}
				body, err := json.Marshal(policy(1))
				if err == nil {
					err = writeFrame(b, message(0, 1, body))
				}
				done <- err
			}()
			if err := c.Commit(ctx, 1, policy(2)); !errors.Is(err, test.want) {
				t.Fatal("expected prewrite commit refusal", err)
			}
			if got, err := c.Snapshot(ctx); err != nil || got.Revision != 1 {
				t.Fatal("prewrite commit refusal lost the original snapshot", got, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClientRejectsNonRootPeerBeforeIO(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("non-root peer control runs in the pinned UID1000 host lane")
	}
	a, _ := pair(t)
	if _, err := NewClient(a); !errors.Is(err, naspolicystore.ErrInvalid) {
		t.Fatal("non-root server admitted", err)
	}
}

func TestClientCanceledReadConsumesReplyAndKeepsChannel(t *testing.T) {
	status := servicestatus.Snapshot{
		SMB: servicestatus.Admitted, NFS: servicestatus.Inactive, ISCSI: servicestatus.Inactive,
	}
	policyBody, err := json.Marshal(policy(1))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		action  byte
		reply   []byte
		observe func(*Client, context.Context) (bool, error)
	}{
		{"policy", policySnapshot, message(0, 1, policyBody), func(c *Client, ctx context.Context) (bool, error) {
			got, err := c.Snapshot(ctx)
			return got.Revision == 0, err
		}},
		{"runtime", runtimeStatus, message(0, 0, []byte{byte(status.SMB), byte(status.NFS), byte(status.ISCSI), 0, 0, 0}),
			func(c *Client, ctx context.Context) (bool, error) {
				got, err := c.RuntimeStatus(ctx)
				return got == (RuntimeObservation{}), err
			}},
		{"network-offer", networkOffer, message(0, 0, []byte{networkReconcile}), func(c *Client, ctx context.Context) (bool, error) {
			got, err := c.IPv4TrialOffer(ctx)
			return got == (networkpolicy.IPv4TrialOffer{}), err
		}},
		{"account-review", accountReview, message(0, 5, []byte(`{"registry_revision":"5","accounts":[]}`)),
			func(c *Client, ctx context.Context) (bool, error) {
				got, err := c.ReviewAccounts(ctx)
				return got.RegistryRevision == 0 && got.Accounts == nil, err
			}},
		{"samba-session-counts", sambaCounts, message(0, 5, []byte(`{"registry_revision":"5","accounts":[]}`)),
			func(c *Client, ctx context.Context) (bool, error) {
				got, err := c.SambaSessionCounts(ctx)
				return got.RegistryRevision == 0 && got.Accounts == nil, err
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, peer := pair(t)
			client := newClient(a)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if err := peer.SetDeadline(time.Now().Add(budget)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- func() error {
					request, err := readFrame(peer)
					if err != nil {
						return err
					}
					if len(request) != 10 || request[1] != tc.action {
						return errors.New("unexpected read on the retained channel")
					}
					// Cancellation happens after the peer receives the exact request,
					// before it sends its response.
					cancel()
					if err := writeFrame(peer, tc.reply); err != nil {
						return err
					}
					request, err = readFrame(peer)
					if err != nil {
						return err
					}
					if len(request) != 10 || request[1] != policySnapshot {
						return errors.New("next read did not use the original channel")
					}
					return writeFrame(peer, message(0, 1, policyBody))
				}()
			}()
			if empty, err := tc.observe(client, ctx); !errors.Is(err, context.Canceled) || !empty {
				t.Fatal("canceled caller received an observation or channel review", err)
			}
			if got, err := client.Snapshot(t.Context()); err != nil || got.Revision != 1 {
				t.Fatal("valid canceled read prevented the next read", got.Revision, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestClientCanceledReadWithInvalidReplyRequiresReview(t *testing.T) {
	a, peer := pair(t)
	client := newClient(a)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		if _, err := readFrame(peer); err != nil {
			done <- err
			return
		}
		cancel()
		done <- writeFrame(peer, message(0, 0, []byte{255}))
	}()
	if got, err := client.RuntimeStatus(ctx); !errors.Is(err, naspolicystore.ErrReview) || got != (RuntimeObservation{}) {
		t.Fatal("cancellation concealed the invalid reply", got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := client.Snapshot(t.Context()); !errors.Is(err, naspolicystore.ErrReview) {
		t.Fatal("invalid reply left the channel usable", err)
	}
}

func TestClientCanceledCommitRefusesReuse(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newClient(a)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { _, _ = readFrame(b); cancel(); close(done) }()
	if err := c.Commit(ctx, 1, policy(2)); !errors.Is(err, naspolicystore.ErrReview) {
		t.Fatal(err)
	}
	if _, err := c.Snapshot(context.Background()); !errors.Is(err, naspolicystore.ErrReview) {
		t.Fatal("canceled commit reused", err)
	}
	<-done
}

func TestRuntimeStatusWireSocket(t *testing.T) {
	want := servicestatus.Snapshot{SMB: servicestatus.ReviewRequired, NFS: servicestatus.Admitted, ISCSI: servicestatus.Inactive,
		Reasons: servicestatus.ReviewReasons{SMB: servicestatus.StorageUnverified}}
	for _, test := range []struct {
		name    string
		trial   updatetrial.RuntimeStatus
		media   StateMedia
		cooling servicestatus.CoolingGate
		usage   *StateMediaUsage
	}{
		{"services", 0, 0, 0, nil},
		{"trial-without-media", updatetrial.StatusPublicationInterrupted, 0, 0, nil},
		{"unrecorded-candidate", updatetrial.StatusCandidateBootUnrecorded, StateMediaReadOnly, 0, nil},
		{"expired-candidate", updatetrial.StatusCandidateConfirmationExpired, 0, 0, nil},
		{"historical-fallback", updatetrial.StatusFallbackConfirmationHistorical, StateMediaReadOnly, servicestatus.CoolingQEMUResearch, nil},
		{"media-without-trial", 0, StateMediaReadOnly, 0, nil},
		{"trial-and-media", updatetrial.StatusPublicationInterrupted, StateMediaNoFreeInodes, 0, nil},
		{"cooling-only", 0, 0, servicestatus.CoolingVerificationRequired, nil},
		{"cooling-lost", 0, StateMediaSpaceAvailable, servicestatus.CoolingAdmissionLost, nil},
		{"cooling-without-trial", 0, StateMediaReadOnly, servicestatus.CoolingVerificationRequired, nil},
		{"all-observations", updatetrial.StatusPublicationInterrupted, StateMediaNoFreeInodes, servicestatus.CoolingQEMUResearch, &StateMediaUsage{AvailableBytes: 49152}},
		{"usage-without-trial-or-cooling", 0, StateMediaSpaceAvailable, 0, &StateMediaUsage{AvailableBytes: 1 << 60, FreeInodes: 29}},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, b := net.Pipe()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			c := newClient(a)
			defer c.Close()
			services := want
			services.CoolingGate = test.cooling
			actions := channelActions{status: func() servicestatus.Snapshot { return services }}
			if test.trial != 0 {
				actions.updateTrial = func(context.Context) updatetrial.RuntimeStatus { return test.trial }
			}
			if test.media != 0 {
				actions.stateMedia = func(context.Context) (StateMedia, *StateMediaUsage) { return test.media, test.usage }
			}
			done := make(chan error, 1)
			go func() { done <- serve(ctx, b, nil, actions) }()
			expected := RuntimeObservation{Services: services, UpdateTrial: test.trial, StateMedia: test.media, StateMediaUsage: test.usage}
			if got, err := c.RuntimeStatus(ctx); err != nil || !reflect.DeepEqual(got, expected) {
				t.Fatal(got, err)
			}
			cancel()
			<-done
		})
	}
}

func TestMalformedRuntimeStatusCannotLeaveStreamUsable(t *testing.T) {
	for name, payload := range map[string][]byte{
		"wrong-size":                 {1, 2, 1},
		"unknown-state":              {1, 2, 255, 0, 0, 0},
		"unknown-reason":             {5, 2, 1, 255, 0, 0},
		"reason-on-live":             {3, 2, 1, 1, 0, 0},
		"unknown-trial-state":        {1, 2, 1, 0, 0, 0, 255},
		"zero-trial-state":           {1, 2, 1, 0, 0, 0, 0},
		"unknown-media":              {1, 2, 1, 0, 0, 0, 0, 255},
		"zero-media":                 {1, 2, 1, 0, 0, 0, 0, 0},
		"unknown-cooling":            {1, 2, 1, 0, 0, 0, 0, 0, 255},
		"zero-cooling":               {1, 2, 1, 0, 0, 0, 0, 0, 0},
		"unknown-media-with-cooling": {1, 2, 1, 0, 0, 0, 0, 255, 1},
		"usage-without-media":        append([]byte{1, 2, 1, 0, 0, 0, 0, 0, 0}, make([]byte, 16)...),
		"contradictory-usage":        append([]byte{1, 2, 1, 0, 0, 0, 0, byte(StateMediaSpaceAvailable), 0}, make([]byte, 16)...),
	} {
		t.Run(name, func(t *testing.T) {
			a, b := net.Pipe()
			c := newClient(a)
			defer c.Close()
			done := make(chan error, 1)
			go func() {
				defer b.Close()
				if _, err := readFrame(b); err != nil {
					done <- err
					return
				}
				done <- writeFrame(b, message(0, 0, payload))
			}()
			if got, err := c.RuntimeStatus(context.Background()); !errors.Is(err, naspolicystore.ErrReview) || got != (RuntimeObservation{}) {
				t.Fatal(got, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if _, err := c.Snapshot(context.Background()); !errors.Is(err, naspolicystore.ErrReview) {
				t.Fatal(err)
			}
		})
	}
}

func TestVolumeCapacityWireSocket(t *testing.T) {
	first := VolumeCapacity{VolumeID: "data-a", State: StateMediaSpaceAvailable, Usage: StateMediaUsage{AvailableBytes: 1 << 60, FreeInodes: 29}}
	first.Size = &VolumeSize{TotalBytes: 3 << 60, UsedBytes: 1 << 60}
	second := VolumeCapacity{VolumeID: "data-b", State: StateMediaNoAvailableBlocks, Usage: StateMediaUsage{FreeInodes: 42}}
	reports := [][]VolumeCapacity{nil, {first, first}, {second, first}, {first, second}, {}}
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	c := newClient(a)
	done := make(chan error, 1)
	var next int
	go func() {
		done <- serve(ctx, b, nil, channelActions{
			status: func() servicestatus.Snapshot {
				return servicestatus.Snapshot{SMB: servicestatus.Inactive, NFS: servicestatus.Inactive, ISCSI: servicestatus.Inactive}
			},
			volumes: func(context.Context) ([]VolumeCapacity, error) {
				if next == len(reports) {
					return nil, ErrVolumeCapacityReview
				}
				report := reports[next]
				next++
				return report, nil
			},
		})
	}()
	defer func() {
		cancel()
		c.Close()
		<-done
	}()
	for i, want := range reports {
		got, err := c.VolumeCapacities(ctx)
		if i < 3 {
			if got != nil || !errors.Is(err, naspolicystore.ErrBusy) {
				t.Fatal(i, got, err)
			}
		} else if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(i, got, err)
		}
	}
	if got, err := c.VolumeCapacities(ctx); got != nil || !errors.Is(err, ErrVolumeCapacityReview) {
		t.Fatal(got, err)
	}
	if status, err := c.RuntimeStatus(ctx); err != nil || status.Services.SMB != servicestatus.Inactive {
		t.Fatal(status, err)
	}
	if got, err := c.VolumeCapacities(ctx); got != nil || !errors.Is(err, ErrVolumeCapacityReview) {
		t.Fatal(got, err)
	}
}

func TestUnavailableSambaCensusKeepsManagementChannel(t *testing.T) {
	api, supervisor := pair(t)
	client := newClient(api)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, supervisor, nil, channelActions{
			status: func() servicestatus.Snapshot {
				return servicestatus.Snapshot{SMB: servicestatus.Admitted, NFS: servicestatus.Inactive, ISCSI: servicestatus.Inactive}
			},
			sessions: func(sample context.Context) (smbprovision.SessionCounts, error) {
				deadline, _ := sample.Deadline()
				if remaining := time.Until(deadline); remaining <= budget || remaining > sambaCountsBudget {
					t.Errorf("unexpected Samba census budget %s", remaining)
				}
				return smbprovision.SessionCounts{}, smbprovision.ErrObservation
			},
		})
	}()
	defer func() {
		cancel()
		client.Close()
		<-done
	}()
	if report, err := client.SambaSessionCounts(ctx); !errors.Is(err, naspolicystore.ErrBusy) || report.Accounts != nil {
		t.Fatal(report, err)
	}
	if status, err := client.RuntimeStatus(ctx); err != nil || status.Services.SMB != servicestatus.Admitted {
		t.Fatal(status, err)
	}
}

func TestSambaDisableOutcomePreservesReadAfterHTTPDisconnect(t *testing.T) {
	api, supervisor := pair(t)
	client := newClient(api)
	ctx, cancel := context.WithCancel(t.Context())
	requestCtx, disconnect := context.WithCancel(ctx)
	done := make(chan error, 1)
	calls := make(chan SambaDisableRequest, 1)
	go func() {
		done <- serve(ctx, supervisor, nil, channelActions{
			status: func() servicestatus.Snapshot {
				return servicestatus.Snapshot{SMB: servicestatus.ReviewRequired, NFS: servicestatus.Inactive, ISCSI: servicestatus.Inactive}
			},
			disableSMB: func(run context.Context, request SambaDisableRequest) error {
				disconnect()
				if run.Err() != nil {
					return naspolicystore.ErrBusy
				}
				calls <- request
				return errors.New("Samba journal requires review")
			},
		})
	}()
	defer func() {
		disconnect()
		cancel()
		client.Close()
		<-done
	}()
	want := SambaDisableRequest{RegistryRevision: 9007199254740993, JournalRevision: 13, AccountID: "writer"}
	if err := client.DisableSambaAccount(requestCtx, want); !errors.Is(err, naspolicystore.ErrReview) {
		t.Fatal(err)
	}
	select {
	case got := <-calls:
		if got != want {
			t.Fatal(got)
		}
	default:
		t.Fatal("the typed request did not reach the supervisor")
	}
	if status, err := client.RuntimeStatus(ctx); err != nil || status.Services.SMB != servicestatus.ReviewRequired {
		t.Fatal(status, err)
	}
}
