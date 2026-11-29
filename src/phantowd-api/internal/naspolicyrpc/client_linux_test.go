//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package naspolicyrpc

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
)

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

func TestClientRejectsNonRootPeerBeforeIO(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("non-root peer control runs in the pinned UID1000 host lane")
	}
	a, _ := pair(t)
	if _, err := NewClient(a); !errors.Is(err, naspolicystore.ErrInvalid) {
		t.Fatal("non-root server admitted", err)
	}
}

func TestClientCanceledExchangeRefusesReuse(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newClient(a)
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { _, _ = readFrame(b); cancel(); close(done) }()
	if _, err := c.Snapshot(ctx); !errors.Is(err, naspolicystore.ErrReview) {
		t.Fatal(err)
	}
	if _, err := c.Snapshot(context.Background()); !errors.Is(err, naspolicystore.ErrReview) {
		t.Fatal("canceled exchange reused", err)
	}
	<-done
}

func TestRuntimeStatusWireSocket(t *testing.T) {
	a, b := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := newClient(a)
	defer c.Close()
	want := servicestatus.Snapshot{SMB: servicestatus.ReviewRequired, NFS: servicestatus.Admitted, ISCSI: servicestatus.Inactive}
	done := make(chan error, 1)
	go func() { done <- serve(ctx, b, nil, func() servicestatus.Snapshot { return want }) }()
	if got, err := c.RuntimeStatus(ctx); err != nil || got != want {
		t.Fatal(got, err)
	}
	cancel()
	<-done
}

func TestMalformedRuntimeStatusCannotLeaveStreamUsable(t *testing.T) {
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
		done <- writeFrame(b, message(0, 0, []byte{1, 2, 255}))
	}()
	if got, err := c.RuntimeStatus(context.Background()); !errors.Is(err, naspolicystore.ErrReview) || got.Valid() {
		t.Fatal(got, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := c.Snapshot(context.Background()); !errors.Is(err, naspolicystore.ErrReview) {
		t.Fatal(err)
	}
}
