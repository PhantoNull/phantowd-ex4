// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestFixtureSambaReviewCompletionUsesBoundedReserve(t *testing.T) {
	conn, other := net.Pipe()
	defer conn.Close()
	defer other.Close()
	deadline := time.Now().Add(time.Minute)
	parent, stop := context.WithDeadline(context.Background(), deadline)
	defer stop()
	finish, cancel, err := fixtureSambaReviewCompletionContext(parent, conn)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	got, ok := finish.Deadline()
	if !ok || !got.Equal(deadline.Add(fixtureSambaReviewReserve)) {
		t.Fatalf("completion deadline = %v, bounded = %v", got, ok)
	}
	stop()
	if err := finish.Err(); err != nil {
		t.Fatalf("completion lost the reserved interval: %v", err)
	}
}

func TestFixtureSambaReviewCompletionRefusesExpiredOrUnboundedParent(t *testing.T) {
	conn, other := net.Pipe()
	defer conn.Close()
	defer other.Close()
	parent, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if _, _, err := fixtureSambaReviewCompletionContext(parent, conn); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired fixture returned %v", err)
	}
	if _, _, err := fixtureSambaReviewCompletionContext(context.Background(), conn); err == nil {
		t.Fatal("an unbounded fixture received a completion context")
	}
}
