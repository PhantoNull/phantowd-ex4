// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

func TestRC0SambaLogoffRequiresAnExactAccountFrame(t *testing.T) {
	frame := func(revision uint64, id string) []byte {
		payload := binary.BigEndian.AppendUint64(nil, revision)
		return append(append(payload, byte(len(id))), id...)
	}
	for _, trial := range []struct {
		label   string
		payload []byte
		reply   string
	}{
		{"valid", frame(7, "writer"), "L"},
		{"trailing data", append(frame(7, "writer"), '\n'), ""},
		{"invalid ID", frame(7, "/writer"), "B"},
		{"missing revision", frame(0, "writer"), "B"},
		{"truncated account", frame(7, "writer")[:13], ""},
	} {
		t.Run(trial.label, func(t *testing.T) {
			address := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "control"), Net: "unix"}
			listener, err := net.ListenUnix("unix", address)
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			client, err := net.DialUnix("unix", nil, address)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := listener.AcceptUnix()
			if err != nil {
				t.Fatal(err)
			}
			if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := server.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			received := make(chan struct {
				revision uint64
				id       string
			}, 1)
			control := &rc0BootStopAuthority{logoffSamba: func(_ context.Context, revision uint64, id string) error {
				received <- struct {
					revision uint64
					id       string
				}{revision, id}
				return nil
			}}
			control.ready.Store(true)
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer server.Close()
				receiveRC0SambaLogoff(t.Context(), server, control)
			}()
			if _, err := client.Write(trial.payload); err != nil {
				t.Fatal(err)
			}
			if err := client.CloseWrite(); err != nil {
				t.Fatal(err)
			}
			reply, err := io.ReadAll(client)
			if err != nil || string(reply) != trial.reply {
				t.Fatalf("unexpected reply %q: %v", reply, err)
			}
			<-done
			if trial.reply == "L" {
				select {
				case request := <-received:
					if request.revision != 7 || request.id != "writer" {
						t.Fatal(request)
					}
				default:
					t.Fatal("account logoff was not dispatched")
				}
			} else if len(received) != 0 {
				t.Fatal("invalid request reached the account authority")
			}
		})
	}
}

func TestRegisteredSambaAccountAdmissionWaitsForOwner(t *testing.T) {
	var service registeredSamba
	service.mu.Lock()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	released := make(chan struct{})
	timer := time.AfterFunc(75*time.Millisecond, func() {
		close(released)
		service.mu.Unlock()
	})
	defer timer.Stop()
	if !service.lockAccountOperation(ctx) {
		t.Fatal("account operation refused during a short owner sample")
	}
	defer service.mu.Unlock()
	select {
	case <-released:
	default:
		t.Fatal("admission acquired a lock that was still held")
	}
	cancel()
	if service.lockAccountOperation(ctx) {
		t.Fatal("canceled operation acquired the busy owner")
	}
}
