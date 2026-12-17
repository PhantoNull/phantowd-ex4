// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAwaitFixtureSambaDiagnosticRetriesReadTimeout(t *testing.T) {
	calls := 0
	err := awaitFixtureSambaDiagnostic(context.Background(), time.Second, func(context.Context) error {
		calls++
		if calls == 1 {
			return context.DeadlineExceeded
		}
		return nil
	})
	if err != nil || calls != 2 {
		t.Fatalf("census returned %v after %d requests, want a successful retry", err, calls)
	}
}

func TestAwaitFixtureSambaSessionCountsRequiresControlConfirmation(t *testing.T) {
	const matching = `{"schema_version":1,"scope":"recorded-samba-sessions","registry_revision":"5","accounts":[{"id":"fixture-writer","recorded_sessions":2},{"id":"fixture-peer","recorded_sessions":1}]`
	for _, test := range []struct {
		name        string
		responses   []string
		wantFailure string
		cancelWait  bool
	}{
		{"control recovers", []string{matching + "}", matching + `,"control_verified":true}`}, "", false},
		{"control absent at cancellation", []string{matching + "}"}, "confirmation from the control probe", true},
		{"wrong count with no control", []string{strings.Replace(matching, `"recorded_sessions":2`, `"recorded_sessions":3`, 1) + "}"}, "census differs", false},
		{"explicit false is outside the response contract", []string{matching + `,"control_verified":false}`}, "census differs", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			requests := 0
			client := &http.Client{Transport: statusTransport(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodGet || request.URL.String() != origin+"/api/v1/nas-services/samba-session-counts" {
					t.Fatalf("unexpected census request: %v", request)
				}
				pair := requests / 2
				if pair >= len(test.responses) {
					t.Fatal("unexpected retry")
				}
				requests++
				if requests%2 == 1 {
					return &http.Response{StatusCode: http.StatusUnauthorized, Body: http.NoBody}, nil
				}
				if test.cancelWait {
					cancel()
				}
				body := io.NopCloser(strings.NewReader(test.responses[pair]))
				return &http.Response{StatusCode: http.StatusOK, Body: body}, nil
			})}
			err := awaitFixtureSambaSessionCounts(ctx, client, 2, 1)
			if test.wantFailure == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), test.wantFailure) {
				t.Fatalf("census returned %v, want %q", err, test.wantFailure)
			}
			if test.cancelWait && !errors.Is(err, context.Canceled) {
				t.Fatalf("census returned %v, want cancellation", err)
			}
			if requests != 2*len(test.responses) {
				t.Fatalf("got %d requests, want %d", requests, 2*len(test.responses))
			}
		})
	}
}
