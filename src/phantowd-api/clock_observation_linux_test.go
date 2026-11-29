// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestQueryClockSynchronization(t *testing.T) {
	for _, tc := range []struct {
		name   string
		state  int
		status int32
		err    error
		want   clockSynchronizationStatus
	}{
		{"synchronized", unix.TIME_OK, 0, nil, clockSynchronized},
		{"unsynchronized", unix.TIME_ERROR, 0, nil, clockUnsynchronized},
		{"unsynchronized flag", unix.TIME_OK, unix.STA_UNSYNC, nil, clockUnsynchronized},
		{"clock error flag", unix.TIME_INS, unix.STA_CLOCKERR, nil, clockUnsynchronized},
		{"leap insert", unix.TIME_INS, 0, nil, clockLeapAdjustment},
		{"leap delete", unix.TIME_DEL, 0, nil, clockLeapAdjustment},
		{"leap in progress", unix.TIME_OOP, 0, nil, clockLeapAdjustment},
		{"leap completed", unix.TIME_WAIT, 0, nil, clockLeapAdjustment},
		{"future state", 37, 0, nil, clockUnavailable},
		{"syscall refused", -1, 0, unix.EPERM, clockUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := queryClockSynchronization(func(timing *unix.Timex) (int, error) {
				if *timing != (unix.Timex{}) {
					t.Fatal("clock probe is not a zero-mode observation")
				}
				timing.Status = tc.status
				return tc.state, tc.err
			})
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestLiveSystemClockRoute(t *testing.T) {
	auth, cookie := newTestAuth(t)
	handler := newHandler(collectLiveSystem, nil, auth)
	request := loopbackRequest(http.MethodGet, "/api/v1/system", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated clock observation: %d", response.Code)
	}
	request = loopbackRequest(http.MethodGet, "/api/v1/system", nil)
	request.AddCookie(cookie)
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	var snapshot systemSnapshot
	if err := json.Unmarshal(response.Body.Bytes(), &snapshot); err != nil ||
		response.Code != http.StatusOK || snapshot.EffectiveUID != os.Geteuid() ||
		response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected system response: %d, %v", response.Code, err)
	}
	switch snapshot.ClockSynchronization {
	case clockSynchronized, clockUnsynchronized, clockLeapAdjustment:
	case clockUnavailable:
		if os.Getenv("PHANTOWD_EXPECT_KERNEL_CLOCK") == "1" {
			t.Fatal("expected an available kernel clock query in the fixture")
		}
	default:
		t.Fatalf("unknown clock synchronization: %q", snapshot.ClockSynchronization)
	}
	t.Logf("clock synchronization=%s effective_uid=%d", snapshot.ClockSynchronization, snapshot.EffectiveUID)
}
