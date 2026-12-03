// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkinventory"
)

func networkObservationRequest(cookie *http.Cookie) *http.Request {
	r := loopbackRequest(http.MethodGet, networkObservationPath, nil)
	if cookie != nil {
		r.AddCookie(cookie)
	}
	return r
}

func TestNetworkObservationAdmissionAndRedaction(t *testing.T) {
	auth, cookie := newTestAuth(t)
	calls := 0
	counts := networkinventory.Summary{Interfaces: 2, Addresses: 3, Routes: 4, UnresolvedRoutes: 1, Rules: 3}
	var readErr error
	h := newNetworkObservationHandler(auth, func(ctx context.Context) (networkinventory.Summary, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok {
			t.Error("collector did not receive a deadline")
		}
		return counts, readErr
	})
	for _, tc := range []struct {
		edit func(*http.Request)
		want int
	}{
		{func(r *http.Request) { r.Header.Del("Cookie") }, http.StatusUnauthorized},
		{func(r *http.Request) { r.Method = http.MethodPost }, http.StatusMethodNotAllowed},
		{func(r *http.Request) { r.URL.ForceQuery = true }, http.StatusBadRequest},
		{func(r *http.Request) { r.ContentLength = 1 }, http.StatusBadRequest},
		{func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") }, http.StatusForbidden},
	} {
		r := networkObservationRequest(cookie)
		tc.edit(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || calls != 0 {
			t.Fatal(w.Code, w.Body.String(), calls)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, networkObservationRequest(cookie))
	want := `{"schema_version":1,"scope":"local-kernel-network","counts":{"interfaces":2,"addresses":3,"routes":4,"unresolved_routes":1,"rules":3,"unresolved_rules":0,"next_hop_objects":0,"unresolved_next_hop_objects":0}}`
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want || calls != 1 {
		t.Fatal(w.Code, w.Body.String(), calls)
	}
	readErr = errors.New("private interface name and address")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, networkObservationRequest(cookie))
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != `{"error":"network_observation_unavailable"}` {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestNetworkObservationOnlyRunsOneCollector(t *testing.T) {
	auth, cookie := newTestAuth(t)
	entered := make(chan struct{})
	r := networkObservationRequest(cookie)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	h := newNetworkObservationHandler(auth, func(ctx context.Context) (networkinventory.Summary, error) {
		close(entered)
		<-ctx.Done()
		return networkinventory.Summary{Interfaces: 1}, nil
	})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r.WithContext(ctx))
		done <- w
	}()
	select {
	case <-entered:
	case first := <-done:
		t.Fatal("collector was never invoked", first.Code, first.Body.String())
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, networkObservationRequest(cookie))
	if w.Code != http.StatusServiceUnavailable || strings.TrimSpace(w.Body.String()) != `{"error":"network_observation_busy"}` {
		t.Fatal(w.Code, w.Body.String())
	}
	cancel()
	first := <-done
	if first.Code != http.StatusServiceUnavailable || strings.Contains(first.Body.String(), "interfaces") {
		t.Fatal(first.Code, first.Body.String())
	}
}

func TestNetworkObservationNormalRoute(t *testing.T) {
	auth, cookie := newTestAuth(t)
	router := newHandler(nil, nil, auth)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, networkObservationRequest(nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	router.ServeHTTP(w, networkObservationRequest(cookie))
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("observation cache was not disabled")
	}
	if w.Code == http.StatusServiceUnavailable && strings.TrimSpace(w.Body.String()) == `{"error":"network_observation_unavailable"}` {
		t.Skip("current platform or kernel network observation is unavailable")
	}
	var response networkObservationResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil ||
		response.SchemaVersion != 1 || response.Scope != "local-kernel-network" || response.Counts.Interfaces < 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"lo"`) || strings.Contains(w.Body.String(), "127.0.0.1") {
		t.Fatal("the normal route returned interface names or addresses")
	}
}
