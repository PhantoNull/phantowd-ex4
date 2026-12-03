//go:build qemu

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestQEMUShareConfig(t *testing.T) {
	if err := exerciseQEMUShareConfig(); err != nil {
		t.Fatal(err)
	}
}

func TestQEMUDashboardAssetsMatchSelfTest(t *testing.T) {
	server := httptest.NewServer(newHandler(nil, nil, nil))
	defer server.Close()
	if err := checkQEMUDashboardAssets(server.Client(), server.URL); err != nil {
		t.Fatal(err)
	}
}

func TestQEMUDashboardRejectsChangedAssetBody(t *testing.T) {
	path := "/assets/app.js"
	assetPath, contentType := dashboardAsset(path)
	original, err := dashboardFiles.ReadFile(assetPath)
	if err != nil || len(original) < 2 {
		t.Fatalf("could not read test asset: %v", err)
	}
	modified := bytes.Clone(original)
	modified[len(modified)-1] ^= 1
	for _, test := range []struct {
		name string
		body []byte
	}{
		{"extra byte", append(bytes.Clone(original), ' ')},
		{"truncated", original[:len(original)-1]},
		{"same length", modified},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := newHandler(nil, nil, nil)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path {
					handler.ServeHTTP(w, r)
					return
				}
				w.Header().Set("Content-Type", contentType)
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write(test.body)
			}))
			defer server.Close()
			if err := checkQEMUDashboardAssets(server.Client(), server.URL); err == nil ||
				!strings.Contains(err.Error(), "dashboard response differs from packaged asset "+path) {
				t.Fatalf("unexpected result for modified asset: %v", err)
			}
		})
	}
}

func TestQEMUAPIReadinessWaitsWithoutMutatingBeforeReady(t *testing.T) {
	var healthRequests atomic.Int32
	var otherRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" || r.Method != http.MethodGet {
			otherRequests.Add(1)
			http.NotFound(w, r)
			return
		}
		if healthRequests.Add(1) < 3 {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"status":"ok","scope":"process_only"}`)
	}))
	defer server.Close()

	client := &http.Client{Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if err := waitQEMUAPIReady(client, server.URL); err != nil {
		t.Fatalf("readiness wait failed: %v", err)
	}
	if got := healthRequests.Load(); got != 3 {
		t.Fatalf("expected three read-only readiness probes, got %d", got)
	}
	if got := otherRequests.Load(); got != 0 {
		t.Fatalf("readiness probe reached a non-health endpoint %d times", got)
	}
}
