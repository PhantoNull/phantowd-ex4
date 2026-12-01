// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAwaitFixtureRuntimeStatusRequiresOneCompleteSnapshot(t *testing.T) {
	const admitted = `{"smb":"admitted","nfs":"admitted","iscsi":"admitted"}`
	want := map[string]string{"smb": "admitted", "nfs": "admitted", "iscsi": "admitted"}
	for _, tc := range []struct {
		name   string
		states []string
		want   string
	}{
		{"settles", []string{
			`{"smb":"admitted","nfs":"transitioning","iscsi":"admitted"}`,
			`{"smb":"transitioning","nfs":"admitted","iscsi":"admitted"}`,
			admitted,
		}, ""},
		{"review during transition", []string{`{"smb":"review_required","nfs":"transitioning","iscsi":"admitted"}`}, `smb="review_required"`},
		{"inactive during transition", []string{`{"smb":"inactive","nfs":"transitioning","iscsi":"admitted"}`}, `smb="inactive"`},
		{"missing service", []string{`{"smb":"admitted","nfs":"transitioning"}`}, `iscsi=""`},
		{"unexpected service", []string{`{"smb":"admitted","nfs":"transitioning","iscsi":"admitted","other":"inactive"}`}, "status differs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: statusTransport(func(request *http.Request) (*http.Response, error) {
				if calls >= len(tc.states) {
					t.Fatal("unexpected attempt to read runtime status again")
				}
				response := fixtureRuntimeResponse(t, request, tc.states[calls])
				calls++
				return response, nil
			})}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := awaitFixtureRuntimeStatus(ctx, client, want, nil)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if calls != len(tc.states) {
				t.Fatalf("made %d status requests, want %d", calls, len(tc.states))
			}
		})
	}
}

func TestAwaitFixtureRuntimeStatusHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := &http.Client{Transport: statusTransport(func(request *http.Request) (*http.Response, error) {
		cancel()
		return fixtureRuntimeResponse(t, request, `{"smb":"admitted","nfs":"transitioning","iscsi":"admitted"}`), nil
	})}
	want := map[string]string{"smb": "admitted", "nfs": "admitted", "iscsi": "admitted"}
	if err := awaitFixtureRuntimeStatus(ctx, client, want, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("runtime status wait returned %v after cancellation", err)
	}
}

func TestReadFixtureSystemObservationValidatesMemory(t *testing.T) {
	for _, tc := range []struct {
		name, memory string
		valid        bool
	}{
		{"available", `{"total_bytes":4096,"available_bytes":1024}`, true},
		{"zero available", `{"total_bytes":4096,"available_bytes":0}`, true},
		{"missing available", `{"total_bytes":4096}`, false},
		{"available exceeds total", `{"total_bytes":4096,"available_bytes":4097}`, false},
		{"missing total", `{"available_bytes":0}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &http.Client{Transport: statusTransport(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodGet || request.URL.String() != origin+"/api/v1/system" {
					t.Fatalf("unexpected system observation request: %v", request)
				}
				body := `{"schema_version":1,"effective_uid":1000,"memory":` + tc.memory + `}`
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Cache-Control": {"no-store"}},
					Body:       io.NopCloser(strings.NewReader(body)),
				}, nil
			})}
			if _, err := readFixtureSystemObservation(context.Background(), client); (err == nil) != tc.valid {
				t.Fatalf("unexpected memory validation result: %v", err)
			}
		})
	}
}

type statusTransport func(*http.Request) (*http.Response, error)

func (transport statusTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	return transport(request)
}

func fixtureRuntimeResponse(t *testing.T, request *http.Request, states string) *http.Response {
	t.Helper()
	if request.Method != http.MethodGet || request.URL.String() != origin+"/api/v1/nas-services/runtime-status" {
		t.Fatalf("unexpected runtime status request: %v", request)
	}
	body := fmt.Sprintf(`{"schema_version":1,"scope":"supervisor-lifecycle","services":%s}`, states)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}
}
