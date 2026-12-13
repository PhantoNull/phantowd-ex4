// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/servicestatus"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/updatetrial"
)

type runtimeStatusTestAuthority struct {
	nasStateAuthority
	read func() (naspolicyrpc.RuntimeObservation, error)
}

func (s runtimeStatusTestAuthority) RuntimeStatus(context.Context) (naspolicyrpc.RuntimeObservation, error) {
	return s.read()
}

type volumeCapacityTestAuthority struct {
	nasStateAuthority
	read func() ([]naspolicyrpc.VolumeCapacity, error)
}

func (s volumeCapacityTestAuthority) VolumeCapacities(context.Context) ([]naspolicyrpc.VolumeCapacity, error) {
	return s.read()
}

type accountReviewTestAuthority struct {
	nasStateAuthority
	read func() (identityowner.AccountsReview, error)
}

func (s accountReviewTestAuthority) ReviewAccounts(context.Context) (identityowner.AccountsReview, error) {
	return s.read()
}

func TestNASAccountReviewAuthAndRedaction(t *testing.T) {
	auth, cookie := newTestAuth(t)
	calls := 0
	view := identityowner.AccountsReview{
		RegistryRevision: 9007199254740993,
		Accounts: []identityowner.AccountReview{{ID: "writer", Name: "localwriter", DesiredState: "disabled",
			NativeStatus: "confirmed", SambaStatus: "review-required", SambaRevision: 8}},
	}
	state := accountReviewTestAuthority{read: func() (identityowner.AccountsReview, error) {
		calls++
		return view, nil
	}}
	router := newHandlerWithNASPolicy(nil, nil, nil, nil, auth, nil, nil, nil, newNASStateHandler(auth, state))
	read := func(change func(*http.Request)) *httptest.ResponseRecorder {
		r := shareReadRequest(cookie)
		r.URL.Path = nasAccountReviewPath
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		change func(*http.Request)
		want   int
	}{
		{func(r *http.Request) { r.Header.Del("Cookie") }, 401},
		{func(r *http.Request) { r.Method = http.MethodPut }, 405},
		{func(r *http.Request) { r.URL.RawQuery = "id=writer" }, 400},
		{func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") }, 403},
	} {
		if w := read(tc.change); w.Code != tc.want || calls != 0 {
			t.Fatal(w.Code, w.Body.String(), calls)
		}
	}
	w := read(nil)
	want := `{"schema_version":1,"scope":"stored-account-journals","registry_revision":"9007199254740993","accounts":[{"id":"writer","name":"localwriter","desired_state":"disabled","native_status":"confirmed","samba_status":"review-required","samba_revision":"8"}]}`
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || strings.TrimSpace(w.Body.String()) != want || calls != 1 {
		t.Fatal(w.Code, w.Header(), w.Body.String(), calls)
	}
	view.Accounts[0].SambaRevision = 0
	if w := read(nil); w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"error":"account_review_unavailable"}` {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestNASVolumeCapacityAuthAndRedaction(t *testing.T) {
	auth, cookie := newTestAuth(t)
	calls := 0
	report := []naspolicyrpc.VolumeCapacity{{
		VolumeID: "data-a", State: naspolicyrpc.StateMediaSpaceAvailable,
		Usage: naspolicyrpc.StateMediaUsage{AvailableBytes: 1 << 60, FreeInodes: 29},
		Size:  &naspolicyrpc.VolumeSize{TotalBytes: 3 << 60, UsedBytes: 1 << 60},
	}}
	var capacityErr error
	state := volumeCapacityTestAuthority{read: func() ([]naspolicyrpc.VolumeCapacity, error) {
		calls++
		return report, capacityErr
	}}
	h := newHandlerWithNASPolicy(nil, nil, nil, nil, auth, nil, nil, nil, newNASStateHandler(auth, state))
	read := func(change func(*http.Request)) *httptest.ResponseRecorder {
		r := shareReadRequest(cookie)
		r.URL.Path = nasVolumeCapacityPath
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		change func(*http.Request)
		want   int
	}{
		{func(r *http.Request) { r.Header.Del("Cookie") }, 401},
		{func(r *http.Request) { r.Method = http.MethodPost }, 405},
		{func(r *http.Request) { r.URL.RawQuery = "device=anything" }, 400},
		{func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") }, 403},
	} {
		if w := read(tc.change); w.Code != tc.want || calls != 0 {
			t.Fatal(w.Code, w.Body.String(), calls)
		}
	}
	w := read(nil)
	var actual map[string]any
	want := map[string]any{"schema_version": float64(1), "scope": "admitted-data-volumes",
		"volumes": []any{map[string]any{"volume_id": "data-a", "state": "space_available",
			"available_bytes": "1152921504606846976", "free_inodes": "29",
			"total_bytes": "3458764513820540928", "used_bytes": "1152921504606846976"}}}
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &actual) != nil || !reflect.DeepEqual(actual, want) {
		t.Fatal(w.Code, w.Body.String())
	}
	report[0].Size.UsedBytes = report[0].Size.TotalBytes
	if w := read(nil); w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"error":"volume_capacity_unavailable"}` {
		t.Fatal(w.Code, w.Body.String())
	}
	report = nil
	if w := read(nil); w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"error":"volume_capacity_unavailable"}` {
		t.Fatal(w.Code, w.Body.String())
	}
	capacityErr = naspolicyrpc.ErrVolumeCapacityReview
	if w := read(nil); w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"error":"volume_capacity_review_required"}` {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestNASRuntimeStatusAuthAndRedaction(t *testing.T) {
	auth, cookie := newTestAuth(t)
	calls := 0
	observation := servicestatus.Snapshot{SMB: servicestatus.ReviewRequired, NFS: servicestatus.Admitted, ISCSI: servicestatus.Inactive}
	trial := updatetrial.StatusPublicationInterrupted
	var media naspolicyrpc.StateMedia
	var usage *naspolicyrpc.StateMediaUsage
	var readErr error
	state := runtimeStatusTestAuthority{read: func() (naspolicyrpc.RuntimeObservation, error) {
		calls++
		return naspolicyrpc.RuntimeObservation{Services: observation, UpdateTrial: trial, StateMedia: media, StateMediaUsage: usage}, readErr
	}}
	h := newHandlerWithNASPolicy(nil, nil, nil, nil, auth, nil, nil, nil, newNASStateHandler(auth, state))
	for _, tc := range []struct {
		change func(*http.Request)
		want   int
	}{
		{func(r *http.Request) { r.Header.Del("Cookie") }, 401},
		{func(r *http.Request) { r.Method = http.MethodPost }, 405},
		{func(r *http.Request) { r.URL.RawQuery = "device=anything" }, 400},
		{func(r *http.Request) { r.Header.Set("Origin", "https://other.invalid") }, 403},
	} {
		r := shareReadRequest(cookie)
		r.URL.Path = nasRuntimeStatusPath
		tc.change(r)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || calls != 0 || strings.Contains(w.Body.String(), "review_required") {
			t.Fatal(w.Code, w.Body.String(), calls)
		}
	}
	read := func() *httptest.ResponseRecorder {
		r := shareReadRequest(cookie)
		r.URL.Path = nasRuntimeStatusPath
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	w := read()
	var actual map[string]any
	want := map[string]any{"schema_version": float64(1), "scope": "supervisor-lifecycle",
		"services":     map[string]any{"smb": "review_required", "nfs": "admitted", "iscsi": "inactive"},
		"update_trial": "publication_interrupted"}
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &actual) != nil || !reflect.DeepEqual(actual, want) {
		t.Fatal(w.Code, w.Body.String())
	}
	trial = updatetrial.StatusUnavailable
	media = naspolicyrpc.StateMediaNoAvailableBlocks
	usage = &naspolicyrpc.StateMediaUsage{FreeInodes: 42}
	observation.Reasons.SMB = servicestatus.StorageUnverified
	w = read()
	want["review_reasons"] = map[string]any{"smb": "storage_unverified"}
	want["update_trial"] = "unavailable"
	want["state_media"] = "no_available_blocks"
	want["state_media_usage"] = map[string]any{"available_bytes": "0", "free_inodes": "42"}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &actual) != nil || !reflect.DeepEqual(actual, want) {
		t.Fatal(w.Code, w.Body.String())
	}
	observation = servicestatus.Snapshot{SMB: servicestatus.Inactive, NFS: servicestatus.Inactive,
		ISCSI: servicestatus.Inactive, CoolingGate: servicestatus.CoolingVerificationRequired}
	w = read()
	var idle map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &idle) != nil ||
		idle["cooling_gate"] != "verification_required" ||
		!reflect.DeepEqual(idle["services"], map[string]any{"smb": "inactive", "nfs": "inactive", "iscsi": "inactive"}) {
		t.Fatal(w.Code, w.Body.String())
	}
	observation.CoolingGate = servicestatus.CoolingAdmissionLost
	w = read()
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &idle) != nil || idle["cooling_gate"] != "admission_lost" {
		t.Fatal(w.Code, w.Body.String())
	}
	observation.Reasons.NFS = servicestatus.StorageUnverified
	w = read()
	if w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"error":"service_status_unavailable"}` {
		t.Fatal(w.Code, w.Body.String())
	}
	observation.Reasons = servicestatus.ReviewReasons{}
	readErr = errors.New("private mount path and credentials omitted")
	w = read()
	if w.Code != 503 || strings.TrimSpace(w.Body.String()) != `{"error":"service_status_unavailable"}` {
		t.Fatal(w.Code, w.Body.String())
	}
}
