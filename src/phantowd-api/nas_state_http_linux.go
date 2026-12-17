//go:build linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/fileservice"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/identityowner"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicy"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/smbprovision"
)

type nasStateResponse struct {
	SchemaVersion       int               `json:"schema_version"`
	Scope               string            `json:"scope"`
	Revision            uint64            `json:"revision"`
	Configuration       *naspolicy.Config `json:"configuration,omitempty"`
	BackingCapacities   map[string]string `json:"backing_capacities,omitempty"`
	Saved               bool              `json:"saved"`
	Applied             bool              `json:"applied"`
	ActivationAvailable bool              `json:"activation_available"`
}

// The handler borrows the configured policy and optional supervisor status
// authority. Service lifecycle and channel ownership stay with the caller.
type nasStateAuthority interface {
	Snapshot(context.Context) (naspolicy.Config, error)
	Commit(context.Context, uint64, naspolicy.Config) error
}

type nasRuntimeStatusAuthority interface {
	RuntimeStatus(context.Context) (naspolicyrpc.RuntimeObservation, error)
}

type nasVolumeCapacityAuthority interface {
	VolumeCapacities(context.Context) ([]naspolicyrpc.VolumeCapacity, error)
}

type nasAccountReviewAuthority interface {
	ReviewAccounts(context.Context) (identityowner.AccountsReview, error)
}

type nasSambaCountsAuthority interface {
	SambaSessionCounts(context.Context) (smbprovision.SessionCounts, error)
}

func newNASStateHandler(auth *authController, state nasStateAuthority) http.HandlerFunc {
	status, _ := state.(nasRuntimeStatusAuthority)
	capacity, _ := state.(nasVolumeCapacityAuthority)
	accounts, _ := state.(nasAccountReviewAuthority)
	sessions, _ := state.(nasSambaCountsAuthority)
	disable, _ := state.(nasSambaDisableAuthority)
	active := make(chan struct{}, 1)
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		summary := r.URL.Path == nasSummaryPath
		runtimeStatus := r.URL.Path == nasRuntimeStatusPath
		volumeCapacity := r.URL.Path == nasVolumeCapacityPath
		accountReview := r.URL.Path == nasAccountReviewPath
		sambaCounts := r.URL.Path == nasSambaCountsPath
		sambaDisable := r.URL.Path == nasSambaDisablePath
		backup := r.URL.Path == nasBackupPath
		nasRestore := r.URL.Path == nasRestorePreviewPath
		restore := r.URL.Path == serviceRestorePreviewPath
		fileServices := r.URL.Path == serviceStatePath || r.URL.Path == serviceBackupPath || restore
		readOnly := summary || runtimeStatus || volumeCapacity || accountReview || sambaCounts || backup || r.URL.Path == serviceBackupPath
		if r.URL.Path != nasStatePath && !readOnly && !fileServices && !nasRestore && !sambaDisable {
			writeJSON(w, 404, map[string]string{"error": "not_found"})
			return
		}
		allow, methodOK := "GET, PUT", r.Method == http.MethodGet || r.Method == http.MethodPut
		if readOnly {
			allow, methodOK = "GET", r.Method == http.MethodGet
		}
		if restore || nasRestore || sambaDisable {
			allow, methodOK = "POST", r.Method == http.MethodPost
		}
		if !methodOK {
			w.Header().Set("Allow", allow)
			writeJSON(w, 405, map[string]string{"error": "method_not_allowed"})
			return
		}
		if auth == nil || !auth.authorize(r) {
			writeJSON(w, 401, map[string]string{"error": "authentication_required"})
			return
		}
		check := r
		if r.Method == http.MethodGet && len(r.Header.Values("Origin")) == 0 {
			check = r.Clone(r.Context())
			check.Header.Set("Origin", auth.allowedOrigin)
		}
		if !validOrigin(check, auth.allowedOrigin) {
			writeJSON(w, 403, map[string]string{"error": "origin_not_allowed"})
			return
		}
		if r.Method != http.MethodGet && (len(r.Header.Values("X-PhantoWD-CSRF")) != 1 || !auth.validateCSRF(r)) {
			writeJSON(w, 403, map[string]string{"error": "csrf_validation_failed"})
			return
		}
		if r.Method == http.MethodGet {
			if !readRequestHasNoInput(w, r) {
				return
			}
		} else {
			limit := int64(naspolicy.MaxInputBytes)
			if sambaDisable {
				limit = maxSambaDisableBytes
			}
			if fileServices {
				limit = fileservice.MaxConfigBytes
			}
			if restore {
				limit = fileservice.MaxBackupBytes
			}
			if nasRestore {
				limit = naspolicy.MaxBackupBytes
			}
			if !validServiceStateWriteLimit(w, r, limit) {
				return
			}
		}
		if state == nil {
			writeJSON(w, 503, map[string]string{"error": "nas_configuration_not_configured"})
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			w.Header().Set("Retry-After", "1")
			writeJSON(w, 503, map[string]string{"error": "nas_configuration_busy"})
			return
		}
		if runtimeStatus {
			serveNASRuntimeStatus(w, r, auth, status)
			return
		}
		if volumeCapacity {
			serveNASVolumeCapacity(w, r, auth, capacity)
			return
		}
		if accountReview {
			serveNASAccountReview(w, r, auth, accounts)
			return
		}
		if sambaCounts {
			serveNASSambaCounts(w, r, auth, sessions)
			return
		}
		if sambaDisable {
			serveNASSambaDisable(w, r, auth, disable)
			return
		}
		if nasRestore {
			serveNASRestorePreview(w, r, auth, state)
			return
		}
		if fileServices {
			serveNASFileServices(w, r, auth, state)
			return
		}
		reply := nasStateResponse{SchemaVersion: 1, Scope: "stored-desired-nas-policy-only"}
		if r.Method == http.MethodGet {
			c, err := state.Snapshot(r.Context())
			if err != nil {
				nasStateError(w, err)
				return
			}
			if !auth.authorize(r) {
				writeJSON(w, 401, map[string]string{"error": "authentication_required"})
				return
			}
			if readOnly && c.Validate() != nil {
				nasStateError(w, naspolicystore.ErrInvalid)
				return
			}
			if backup {
				w.Header().Set("Content-Disposition", `attachment; filename="phantowd-nas-services.json"`)
				writeJSON(w, 200, map[string]any{"format": nasBackupFormat, "schema_version": 1, "configuration": c})
				return
			}
			if summary {
				luns := 0
				for _, target := range c.ISCSI.Targets {
					luns += len(target.LUNs)
				}
				writeJSON(w, 200, map[string]any{"schema_version": 1, "scope": "stored-desired-nas-policy-summary-only", "revision": c.Revision,
					"volumes": len(c.FileServices.Shares.Volumes), "users": len(c.FileServices.Shares.Users),
					"smb_shares": len(c.FileServices.Shares.Shares), "nfs_exports": len(c.FileServices.NFS.Exports),
					"iscsi_targets": len(c.ISCSI.Targets), "iscsi_backings": len(c.ISCSI.Backings), "iscsi_luns": luns,
					"applied": false, "activation_available": false})
				return
			}
			reply.Revision, reply.Configuration = c.Revision, &c
			reply.BackingCapacities = nasBackingCapacities(c)
		} else {
			data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, naspolicy.MaxInputBytes))
			if err != nil {
				status := http.StatusBadRequest
				var large *http.MaxBytesError
				if errors.As(err, &large) {
					status = http.StatusRequestEntityTooLarge
				}
				writeJSON(w, status, map[string]string{"error": "invalid_nas_configuration_request"})
				return
			}
			c, err := naspolicy.Decode(bytes.NewReader(data))
			if err != nil {
				writeJSON(w, 422, map[string]string{"error": "invalid_nas_configuration"})
				return
			}
			if r.Context().Err() != nil {
				writeJSON(w, 400, map[string]string{"error": "request_cancelled"})
				return
			}
			if !auth.authorize(r) || !auth.validateCSRF(r) {
				writeJSON(w, 401, map[string]string{"error": "authentication_required"})
				return
			}
			if err := state.Commit(r.Context(), c.Revision-1, c); err != nil {
				nasStateError(w, err)
				return
			}
			reply.Revision, reply.Saved = c.Revision, true
		}
		writeJSON(w, 200, reply)
	}
}

func serveNASSambaCounts(w http.ResponseWriter, r *http.Request, auth *authController, authority nasSambaCountsAuthority) {
	unavailable := map[string]string{"error": "samba_session_counts_unavailable"}
	if authority == nil {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(naspolicyrpc.SambaCountsResponseTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	report, err := authority.SambaSessionCounts(r.Context())
	if !serviceBackupSessionCurrent(w, r, auth) {
		return
	}
	if err != nil || !report.Valid() {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		SchemaVersion int    `json:"schema_version"`
		Scope         string `json:"scope"`
		smbprovision.SessionCounts
	}{1, "recorded-samba-sessions", report})
}

func serveNASAccountReview(w http.ResponseWriter, r *http.Request, auth *authController, authority nasAccountReviewAuthority) {
	unavailable := map[string]string{"error": "account_review_unavailable"}
	if authority == nil {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	review, err := authority.ReviewAccounts(r.Context())
	if !serviceBackupSessionCurrent(w, r, auth) {
		return
	}
	if err != nil || !review.Valid() {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		SchemaVersion int    `json:"schema_version"`
		Scope         string `json:"scope"`
		identityowner.AccountsReview
	}{1, "stored-account-journals", review})
}

func serveNASRuntimeStatus(w http.ResponseWriter, r *http.Request, auth *authController, status nasRuntimeStatusAuthority) {
	unavailable := map[string]string{"error": "service_status_unavailable"}
	if status == nil {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	observed, err := status.RuntimeStatus(r.Context())
	if err != nil || !observed.Services.Valid() {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	if !auth.authorize(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication_required"})
		return
	}
	reply := map[string]any{
		"schema_version": 1, "scope": "supervisor-lifecycle", "services": observed.Services.Labels(),
	}
	if reasons := observed.Services.ReviewLabels(); len(reasons) != 0 {
		reply["review_reasons"] = reasons
	}
	if label := observed.UpdateTrial.Label(); label != "" {
		reply["update_trial"] = label
	}
	if label := observed.StateMedia.Label(); label != "" {
		reply["state_media"] = label
	}
	if usage := observed.StateMediaUsage; usage != nil && usage.Valid(observed.StateMedia) {
		reply["state_media_usage"] = map[string]string{
			"available_bytes": strconv.FormatUint(usage.AvailableBytes, 10),
			"free_inodes":     strconv.FormatUint(usage.FreeInodes, 10),
		}
	}
	if label := observed.Services.CoolingGate.Label(); label != "" {
		reply["cooling_gate"] = label
	}
	writeJSON(w, http.StatusOK, reply)
}

func serveNASVolumeCapacity(w http.ResponseWriter, r *http.Request, auth *authController, capacity nasVolumeCapacityAuthority) {
	unavailable := map[string]string{"error": "volume_capacity_unavailable"}
	if capacity == nil {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	report, err := capacity.VolumeCapacities(r.Context())
	if !auth.authorize(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication_required"})
		return
	}
	if errors.Is(err, naspolicyrpc.ErrVolumeCapacityReview) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "volume_capacity_review_required"})
		return
	}
	if err != nil || !naspolicyrpc.ValidVolumeCapacities(report) {
		writeJSON(w, http.StatusServiceUnavailable, unavailable)
		return
	}
	volumes := make([]map[string]string, 0, len(report))
	for _, row := range report {
		volume := map[string]string{
			"volume_id": string(row.VolumeID), "state": row.State.Label(),
			"available_bytes": strconv.FormatUint(row.Usage.AvailableBytes, 10),
			"free_inodes":     strconv.FormatUint(row.Usage.FreeInodes, 10),
		}
		if row.Size != nil {
			volume["total_bytes"] = strconv.FormatUint(row.Size.TotalBytes, 10)
			volume["used_bytes"] = strconv.FormatUint(row.Size.UsedBytes, 10)
		}
		volumes = append(volumes, volume)
	}
	writeJSON(w, http.StatusOK, map[string]any{"schema_version": 1, "scope": "admitted-data-volumes", "volumes": volumes})
}

func nasStateError(w http.ResponseWriter, err error) {
	status, code := 503, "nas_configuration_unavailable"
	switch {
	case errors.Is(err, naspolicystore.ErrConflict):
		status, code = 409, "nas_configuration_conflict"
	case errors.Is(err, naspolicystore.ErrBusy):
		code = "nas_configuration_busy"
		w.Header().Set("Retry-After", "1")
	case errors.Is(err, naspolicystore.ErrReadOnly):
		code = "nas_configuration_read_only"
	case errors.Is(err, naspolicystore.ErrNoFreeInodes):
		code = "nas_configuration_no_free_inodes"
	case errors.Is(err, naspolicystore.ErrNoAvailableBlocks):
		code = "nas_configuration_no_available_blocks"
	case errors.Is(err, naspolicystore.ErrReview), errors.Is(err, naspolicystore.ErrUncertain):
		code = "nas_configuration_reconciliation_required"
	}
	writeJSON(w, status, map[string]string{"error": code})
}
