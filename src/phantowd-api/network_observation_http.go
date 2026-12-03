// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"net/http"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkinventory"
)

const networkObservationPath = "/api/v1/network/observation"

type networkSummaryCollector func(context.Context) (networkinventory.Summary, error)

type networkObservationResponse struct {
	SchemaVersion int                      `json:"schema_version"`
	Scope         string                   `json:"scope"`
	Counts        networkinventory.Summary `json:"counts"`
}

func collectNetworkSummary(ctx context.Context) (networkinventory.Summary, error) {
	observation, err := networkinventory.Collect(ctx)
	if err != nil {
		return networkinventory.Summary{}, err
	}
	return observation.Summary()
}

func newNetworkObservationHandler(auth *authController, collect networkSummaryCollector) http.HandlerFunc {
	active := make(chan struct{}, 1)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unexpected_input"})
			return
		}
		if auth == nil || !auth.authorize(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication_required"})
			return
		}
		originCheck := r
		if len(r.Header.Values("Origin")) == 0 {
			originCheck = r.Clone(r.Context())
			originCheck.Header.Set("Origin", auth.allowedOrigin)
		}
		if !validOrigin(originCheck, auth.allowedOrigin) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_not_allowed"})
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_observation_busy"})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		counts, err := collect(ctx)
		if err != nil || ctx.Err() != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_observation_unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, networkObservationResponse{
			SchemaVersion: 1, Scope: "local-kernel-network", Counts: counts,
		})
	}
}
