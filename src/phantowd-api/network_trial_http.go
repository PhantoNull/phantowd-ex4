// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
)

const networkTrialConfirmationPath = "/api/v1/network/trial/confirmation"

// An authenticated caller supplies only the digest; the HTTP server supplies
// the local address of its own accepted connection.
type networkTrialConfirmation func(context.Context, netip.Addr, [32]byte) (networkpolicy.Trial, error)

func newNetworkTrialConfirmationHandler(auth *authController, confirm networkTrialConfirmation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		if auth == nil || !auth.authorize(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication_required"})
			return
		}
		if r.TLS == nil || !r.TLS.HandshakeComplete || !validOrigin(r, auth.allowedOrigin) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_not_allowed"})
			return
		}
		if len(r.Header.Values("X-PhantoWD-CSRF")) != 1 || !auth.validateCSRF(r) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "csrf_validation_failed"})
			return
		}
		endpoint, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr)
		if !ok || endpoint == nil || endpoint.Zone != "" {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "connection_address_unavailable"})
			return
		}
		address, ok := netip.AddrFromSlice(endpoint.IP)
		address = address.Unmap()
		if !ok || !address.Is4() || address.IsUnspecified() {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "connection_address_unavailable"})
			return
		}
		var request struct {
			CandidateSHA256 string `json:"candidate_sha256"`
		}
		if !decodeAuthJSON(w, r, &request) {
			return
		}
		var digest [32]byte
		key := request.CandidateSHA256
		if len(key) != hex.EncodedLen(len(digest)) || key != strings.ToLower(key) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_candidate_digest"})
			return
		}
		if _, err := hex.Decode(digest[:], []byte(key)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_candidate_digest"})
			return
		}
		trial, err := confirm(r.Context(), address, digest)
		if err == nil && trial.Phase() == networkpolicy.TrialConfirmed {
			writeJSON(w, http.StatusOK, map[string]bool{"confirmed": true})
			return
		}
		if trial.Phase() == networkpolicy.TrialConfirmed {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_trial_reconciliation_required"})
			return
		}
		if errors.Is(err, networkpolicy.ErrTrial) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "network_trial_refused"})
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_trial_unavailable"})
	}
}
