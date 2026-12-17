// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkpolicy"
)

const networkTrialConfirmationPath = "/api/v1/network/trial/confirmation"
const networkTrialPath = "/api/v1/network/trial"
const rc0NetworkTrialEnv = "PHANTOWD_RC0_IPV4_TRIAL"

// An authenticated caller supplies only the digest; the HTTP server supplies
// the local address of its own accepted connection.
type networkTrialConfirmation func(context.Context, netip.Addr, [32]byte) (bool, error)

type networkTrialHTTP struct {
	confirm networkTrialConfirmation
	offer   func(context.Context) (networkpolicy.IPv4TrialOffer, error)
	start   func(context.Context, netip.Addr, [32]byte) (networkpolicy.IPv4TrialOffer, error)
}

func newNetworkTrialConfirmationHandler(auth *authController, confirm networkTrialConfirmation) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireMethod(w, r, http.MethodPost) {
			return
		}
		if !authorizeNetworkTrial(w, r, auth) {
			return
		}
		address, ok := networkTrialLocalAddress(w, r)
		if !ok {
			return
		}
		digest, ok := readNetworkTrialDigest(w, r)
		if !ok {
			return
		}
		recorded, err := confirm(r.Context(), address, digest)
		if err == nil && recorded {
			writeJSON(w, http.StatusOK, map[string]bool{"confirmed": true})
			return
		}
		if recorded {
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

func newNetworkTrialOfferHandler(auth *authController, trial *networkTrialHTTP) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed"})
			return
		}
		if !authorizeNetworkTrial(w, r, auth) {
			return
		}
		var offer networkpolicy.IPv4TrialOffer
		var err error
		status := http.StatusOK
		if r.Method == http.MethodGet {
			if !readRequestHasNoInput(w, r) {
				return
			}
			offer, err = trial.offer(r.Context())
		} else {
			address, ok := networkTrialLocalAddress(w, r)
			if !ok {
				return
			}
			digest, ok := readNetworkTrialDigest(w, r)
			if !ok {
				return
			}
			if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_trial_unavailable"})
				return
			}
			offer, err = trial.start(r.Context(), address, digest)
			status = http.StatusAccepted
		}
		if errors.Is(err, networkpolicy.ErrIPv4AddressConflict) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "network_trial_address_in_use"})
		} else if errors.Is(err, networkpolicy.ErrIPv4TrialReconciliation) {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_trial_reconciliation_required"})
		} else if errors.Is(err, networkpolicy.ErrTrial) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "network_trial_refused"})
		} else if err != nil || !offer.Valid() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "network_trial_unavailable"})
		} else {
			writeJSON(w, status, offer)
		}
	}
}

func authorizeNetworkTrial(w http.ResponseWriter, r *http.Request, auth *authController) bool {
	if auth == nil || !auth.authorize(r) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication_required"})
		return false
	}
	checkOrigin := r
	if r.Method == http.MethodGet && len(r.Header.Values("Origin")) == 0 {
		checkOrigin = r.Clone(r.Context())
		checkOrigin.Header.Set("Origin", auth.allowedOrigin)
	}
	if r.TLS == nil || !r.TLS.HandshakeComplete || !validOrigin(checkOrigin, auth.allowedOrigin) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "origin_not_allowed"})
		return false
	}
	if r.Method == http.MethodPost && (len(r.Header.Values("X-PhantoWD-CSRF")) != 1 || !auth.validateCSRF(r)) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "csrf_validation_failed"})
		return false
	}
	return true
}

func networkTrialLocalAddress(w http.ResponseWriter, r *http.Request) (netip.Addr, bool) {
	if endpoint, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && endpoint != nil && endpoint.Zone == "" {
		address, _ := netip.AddrFromSlice(endpoint.IP)
		address = address.Unmap()
		if address.Is4() && !address.IsUnspecified() {
			return address, true
		}
	}
	writeJSON(w, http.StatusForbidden, map[string]string{"error": "connection_address_unavailable"})
	return netip.Addr{}, false
}

func readNetworkTrialDigest(w http.ResponseWriter, r *http.Request) ([32]byte, bool) {
	var request struct {
		CandidateSHA256 string `json:"candidate_sha256"`
	}
	if !decodeAuthJSON(w, r, &request) {
		return [32]byte{}, false
	}
	digest, ok := networkpolicy.ParseTrialDigest(request.CandidateSHA256)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_candidate_digest"})
	}
	return digest, ok
}
