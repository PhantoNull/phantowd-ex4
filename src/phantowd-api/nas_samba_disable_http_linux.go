// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/configjson"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicyrpc"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/naspolicystore"
)

const maxSambaDisableBytes = 256

type nasSambaDisableAuthority interface {
	DisableSambaAccount(context.Context, naspolicyrpc.SambaDisableRequest) error
}

func serveNASSambaDisable(w http.ResponseWriter, r *http.Request, auth *authController, authority nasSambaDisableAuthority) {
	var input struct {
		AccountID        string `json:"account_id"`
		RegistryRevision string `json:"registry_revision"`
		JournalRevision  string `json:"journal_revision"`
	}
	if err := configjson.Decode(r.Body, &input, maxSambaDisableBytes, 1, map[string]bool{
		"account_id": true, "registry_revision": true, "journal_revision": true,
	}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "samba_disable_invalid"})
		return
	}
	registry, registryErr := strconv.ParseUint(input.RegistryRevision, 10, 64)
	journal, journalErr := strconv.ParseUint(input.JournalRevision, 10, 64)
	request := naspolicyrpc.SambaDisableRequest{AccountID: input.AccountID, RegistryRevision: registry, JournalRevision: journal}
	if registryErr != nil || journalErr != nil || !request.Valid() ||
		strconv.FormatUint(registry, 10) != input.RegistryRevision || strconv.FormatUint(journal, 10) != input.JournalRevision {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "samba_disable_invalid"})
		return
	}
	if !serviceBackupSessionCurrent(w, r, auth) {
		return
	}
	deadlineErr := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(naspolicyrpc.SambaDisableResponseTimeout))
	if authority == nil || (deadlineErr != nil && !errors.Is(deadlineErr, http.ErrNotSupported)) {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "samba_disable_unavailable"})
		return
	}
	err := authority.DisableSambaAccount(r.Context(), request)
	if !serviceBackupSessionCurrent(w, r, auth) {
		return
	}
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, struct {
			AccountID        string `json:"account_id"`
			RegistryRevision string `json:"registry_revision"`
			JournalRevision  string `json:"journal_revision"`
			Status           string `json:"status"`
		}{request.AccountID, input.RegistryRevision, strconv.FormatUint(journal+2, 10), "disabled"})
	case errors.Is(err, naspolicystore.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "samba_disable_revision_conflict"})
	case errors.Is(err, naspolicystore.ErrBusy):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "samba_disable_unavailable"})
	default:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "samba_disable_review_required"})
	}
}
