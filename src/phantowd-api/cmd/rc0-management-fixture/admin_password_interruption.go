// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
)

const fixtureAdminSessionPath = "/api/v1/auth/session"

// The original fixture password comes from a fresh private random input.
// Use a distinct fixture value that both boots can derive from that input.
func replacementFixturePassword(original string) string {
	return "next-password-" + original
}

func interruptAfterAdministratorPasswordChange(ctx context.Context, credentials []byte, original string) error {
	return serve(ctx, "admin-password-change", credentials, func(string) error {
		_, err := observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
			peer := *client
			jar, err := cookiejar.New(nil)
			if err != nil {
				return err
			}
			peer.Jar = jar
			if _, err := fixtureManagementRequest(ctx, &peer, http.MethodPost, "/api/v1/auth/login", credentials, "", http.StatusOK); err != nil {
				return err
			}
			session, err := fixtureManagementRequest(ctx, client, http.MethodGet, fixtureAdminSessionPath, nil, "", http.StatusOK)
			var account struct {
				CSRF string `json:"csrf_token"`
			}
			if err != nil || json.Unmarshal(session, &account) != nil || len(account.CSRF) != 43 {
				return errors.New("password interruption fixture did not obtain its authenticated session")
			}
			body := fmt.Appendf(nil, `{"current_password":%q,"new_password":%q}`, original, replacementFixturePassword(original))
			defer clear(body)
			reply, err := fixtureManagementRequest(ctx, client, http.MethodPost, "/api/v1/auth/password", body, account.CSRF, http.StatusOK)
			var changed struct {
				PasswordChanged bool `json:"password_changed"`
				Reauthenticate  bool `json:"reauthentication_required"`
				Revoked         bool `json:"all_panel_sessions_revoked"`
			}
			if err != nil || json.Unmarshal(reply, &changed) != nil || !changed.PasswordChanged || !changed.Reauthenticate || !changed.Revoked {
				return errors.New("password interruption fixture did not observe a committed rotation")
			}
			// Check the other session's cookie, which the change reply could not clear.
			_, err = fixtureManagementRequest(ctx, &peer, http.MethodGet, fixtureAdminSessionPath, nil, "", http.StatusUnauthorized)
			return err
		})
		if err != nil {
			return err
		}
		// The successful rotation already synced the credential publication.
		// Leave the guest running here for the host to interrupt it.
		fmt.Println("PHANTOWD_RC0_ADMIN_PASSWORD_CUT_READY https=verified rotation=committed other_session=revoked supervisor=live")
		<-ctx.Done()
		return ctx.Err()
	})
}

func reopenAfterAdministratorPasswordChange(ctx context.Context, credentials []byte, original string, rollback bool) error {
	replacement := fmt.Appendf(nil, `{"username":"rc0-admin","password":%q}`, replacementFixturePassword(original))
	defer clear(replacement)
	if err := serve(ctx, "admin-password-reopen", replacement, func(string) error {
		_, err := observeHTTPSWithProbe(ctx, replacement, func(client *http.Client) error {
			fresh := &http.Client{Transport: client.Transport, Timeout: client.Timeout}
			_, err := fixtureManagementRequest(ctx, fresh, http.MethodPost, "/api/v1/auth/login", credentials, "", http.StatusUnauthorized)
			return err
		})
		return err
	}); err != nil {
		return err
	}
	if rollback {
		fmt.Println("PHANTOWD_RC0_ADMIN_PASSWORD_FALLBACK old=refused new=authenticated policy=observed")
		return nil
	}
	const expected = "{\"schema_version\":1,\"state\":\"current-record\",\"revision\":2}\n"
	if raw, err := reviewRC0Administrator(ctx); err != nil || string(raw) != expected {
		return errors.Join(errors.New("administrator journal did not reopen at the confirmed revision"), err)
	}
	fmt.Println("PHANTOWD_RC0_ADMIN_PASSWORD_REOPEN old=refused new=authenticated revision=2 policy=observed")
	return nil
}
