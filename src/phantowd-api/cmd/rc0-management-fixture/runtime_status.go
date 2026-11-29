// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"time"
)

func observeServiceStatus(ctx context.Context, credentials []byte, service, state string) (string, error) {
	want := map[string]string{"smb": "inactive", "nfs": "inactive", "iscsi": "inactive"}
	if service != "" {
		want[service] = state
	}
	return observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		budget, cancel := context.WithTimeout(ctx, 6*time.Second)
		defer cancel()
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			got, err := readFixtureRuntimeStatus(budget, client)
			if err != nil {
				return err
			}
			if maps.Equal(got, want) {
				fmt.Printf("PHANTOWD_RC0_RUNTIME_STATUS smb=%s nfs=%s iscsi=%s\n", got["smb"], got["nfs"], got["iscsi"])
				return nil
			}
			if got[service] != "transitioning" {
				return errors.New("supervisor runtime status differs")
			}
			select {
			case <-budget.Done():
				return budget.Err()
			case <-ticker.C:
			}
		}
	})
}

func readFixtureRuntimeStatus(ctx context.Context, client *http.Client) (map[string]string, error) {
	request, err := http.NewRequestWithContext(ctx, "GET", origin+"/api/v1/nas-services/runtime-status", nil)
	if err != nil {
		return nil, err
	}
	reply, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer reply.Body.Close()
	var result struct {
		SchemaVersion int               `json:"schema_version"`
		Scope         string            `json:"scope"`
		Services      map[string]string `json:"services"`
	}
	decode := json.NewDecoder(io.LimitReader(reply.Body, 1024))
	decode.DisallowUnknownFields()
	if reply.StatusCode != 200 || decode.Decode(&result) != nil || result.SchemaVersion != 1 || result.Scope != "supervisor-lifecycle" {
		return nil, fmt.Errorf("runtime status unavailable: HTTP %d", reply.StatusCode)
	}
	return result.Services, nil
}
