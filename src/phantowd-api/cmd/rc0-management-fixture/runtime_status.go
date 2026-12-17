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
	"os/exec"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/networkinventory"
)

const fixtureRuntimeStatusTimeout = 6 * time.Second
const storageReviewReason = "storage_unverified"

func observeServiceStatus(ctx context.Context, credentials []byte, service, state string) (string, error) {
	return observeServiceStatusWithReason(ctx, credentials, service, state, "")
}

func observeServiceStatusWithReason(ctx context.Context, credentials []byte, service, state, reason string) (string, error) {
	want := map[string]string{"smb": "inactive", "nfs": "inactive", "iscsi": "inactive"}
	if service != "" {
		want[service] = state
	}
	var reasons map[string]string
	if reason != "" {
		reasons = map[string]string{service: reason}
	}
	return observeHTTPSWithProbe(ctx, credentials, func(client *http.Client) error {
		budget, cancel := context.WithTimeout(ctx, fixtureRuntimeStatusTimeout)
		defer cancel()
		if err := awaitFixtureRuntimeStatus(budget, client, want, reasons); err != nil {
			return err
		}
		fmt.Printf("PHANTOWD_RC0_RUNTIME_STATUS smb=%s nfs=%s iscsi=%s\n", want["smb"], want["nfs"], want["iscsi"])
		if reason != "" {
			fmt.Printf("PHANTOWD_RC0_STORAGE_REVIEW service=%s reason=%s\n", service, reason)
		}
		if service == "" {
			if err := readFixtureClockObservation(budget, client); err != nil {
				return err
			}
			return verifyFixtureNetworkRefresh(budget, client)
		}
		return nil
	})
}

// A registered owner reports transitioning when a storage check holds its
// lock. Wait for one complete matching snapshot while the clients stay live.
func awaitFixtureRuntimeStatus(ctx context.Context, client *http.Client, want, reasons map[string]string) error {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	waiting := false
	for {
		got, err := readFixtureRuntimeStatus(ctx, client)
		if err != nil {
			return err
		}
		if maps.Equal(got.Services, want) {
			if !maps.Equal(got.ReviewReasons, reasons) {
				return errors.New("supervisor runtime review reasons differ")
			}
			return nil
		}
		observed := fmt.Sprintf("smb=%q nfs=%q iscsi=%q", got.Services["smb"], got.Services["nfs"], got.Services["iscsi"])
		if !fixtureRuntimeStatusCanSettle(got.Services, want) {
			return fmt.Errorf("supervisor runtime status differs: %s", observed)
		}
		if !waiting {
			fmt.Printf("PHANTOWD_RC0_RUNTIME_STATUS_WAIT %s\n", observed)
			waiting = true
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("supervisor runtime status did not settle (%s): %w", observed, ctx.Err())
		case <-ticker.C:
		}
	}
}

func fixtureRuntimeStatusCanSettle(got, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for service, expected := range want {
		actual := got[service]
		if actual != expected && (actual != "transitioning" || expected == "inactive") {
			return false
		}
	}
	return true
}

type fixtureSystemObservation struct {
	ManagementSHA256     string `json:"management_executable_sha256"`
	SchemaVersion        int    `json:"schema_version"`
	EffectiveUID         int    `json:"effective_uid"`
	ClockSynchronization string `json:"clock_synchronization"`
	SoCTemperatureStatus string `json:"soc_temperature_status"`
	SoCTemperatureMilliC *int32 `json:"soc_temperature_millicelsius"`
	TLSCertificate       *struct {
		Status    string    `json:"status"`
		NotBefore time.Time `json:"not_before"`
		NotAfter  time.Time `json:"not_after"`
	} `json:"tls_certificate"`
	Memory struct {
		TotalBytes     uint64  `json:"total_bytes"`
		AvailableBytes *uint64 `json:"available_bytes"`
	} `json:"memory"`
}

func readFixtureSystemObservation(ctx context.Context, client *http.Client) (fixtureSystemObservation, error) {
	var result fixtureSystemObservation
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/v1/system", nil)
	if err != nil {
		return result, err
	}
	reply, err := client.Do(request)
	if err != nil {
		return result, err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK || reply.Header.Get("Cache-Control") != "no-store" ||
		json.NewDecoder(io.LimitReader(reply.Body, 16<<10)).Decode(&result) != nil ||
		result.SchemaVersion != 1 || result.EffectiveUID <= 0 || result.Memory.TotalBytes == 0 ||
		result.Memory.AvailableBytes == nil || *result.Memory.AvailableBytes > result.Memory.TotalBytes {
		return result, fmt.Errorf("system observation unavailable or unexpected: HTTP %d", reply.StatusCode)
	}
	if observation := result.TLSCertificate; observation != nil {
		if reply.TLS == nil || len(reply.TLS.PeerCertificates) == 0 ||
			!observation.NotBefore.Equal(reply.TLS.PeerCertificates[0].NotBefore) ||
			!observation.NotAfter.Equal(reply.TLS.PeerCertificates[0].NotAfter) {
			return result, errors.New("certificate validity observation differs from the HTTPS peer")
		}
	}
	return result, nil
}

func readFixtureClockObservation(ctx context.Context, client *http.Client) error {
	result, err := readFixtureSystemObservation(ctx, client)
	if err != nil {
		return err
	}
	return checkFixtureClockObservation(result)
}

func checkFixtureClockObservation(result fixtureSystemObservation) error {
	if result.ClockSynchronization != "kernel-unsynchronized" {
		return errors.New("Versatile PB clock synchronization differs from the fixture profile")
	}
	fmt.Println("PHANTOWD_RC0_CLOCK_OBSERVATION_READY https=authenticated uid=non-root clock=kernel-unsynchronized")
	if result.SoCTemperatureStatus != "not-applicable" || result.SoCTemperatureMilliC != nil {
		return errors.New("Versatile PB reported an unexpected EX4 thermal observation")
	}
	fmt.Println("PHANTOWD_RC0_SOC_TEMPERATURE_ABSENT target=versatilepb status=not-applicable")
	return nil
}

func verifyFixtureNetworkRefresh(ctx context.Context, client *http.Client) error {
	baseline, err := readFixtureNetworkObservation(ctx, client)
	if err != nil {
		return err
	}
	const alias = "192.0.2.123/32" // Test-only address in the guest with no NIC.
	if err := exec.CommandContext(ctx, "/sbin/ip", "addr", "add", alias, "dev", "lo").Run(); err != nil {
		return fmt.Errorf("add fixture loopback address: %w", err)
	}
	withAlias, readErr := readFixtureNetworkObservation(ctx, client)
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := exec.CommandContext(cleanup, "/sbin/ip", "addr", "del", alias, "dev", "lo").Run(); err != nil {
		return errors.Join(readErr, fmt.Errorf("remove fixture loopback address: %w", err))
	}
	if readErr != nil {
		return readErr
	}
	if withAlias.Addresses != baseline.Addresses+1 || withAlias.Interfaces != baseline.Interfaces {
		return errors.New("network observation did not count the added loopback address")
	}
	removed, err := readFixtureNetworkObservation(ctx, client)
	if err != nil {
		return err
	}
	if removed != baseline {
		return errors.New("network observation did not return to baseline after address removal")
	}
	fmt.Println("PHANTOWD_RC0_NETWORK_OBSERVATION_READY https=authenticated scope=local-kernel-network rules=observed")
	fmt.Println("PHANTOWD_RC0_NETWORK_REFRESH address=added-and-removed session=retained counts=restored")
	return nil
}

func readFixtureNetworkObservation(ctx context.Context, client *http.Client) (networkinventory.Summary, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/v1/network/observation", nil)
	if err != nil {
		return networkinventory.Summary{}, err
	}
	reply, err := client.Do(request)
	if err != nil {
		return networkinventory.Summary{}, err
	}
	defer reply.Body.Close()
	var result struct {
		SchemaVersion int                      `json:"schema_version"`
		Scope         string                   `json:"scope"`
		Counts        networkinventory.Summary `json:"counts"`
	}
	decode := json.NewDecoder(io.LimitReader(reply.Body, 1024))
	decode.DisallowUnknownFields()
	if reply.StatusCode != http.StatusOK || reply.Header.Get("Cache-Control") != "no-store" ||
		decode.Decode(&result) != nil || result.SchemaVersion != 1 || result.Scope != "local-kernel-network" ||
		result.Counts.Interfaces < 1 || result.Counts.Addresses < 1 || result.Counts.Rules < 1 {
		return networkinventory.Summary{}, fmt.Errorf("network observation unavailable: HTTP %d", reply.StatusCode)
	}
	return result.Counts, nil
}

type fixtureRuntimeStatus struct {
	SchemaVersion   int               `json:"schema_version"`
	Scope           string            `json:"scope"`
	Services        map[string]string `json:"services"`
	ReviewReasons   map[string]string `json:"review_reasons"`
	UpdateTrial     string            `json:"update_trial"`
	StateMedia      string            `json:"state_media"`
	StateMediaUsage *struct {
		AvailableBytes uint64 `json:"available_bytes,string"`
		FreeInodes     uint64 `json:"free_inodes,string"`
	} `json:"state_media_usage"`
	CoolingGate string `json:"cooling_gate"`
}

func readFixtureRuntimeStatus(ctx context.Context, client *http.Client) (fixtureRuntimeStatus, error) {
	var result fixtureRuntimeStatus
	request, err := http.NewRequestWithContext(ctx, "GET", origin+"/api/v1/nas-services/runtime-status", nil)
	if err != nil {
		return result, err
	}
	reply, err := client.Do(request)
	if err != nil {
		return result, err
	}
	defer reply.Body.Close()
	decode := json.NewDecoder(io.LimitReader(reply.Body, 1024))
	decode.DisallowUnknownFields()
	if reply.StatusCode != 200 || decode.Decode(&result) != nil || result.SchemaVersion != 1 || result.Scope != "supervisor-lifecycle" {
		return result, fmt.Errorf("runtime status unavailable: HTTP %d", reply.StatusCode)
	}
	return result, nil
}
