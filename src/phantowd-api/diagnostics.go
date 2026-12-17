// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

const maxProcBytes = 64 * 1024

type memoryInfo struct {
	TotalBytes     uint64 `json:"total_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
}

type cpuTicks struct {
	Total uint64 `json:"total_ticks"`
	Idle  uint64 `json:"idle_ticks"`
}

type clockSynchronizationStatus string

const (
	clockSynchronized   clockSynchronizationStatus = "kernel-synchronized"
	clockUnsynchronized clockSynchronizationStatus = "kernel-unsynchronized"
	clockLeapAdjustment clockSynchronizationStatus = "leap-adjustment"
	clockUnavailable    clockSynchronizationStatus = "unavailable"
)

type systemSnapshot struct {
	SchemaVersion        int                        `json:"schema_version"`
	Target               string                     `json:"target"`
	Mode                 string                     `json:"mode"`
	Flashable            bool                       `json:"flashable"`
	HardwareValidated    bool                       `json:"hardware_validated"`
	ObservedAt           time.Time                  `json:"observed_at"`
	Architecture         string                     `json:"architecture"`
	GOARM                string                     `json:"goarm"`
	Kernel               string                     `json:"kernel"`
	ManagementSHA256     string                     `json:"management_executable_sha256,omitempty"`
	UptimeSeconds        float64                    `json:"uptime_seconds"`
	Memory               memoryInfo                 `json:"memory"`
	CPU                  *cpuTicks                  `json:"cpu,omitempty"`
	EffectiveUID         int                        `json:"effective_uid"`
	ClockSynchronization clockSynchronizationStatus `json:"clock_synchronization,omitempty"`
	TLSCertificate       *tlsCertificateObservation `json:"tls_certificate,omitempty"`
	SoCTemperatureStatus socTemperatureStatus       `json:"soc_temperature_status,omitempty"`
	SoCTemperatureMilliC *int32                     `json:"soc_temperature_millicelsius,omitempty"`
}

// Read the kernel's reference to this process's executable once. The result
// identifies the executable independently of the name used to launch it.
func runningManagementExecutableSHA256() string {
	const maxExecutableBytes = 32 * 1024 * 1024
	if runtime.GOOS != "linux" {
		return ""
	}
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return ""
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxExecutableBytes {
		return ""
	}
	digest := sha256.New()
	size, err := io.Copy(digest, io.LimitReader(file, info.Size()+1))
	if err != nil || size != info.Size() {
		return ""
	}
	return fmt.Sprintf("%x", digest.Sum(nil))
}

func collectLiveSystem() (systemSnapshot, error) {
	snapshot, err := collectSystem(os.DirFS("/proc"), time.Now())
	if err == nil {
		snapshot.ClockSynchronization = observeKernelClock()
		temperature := observeKernelSoCTemperature()
		snapshot.SoCTemperatureStatus, snapshot.SoCTemperatureMilliC = temperature.status, temperature.milliC
	}
	return snapshot, err
}

// Only these fixed proc paths are ever opened. No request controls a file path.
func collectSystem(proc fs.FS, now time.Time) (systemSnapshot, error) {
	var snapshot systemSnapshot
	kernel, err := readBounded(proc, "sys/kernel/osrelease")
	if err != nil {
		return snapshot, err
	}
	kernelVersion := strings.TrimSpace(string(kernel))
	if len(kernelVersion) == 0 || len(kernelVersion) > 128 {
		return snapshot, errors.New("invalid kernel release")
	}
	for _, character := range kernelVersion {
		if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_+", character) {
			return snapshot, errors.New("invalid kernel release")
		}
	}
	uptimeData, err := readBounded(proc, "uptime")
	if err != nil {
		return snapshot, err
	}
	uptime, err := parseUptime(string(uptimeData))
	if err != nil {
		return snapshot, err
	}
	memoryData, err := readBounded(proc, "meminfo")
	if err != nil {
		return snapshot, err
	}
	memory, err := parseMemory(string(memoryData))
	if err != nil {
		return snapshot, err
	}
	return systemSnapshot{
		SchemaVersion: 1, Target: "qemu-armv5", Mode: "development",
		Flashable: false, HardwareValidated: false, ObservedAt: now.UTC(),
		Architecture: runtime.GOARCH, GOARM: buildARMLevel(), Kernel: kernelVersion,
		UptimeSeconds: uptime, Memory: memory, CPU: collectCPUTicks(proc), EffectiveUID: os.Geteuid(),
	}, nil
}

func collectCPUTicks(proc fs.FS) *cpuTicks {
	file, err := proc.Open("stat")
	if err != nil {
		return nil
	}
	defer file.Close()
	// The first line holds aggregate CPU counters. Reading it avoids collecting
	// the per-CPU, interrupt and process counters that follow it.
	line, err := bufio.NewReaderSize(file, 512).ReadSlice('\n')
	if err != nil {
		return nil
	}
	fields := strings.Fields(string(line))
	if len(fields) < 9 || fields[0] != "cpu" {
		return nil
	}
	var result cpuTicks
	// Sum user through steal. Guest time is already included in user/nice.
	const maxExactJSONInteger = 1<<53 - 1
	for index, field := range fields[1:9] {
		ticks, err := strconv.ParseUint(field, 10, 64)
		if err != nil || ticks > maxExactJSONInteger-result.Total {
			return nil
		}
		result.Total += ticks
		if index == 3 || index == 4 { // Idle and I/O wait.
			result.Idle += ticks
		}
	}
	return &result
}

func readBounded(source fs.FS, path string) ([]byte, error) {
	file, err := source.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxProcBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxProcBytes {
		return nil, errors.New("proc input exceeds size limit")
	}
	return data, nil
}

func parseUptime(data string) (float64, error) {
	fields := strings.Fields(data)
	if len(fields) != 2 {
		return 0, errors.New("invalid uptime")
	}
	for _, field := range fields {
		value, err := strconv.ParseFloat(field, 64)
		if err != nil || value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
			return 0, errors.New("invalid uptime")
		}
	}
	return strconv.ParseFloat(fields[0], 64)
}

func parseMemory(data string) (memoryInfo, error) {
	values := make(map[string]uint64, 2)
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || (fields[0] != "MemTotal:" && fields[0] != "MemAvailable:") {
			continue
		}
		if _, duplicate := values[fields[0]]; duplicate || len(fields) != 3 || fields[2] != "kB" {
			return memoryInfo{}, errors.New("invalid memory field")
		}
		value, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil || value > math.MaxUint64/1024 {
			return memoryInfo{}, errors.New("invalid memory value")
		}
		values[fields[0]] = value * 1024
	}
	total, hasTotal := values["MemTotal:"]
	available, hasAvailable := values["MemAvailable:"]
	if !hasTotal || !hasAvailable || total == 0 || available > total {
		return memoryInfo{}, fmt.Errorf("incomplete or inconsistent memory information")
	}
	return memoryInfo{TotalBytes: total, AvailableBytes: available}, nil
}

func buildARMLevel() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, setting := range info.Settings {
			if setting.Key == "GOARM" {
				return setting.Value
			}
		}
	}
	return ""
}
