// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const (
	mixedPressureBytes   = 128 << 20
	mixedPressureReserve = 48 << 20
	mixedPressureDelta   = 96 << 20
)

func allocateMixedMemory(available uint64) ([]byte, error) {
	if available < mixedPressureBytes+mixedPressureReserve {
		return nil, errors.New("mixed guest lacks the available memory required for the pressure fixture")
	}
	mapping, err := unix.Mmap(-1, 0, mixedPressureBytes, unix.PROT_READ|unix.PROT_WRITE,
		unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		return nil, err
	}
	// Fault in one writable page at a time so the guest really uses the
	// memory. Reserving address space alone would not exercise the services.
	pageSize := unix.Getpagesize()
	for offset := 0; offset < len(mapping); offset += pageSize {
		mapping[offset] = 1
	}
	return mapping, nil
}

type guestCPUCounters [8]uint64

func readGuestCPUCounters() (guestCPUCounters, error) {
	stat, err := os.Open("/proc/stat")
	if err != nil {
		return guestCPUCounters{}, err
	}
	defer stat.Close()
	return parseGuestCPUCounters(stat)
}

func parseGuestCPUCounters(reader io.Reader) (guestCPUCounters, error) {
	var counters guestCPUCounters
	row, err := bufio.NewReaderSize(reader, 1024).ReadSlice('\n')
	if err != nil {
		return counters, err
	}
	fields := strings.Fields(string(row))
	if len(fields) != 11 || fields[0] != "cpu" {
		return counters, errors.New("unexpected aggregate CPU counters")
	}
	for index, field := range fields[1:] {
		ticks, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return guestCPUCounters{}, errors.New("invalid aggregate CPU counter")
		}
		if index < len(counters) {
			counters[index] = ticks
		}
	}
	// Linux already includes the trailing guest and guest_nice counts in
	// user and nice. Only the first eight columns contribute to the total.
	return counters, nil
}

func guestCPUTicks(before, after guestCPUCounters) (active, total uint64, err error) {
	for index, start := range before {
		end := after[index]
		if end < start || end-start > math.MaxUint64-total {
			return 0, 0, errors.New("incoherent aggregate CPU counter interval")
		}
		delta := end - start
		total += delta
		switch index {
		case 3, 4, 7: // idle, iowait, steal
		default:
			active += delta
		}
	}
	if total == 0 {
		return 0, 0, errors.New("aggregate CPU counter interval is empty")
	}
	return active, total, nil
}

func checkMixedGuestOOM() error {
	vmstat, err := os.Open("/proc/vmstat")
	if err != nil {
		return err
	}
	defer vmstat.Close()
	count, err := parseGuestOOMKills(vmstat)
	if err != nil {
		return err
	}
	if count != 0 {
		return fmt.Errorf("mixed guest kernel reported %d OOM kills", count)
	}
	fmt.Println("PHANTOWD_RC0_MIXED_OOM oom_kill=0")
	return nil
}

func parseGuestOOMKills(reader io.Reader) (uint64, error) {
	bounded := &io.LimitedReader{R: reader, N: 64 << 10}
	scanner := bufio.NewScanner(bounded)
	var count uint64
	var found bool
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || fields[0] != "oom_kill" {
			continue
		}
		if found || len(fields) != 2 {
			return 0, errors.New("invalid guest OOM counter")
		}
		parsed, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0, errors.New("invalid guest OOM counter")
		}
		count, found = parsed, true
	}
	if err := scanner.Err(); err != nil {
		return 0, err
	}
	if !found || bounded.N == 0 {
		return 0, errors.New("missing or incomplete guest OOM counter")
	}
	return count, nil
}
