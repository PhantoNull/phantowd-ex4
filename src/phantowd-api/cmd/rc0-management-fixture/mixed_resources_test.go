// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"math"
	"strings"
	"testing"
)

func TestGuestCPUTransferTicks(t *testing.T) {
	before, err := parseGuestCPUCounters(strings.NewReader(
		"cpu  10 20 30 40 50 60 70 80 1 2\ncpu0 12 0 0 0 0 0 0 0 0 0\n"))
	if err != nil {
		t.Fatal(err)
	}
	after, err := parseGuestCPUCounters(strings.NewReader(
		"cpu  12 24 36 48 60 72 84 96 2 4\n"))
	if err != nil {
		t.Fatal(err)
	}
	active, total, err := guestCPUTicks(before, after)
	if err != nil || active != 38 || total != 72 {
		t.Fatalf("unexpected interval active=%d total=%d err=%v", active, total, err)
	}
	for _, invalid := range []struct {
		before, after guestCPUCounters
	}{
		{before, before},
		{after, before},
		{guestCPUCounters{}, guestCPUCounters{math.MaxUint64, 1}},
	} {
		if _, _, err := guestCPUTicks(invalid.before, invalid.after); err == nil {
			t.Fatal("invalid CPU interval was accepted")
		}
	}
}

func TestGuestCPUCounterRowRejectsIncompleteEvidence(t *testing.T) {
	for _, invalid := range []string{
		"cpu0 1 2 3 4 5 6 7 8 9 10\n",
		"cpu 1 2 3 4 5 6 7 8\n",
		"cpu 1 2 3 4 5 6 7 8 -1 10\n",
		"cpu 1 2 3 4 5 6 7 8 9 10",
		"cpu " + strings.Repeat(" ", 1024) + "1 2 3 4 5 6 7 8 9 10\n",
	} {
		if _, err := parseGuestCPUCounters(strings.NewReader(invalid)); err == nil {
			t.Fatal("incomplete CPU counter row was accepted")
		}
	}
}

func TestGuestOOMCounter(t *testing.T) {
	for _, sample := range []struct {
		input string
		count uint64
		valid bool
	}{
		{"pgpgin 3\noom_kill 4\npgpgout 8\n", 4, true},
		{"oom_kill 0\n", 0, true},
		{"oom_kill 0\noom_kill 0\n", 0, false},
		{"oom_kill_extra 0\n", 0, false},
		{"oom_kill 0 1\n", 0, false},
		{"oom_kill -1\n", 0, false},
		{"oom_kill\n", 0, false},
		{"oom_kill 18446744073709551616\n", 0, false},
		{"oom_kill 0\n" + strings.Repeat("pgpgin 1\n", 8192), 0, false},
	} {
		got, err := parseGuestOOMKills(strings.NewReader(sample.input))
		if (err == nil) != sample.valid || got != sample.count {
			t.Errorf("input length %d, got %d, %v, want %d, valid %t", len(sample.input), got, err, sample.count, sample.valid)
		}
	}
}
