// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

// Linux prints 127.0.0.1:18443 this way in the little-endian ARMv5 guest.
const coolingHTTPSProcEndpoint = "0100007F:480B"

func checkCoolingListeners(httpsRunning bool) error {
	if httpsRunning {
		return checkFixtureListeners(coolingHTTPSProcEndpoint)
	}
	return checkFixtureListeners("")
}

func checkFixtureListeners(wantTCP4 string) error {
	for _, table := range []struct {
		name string
		tcp  bool
		want string
	}{
		{"tcp", true, wantTCP4},
		{"tcp6", true, ""},
		{"udp", false, ""},
		{"udp6", false, ""},
	} {
		f, err := os.Open("/proc/net/" + table.name)
		if err != nil {
			return fmt.Errorf("open %s listener table: %w", table.name, err)
		}
		if err := errors.Join(checkFixtureSocketTable(f, table.tcp, table.want), f.Close()); err != nil {
			return fmt.Errorf("%s listener table: %w", table.name, err)
		}
	}
	return nil
}

func checkFixtureSocketTable(input io.Reader, tcp bool, want string) error {
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 1024), 4096)
	if !scan.Scan() {
		return errors.Join(errors.New("missing socket census header"), scan.Err())
	}
	header := strings.Fields(scan.Text())
	if len(header) < 4 || header[0] != "sl" || header[1] != "local_address" || header[3] != "st" {
		return errors.New("invalid socket census header")
	}
	for row := 0; scan.Scan(); row++ {
		if row == 8192 {
			return errors.New("socket census exceeds its row limit")
		}
		fields := strings.Fields(scan.Text())
		if len(fields) < 4 {
			return errors.New("incomplete socket census entry")
		}
		state, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil || len(fields[3]) != 2 {
			return errors.New("invalid socket state")
		}
		if tcp && state != 0x0a { // TCP_LISTEN
			continue
		}
		if want == "" || fields[1] != want {
			return errors.New("unexpected listening or bound socket")
		}
		want = "" // A second socket would also be unexpected.
	}
	if err := scan.Err(); err != nil {
		return err
	}
	if want != "" {
		return errors.New("expected listening or bound socket is missing")
	}
	return nil
}
