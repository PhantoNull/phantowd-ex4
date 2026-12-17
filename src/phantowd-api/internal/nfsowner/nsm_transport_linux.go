// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package nfsowner

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/processowner"
)

func checkMonitorTransport(ctx context.Context, pid int) error {
	owned, err := processowner.ProcessSocketInodes(ctx, pid)
	if err != nil {
		return err
	}
	for _, table := range []struct {
		name      string
		udp, ipv6 bool
	}{
		{"tcp", false, false}, {"udp", true, false},
		{"tcp6", false, true}, {"udp6", true, true},
	} {
		file, err := os.Open("/proc/thread-self/net/" + table.name)
		if table.ipv6 && errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		result := scanMonitorTransport(ctx, file, owned, table.udp, table.ipv6)
		if err := errors.Join(result, file.Close()); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func scanMonitorTransport(ctx context.Context, input io.Reader, owned map[uint64]struct{}, udp, ipv6 bool) error {
	lines := bufio.NewScanner(input)
	if !lines.Scan() || !strings.HasPrefix(strings.TrimSpace(lines.Text()), "sl") {
		return errors.Join(ErrState, lines.Err())
	}
	var listener, callback int
	for row := 0; lines.Scan(); row++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		fields := strings.Fields(lines.Text())
		if row >= 8192 || len(fields) < 10 {
			return ErrState
		}
		if !udp && fields[3] != "0A" {
			continue
		}
		address, service, ok := strings.Cut(fields[1], ":")
		port, portErr := strconv.ParseUint(service, 16, 16)
		inode, inodeErr := strconv.ParseUint(fields[9], 10, 64)
		if !ok || portErr != nil || inodeErr != nil {
			return ErrState
		}
		_, own := owned[inode]
		if port == statdPort {
			if !own {
				return ErrState
			}
			listener++
		} else if own {
			// nfs-utils binds one privileged UDP callback socket to the
			// IPv4 loopback address while it still has root credentials.
			if !udp || ipv6 || address != "0100007F" || port == 0 || port >= 1024 {
				return ErrState
			}
			callback++
		}
	}
	if listener > 1 || !ipv6 && listener != 1 || udp && !ipv6 && callback != 1 {
		return ErrState
	}
	return lines.Err()
}
