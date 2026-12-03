// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bufio"
	"context"
	"io"
	"os/exec"
	"testing"
	"time"
)

func TestStopHeldMixedISCSIReapsAwaitingChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "printf 'ready\\n'; read command; exit 19")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer reapMixedClient(cmd)
	ready, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || ready != "ready\n" {
		t.Fatalf("child was not ready: %q, %v", ready, err)
	}
	if err := stopHeldMixedISCSI(ctx, cmd); err != nil {
		t.Fatal(err)
	}
	if cmd.ProcessState == nil || cmd.ProcessState.Exited() || cmd.ProcessState.ExitCode() != -1 {
		t.Fatal("the child was not reaped after termination")
	}
	if _, err := io.WriteString(input, "L\n"); err == nil {
		t.Fatal("the command pipe stayed usable after reaping the child")
	}
}

func TestStopHeldMixedISCSIRefusesAnAlreadyExitedChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", "exit 0")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if err := stopHeldMixedISCSI(ctx, cmd); err == nil {
		t.Fatal("an orderly prior exit was accepted as the requested stop")
	}
}
