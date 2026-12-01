// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const fixtureLUNBackup = "/run/rc0-lun-backup"

type restoredFixtureLUN struct {
	name        string
	block, size int
	seed        byte
	written     byte
}

var restoredFixtureLUNs = [...]restoredFixtureLUN{
	{name: "first", block: 512, size: 4096, seed: 'R', written: 'Z'},
	{name: "second", block: 4096, size: 8192, seed: 'S', written: 'W'},
}

func (lun restoredFixtureLUN) backupContents() []byte {
	data := make([]byte, lun.size)
	for i := range data[:lun.block] {
		data[i] = lun.seed
	}
	return data
}

func restoreFixtureISCSILUNs(ctx context.Context, backing string) error {
	if err := os.Mkdir(fixtureLUNBackup, 0700); err != nil {
		return err
	}
	for _, lun := range restoredFixtureLUNs {
		backup := filepath.Join(fixtureLUNBackup, lun.name)
		if err := os.WriteFile(backup, lun.backupContents(), 0600); err != nil {
			return err
		}
		data, err := os.ReadFile(backup)
		if err != nil {
			return err
		}
		path := filepath.Join(backing, lun.name)
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, writeErr := file.Write(data)
		if err := errors.Join(writeErr, file.Sync(), file.Close()); err != nil {
			return err
		}
		reader, err := os.Open(path)
		if err != nil {
			return err
		}
		check := exec.CommandContext(ctx, api, "--verify-lun-allocation")
		check.Stdin = reader
		output, err := check.Output()
		if err := errors.Join(err, reader.Close()); err != nil {
			return fmt.Errorf("restored LUN allocation check: %w", err)
		}
		if string(output) != "PHANTOWD_RC0_LUN_EXTENTS_VERIFIED\n" {
			return errors.New("restored LUN has no allocation verification result")
		}
	}
	return checkRestoredFixtureISCSILUNs(backing, false)
}

func checkRestoredFixtureISCSILUNs(backing string, afterSession bool) error {
	for _, lun := range restoredFixtureLUNs {
		expected := lun.backupContents()
		archived, err := os.ReadFile(filepath.Join(fixtureLUNBackup, lun.name))
		if err != nil || !bytes.Equal(archived, expected) {
			return fmt.Errorf("synthetic LUN %s backup changed", lun.name)
		}
		if afterSession {
			for i := lun.block; i < 2*lun.block; i++ {
				expected[i] = lun.written
			}
		}
		contents, err := os.ReadFile(filepath.Join(backing, lun.name))
		if err != nil || !bytes.Equal(contents, expected) {
			return fmt.Errorf("synthetic LUN %s restored contents differ", lun.name)
		}
	}
	return nil
}

func checkArchivedFixtureISCSILUNs(backing string, count int) error {
	writes := [...][2]byte{{}, {'Z', 'W'}, {'U', 'V'}, {'Q', 'R'}}
	for i, lun := range restoredFixtureLUNs {
		expected := lun.backupContents()
		for offset := lun.block; offset < 2*lun.block; offset++ {
			expected[offset] = writes[count][i]
		}
		contents, err := os.ReadFile(filepath.Join(backing, lun.name))
		if err != nil {
			return fmt.Errorf("read archived synthetic LUN %s: %w", lun.name, err)
		}
		if !bytes.Equal(contents, expected) {
			return fmt.Errorf("synthetic LUN %s archived checkpoint %d differs", lun.name, count)
		}
	}
	return nil
}
