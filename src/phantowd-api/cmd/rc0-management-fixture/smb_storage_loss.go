// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package main

import (
	"context"
	"errors"
	"net"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func smbStorageLossServer(ctx context.Context, credentials []byte, peer net.Conn, readOnly bool) error {
	leader, err := fixtureSMBProcess()
	if err != nil {
		return err
	}
	defer unix.Close(leader)

	changeSource := withReplacedFixtureSource
	proof := "PHANTOWD_RC0_SMB_STORAGE_LOSS_SERVER boot=init approved_source=replaced original_bind=retained leader=settled ingress=quarantined source_restored=review data=preserved https=preserved"
	if readOnly {
		changeSource = withReadOnlyFixtureSource
		proof = "PHANTOWD_RC0_SMB_STORAGE_READ_ONLY_SERVER boot=init approved_source=read-only same_mount=verified original_bind=writable leader=settled ingress=quarantined source_writable=review data=preserved https=preserved"
	}
	if err := changeSource(func() error {
		if err := waitForSMBQuarantine(ctx); err != nil {
			return err
		}
		settle, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		if err := waitFixtureProcessExit(settle, leader); err != nil {
			return errors.Join(errors.New("Samba leader remained live after storage loss"), err)
		}
		return nil
	}); err != nil {
		return err
	}
	data, err := os.ReadFile(storageSource + "/" + smbFolder + "/written")
	if err != nil || string(data) != smbPayload {
		return errors.Join(errors.New("storage loss changed the completed write"), err)
	}
	return confirmSMBLossReview(ctx, credentials, peer, storageReviewReason, proof)
}
