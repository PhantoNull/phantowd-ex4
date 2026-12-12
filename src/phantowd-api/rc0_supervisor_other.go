//go:build !linux

// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"errors"
	"io"
)

func runRC0Management(context.Context, string, string, string) error {
	return errors.New("RC0 management supervision requires Linux")
}

func runRC0BootManagement(context.Context, *rc0BootStopAuthority, func() error) error {
	return errors.New("RC0 boot supervision requires Linux")
}

type rc0BootStopAuthority struct{}

func manageRC0BootService(context.Context, string) error {
	return errors.New("RC0 boot service requires Linux")
}

func writeUpdateTrialReview(context.Context, io.Writer, bool, bool, string, string) error {
	return errors.New("update trial review requires Linux")
}

func recoverInheritedRC0FallbackPublication(context.Context, string, bool) error {
	return errors.New("RC0 fallback publication recovery requires Linux")
}

func writeInheritedNASBackupReview(io.Writer) error {
	return errors.New("NAS backup review requires Linux")
}

func writeInheritedNASBackupPolicy(io.Writer, string, string) error {
	return errors.New("NAS backup review requires Linux")
}

func writeRestoreDestinationReview(io.Writer, string) error {
	return errors.New("restore destination review requires Linux")
}

func writeLUNAllocationReview(context.Context, io.Writer) error {
	return errors.New("LUN allocation review requires Linux")
}

func provisionInheritedRC0TLS(io.Reader, string, string) error {
	return errors.New("RC0 TLS provisioning requires Linux")
}

func writeInheritedRC0TLSReview(io.Writer, string) error {
	return errors.New("RC0 TLS review requires Linux")
}

func writeInheritedRC0AdministratorReview(context.Context, io.Writer) error {
	return errors.New("RC0 administrator review requires Linux")
}

func recoverInheritedRC0NetworkPublication(context.Context, string, io.Writer) error {
	return errors.New("RC0 IPv4 trial publication requires Linux")
}

func writeInheritedAdministratorReview(context.Context, io.Writer) error {
	return errors.New("administrator review requires Linux")
}

func retainInheritedRC0AdministratorStage(uint64) error {
	return errors.New("RC0 administrator stage retention requires Linux")
}

func recoverInheritedRC0AdministratorPassword(context.Context, uint64) error {
	return errors.New("RC0 administrator password recovery requires Linux")
}

func writeInheritedRC0AdministratorRecovery(context.Context, uint64, io.Reader) error {
	return errors.New("RC0 administrator password recovery requires Linux")
}

func resumeInheritedRC0TLS(string, string, string) error {
	return errors.New("RC0 TLS resumption requires Linux")
}

func retainInheritedIncompleteRC0TLS(string, string) error {
	return errors.New("RC0 TLS stage retention requires Linux")
}

func retainInheritedIncompleteRC0State() error {
	return errors.New("RC0 initial state retention requires Linux")
}

func writeInheritedRC0StateReview(io.Writer) error {
	return errors.New("RC0 initial state review requires Linux")
}

func provisionInheritedRC0State(context.Context, io.Reader, string, string, bool, bool) error {
	return errors.New("RC0 state provisioning requires Linux")
}

func provisionInheritedRC0ServiceIdentities(context.Context, io.Reader, bool, bool) error {
	return errors.New("RC0 service identity provisioning requires Linux")
}

func provisionInheritedRC0SambaState(context.Context, bool) error {
	return errors.New("RC0 Samba state provisioning requires Linux")
}

func writeInheritedRC0SambaStateReview(context.Context, io.Writer) error {
	return errors.New("RC0 Samba state review requires Linux")
}

func prepareInheritedRC0NFSRecovery(context.Context, string, string, io.Writer) error {
	return errors.New("RC0 NFS lock recovery preparation requires Linux")
}

func writeInheritedRC0NFSRecoveryReview(context.Context, string, io.Writer) error {
	return errors.New("RC0 NFS lock recovery review requires Linux")
}

func provisionInheritedRC0NFSState(context.Context, bool) error {
	return errors.New("RC0 NFS state provisioning requires Linux")
}

func provisionInheritedRC0ISCSICredentials(context.Context, string, io.Reader) error {
	return errors.New("RC0 iSCSI credential provisioning requires Linux")
}

func resumeInheritedRC0ISCSIProvisioning(context.Context, string, io.Reader) error {
	return errors.New("RC0 iSCSI credential provisioning recovery requires Linux")
}

func writeInheritedRC0ISCSIRotationReview(context.Context, io.Writer) error {
	return errors.New("RC0 iSCSI credential publication review requires Linux")
}

func rotateInheritedRC0ISCSICredentials(context.Context, string, uint64, io.Reader) error {
	return errors.New("RC0 iSCSI credential rotation requires Linux")
}

func resumeInheritedRC0ISCSIRotation(context.Context, string, uint64, io.Reader) error {
	return errors.New("RC0 iSCSI credential rotation recovery requires Linux")
}

func publishInheritedRC0ISCSIRotationStage(context.Context, string, uint64) error {
	return errors.New("RC0 CHAP rotation stage publication requires Linux")
}

func writeInheritedRC0NASPublicationReview(context.Context, string, io.Writer) error {
	return errors.New("RC0 policy publication review requires Linux")
}

func confirmInheritedRC0NASPublication(context.Context, string) error {
	return errors.New("RC0 policy publication recovery requires Linux")
}

func retainInheritedRC0NASStage(context.Context, string, uint64) error {
	return errors.New("RC0 policy publication recovery requires Linux")
}

func retainInheritedRC0NASReceiptStage(context.Context, string) error {
	return errors.New("RC0 policy publication recovery requires Linux")
}

func retainInheritedRC0NASBaseStage(context.Context, string) error {
	return errors.New("RC0 policy publication recovery requires Linux")
}

func writeInheritedRC0VolumeReview(context.Context, io.Writer) error {
	return errors.New("RC0 volume registry review requires Linux")
}

func confirmInheritedRC0VolumePublication(context.Context) error {
	return errors.New("RC0 registry publication recovery requires Linux")
}

func retainInheritedRC0VolumeStage(context.Context) error {
	return errors.New("RC0 registry stage retention requires Linux")
}

func resumeInheritedRC0VolumeStage(context.Context) error {
	return errors.New("RC0 volume registry stage resumption requires Linux")
}

func configureInheritedRC0SambaAccount(context.Context, string, string, uint64, io.Reader, io.Writer) error {
	return errors.New("RC0 Samba account configuration requires Linux")
}

func verifyRC0SambaCode(context.Context) error {
	return errors.New("RC0 Samba runtime verification requires Linux")
}

func runRC0SambaChild(context.Context) error {
	return errors.New("RC0 Samba runtime requires Linux")
}

func runRC0SambaStatus(string, string) (int, error) {
	return 64, errors.New("RC0 Samba status requires Linux")
}

func logoffRC0SambaAccount(context.Context, string, string) error {
	return errors.New("RC0 Samba session logoff requires Linux")
}

func runRC0SambaWorker(context.Context, string, string) error {
	return errors.New("RC0 Samba enrollment requires Linux")
}

func publishInheritedRC0State(context.Context, string, string, string, string, string) error {
	return errors.New("RC0 state publication requires Linux")
}
