// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && !rc0_nfs_recovery_fixture

package main

import (
	"context"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/nfsowner"
)

func checkRC0NFSRecoveryBackend(*rc0NFSApproval, nfsowner.RecoveryIntent) error {
	return errRC0Review
}

func runRC0NFSRecoveryBackend(context.Context, *rc0NFSApproval, nfsowner.RecoveryIntent, *nfsowner.RecoveryDelivery) error {
	return errRC0Review
}
