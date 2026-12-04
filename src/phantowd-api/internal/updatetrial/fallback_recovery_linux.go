// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
	"os"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

// ReconcilePublishedFallback completes an already published confirmation after
// a writer interruption. The owner supplies the independently retained receipt,
// verified trial binding, running fallback image and newly observed health. The
// journal must be closed. The operation retains the original record and boot.
func ReconcilePublishedFallback(ctx context.Context, directory *os.File, approved Record, binding Binding,
	runningImageSHA256 string, health Health, maximumAge time.Duration) error {
	return reconcilePublishedFallback(ctx, directory, approved, binding, runningImageSHA256, health, maximumAge,
		bootidentity.ReadWithElapsed)
}

func reconcilePublishedFallback(ctx context.Context, directory *os.File, approved Record, binding Binding,
	runningImageSHA256 string, health Health, maximumAge time.Duration, readBoot func() (string, time.Duration, error)) error {
	if ctx == nil || approved.Validate() != nil || maximumAge <= 0 {
		return ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if approved.Phase() != FallbackConfirmed || approved.data.Binding != binding || binding.FallbackSHA256 != runningImageSHA256 {
		return ErrTransition
	}
	boot, err := observeRunningBoot(readBoot, binding.TrialID, runningImageSHA256)
	if err != nil {
		return err
	}
	if boot.BootID != approved.data.FallbackBootID || boot.At < approved.data.FallbackConfirmedAt {
		return ErrTransition
	}
	if err := validateFallbackHealth(boot, health, approved.data.FallbackConfirmedAt, maximumAge); err != nil {
		return err
	}
	return revisionstore.ReconcilePublishedIntentWithCheck(ctx, directory, journalCodec(), approved, func() error {
		currentBoot, err := observeRunningBoot(readBoot, binding.TrialID, runningImageSHA256)
		if err != nil {
			return err
		}
		if currentBoot.BootID != boot.BootID || currentBoot.At < boot.At {
			return ErrTransition
		}
		return validateFallbackHealth(currentBoot, health, approved.data.FallbackConfirmedAt, maximumAge)
	})
}
