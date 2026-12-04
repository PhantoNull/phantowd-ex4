// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"context"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/bootidentity"
	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

// RetainUnpublishedFallback preserves a stage interrupted before the fallback
// confirmation replaced the current record. The independently retained approval
// must identify the exact candidate review still in the closed journal. The
// owner holds the state-root lock and supplies a private same-filesystem
// evidence directory and unused names for this attempt. A later confirmation
// requires fresh boot and health evidence.
func RetainUnpublishedFallback(ctx context.Context, directory, evidence *os.File, approved Record, binding Binding,
	retainedStage, retainedIntent string) error {
	if approved.Validate() != nil {
		return ErrInvalid
	}
	if approved.Phase() != FallbackConfirmed || approved.data.Binding != binding {
		return ErrTransition
	}
	return revisionstore.RetainUnpublishedStage(ctx, directory, evidence, journalCodec(), approved.reviewedCandidate(),
		retainedStage, retainedIntent)
}

// RestoreUnconfirmedFallbackReview abandons a named confirmation while its
// publication intent still fences it. The owner holds the state-root lock and
// supplies the independent approval. If restoring the review was itself
// interrupted during staging, preserve that stage and repeat the restoration.
func RestoreUnconfirmedFallbackReview(ctx context.Context, directory, evidence *os.File, approved Record, binding Binding,
	retainedPrefix string) error {
	if ctx == nil || evidence == nil || approved.Validate() != nil {
		return ErrInvalid
	}
	if approved.Phase() != FallbackConfirmed || approved.Binding() != binding {
		return ErrTransition
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Retain the directory entries of any stage already moved by a prior call.
	if err := evidence.Sync(); err != nil {
		return err
	}
	codec, review := journalCodec(), approved.reviewedCandidate()
	err := revisionstore.RestorePreviousPublication(ctx, directory, codec, approved, review)
	if !errors.Is(err, revisionstore.ErrReview) {
		return err
	}
	for slot := 1; slot <= 4; slot++ {
		retained := retainedPrefix + strconv.Itoa(slot)
		err = revisionstore.RetainStageForPublicationReview(ctx, directory, evidence, codec, approved, retained)
		if err == nil {
			return revisionstore.RestorePreviousPublication(ctx, directory, codec, approved, review)
		}
		if !errors.Is(err, revisionstore.ErrReview) {
			return err
		}
	}
	return err
}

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
