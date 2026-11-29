// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package networkpolicy

import (
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
	"golang.org/x/sys/unix"
)

type TrialJournal struct{ store *revisionstore.Store[Trial] }

// OpenTrialJournal requires a private directory dedicated to a single trial.
// A partial stage or a retained publication intent requires owner review.
func OpenTrialJournal(directory *os.File) (*TrialJournal, error) {
	store, err := revisionstore.OpenDirectoryWithCodec(directory, revisionstore.Codec[Trial]{
		CurrentName:        "network-trial.json",
		PendingName:        "network-trial.pending",
		IntentName:         "network-trial.intent",
		MaxBytes:           maxTrialBytes,
		Decode:             decodeTrial,
		Validate:           Trial.validate,
		Revision:           Trial.Revision,
		ValidateTransition: validateTrialTransition,
		RefusePending:      true,
	})
	if err != nil {
		return nil, err
	}
	return &TrialJournal{store}, nil
}

func (j *TrialJournal) Load() (Trial, error) { return j.store.Load() }

func (j *TrialJournal) Begin(trial Trial) error { return j.store.CommitPristine(trial) }

func (j *TrialJournal) Advance(expected uint64, next Trial) error {
	if expected == 0 {
		return ErrTrial
	}
	return j.store.Commit(expected, next)
}

func (j *TrialJournal) Close() error { return j.store.Close() }

// ReadTrialClock reads the local Linux boot identity and elapsed boot time,
// including suspension. Wall-clock adjustments cannot extend a trial.
func ReadTrialClock() (TrialClock, error) {
	file, err := os.Open("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return TrialClock{}, ErrTrial
	}
	data, readErr := io.ReadAll(io.LimitReader(file, 38))
	closeErr := file.Close()
	var elapsed unix.Timespec
	if readErr != nil || closeErr != nil || len(data) != 37 || data[36] != '\n' ||
		unix.ClockGettime(unix.CLOCK_BOOTTIME, &elapsed) != nil {
		return TrialClock{}, ErrTrial
	}
	sec, nsec := int64(elapsed.Sec), int64(elapsed.Nsec)
	if sec < 0 || nsec < 0 || nsec >= int64(time.Second) || sec > (math.MaxInt64-nsec)/int64(time.Second) {
		return TrialClock{}, ErrTrial
	}
	now := TrialClock{BootID: strings.TrimSuffix(string(data), "\n"), Elapsed: time.Duration(sec)*time.Second + time.Duration(nsec)}
	if !now.valid() {
		return TrialClock{}, ErrTrial
	}
	return now, nil
}
