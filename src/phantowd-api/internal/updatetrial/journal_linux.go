// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package updatetrial

import (
	"io"
	"os"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

const (
	currentName = "trial.json"
	pendingName = "trial.pending"
	intentName  = "trial.intent"
)

// Journal holds the lifetime lock on a dedicated update trial directory.
// Any entry besides the current record requires review before reuse.
type Journal struct {
	store *revisionstore.Store[Record]
}

// OpenJournal retains its own descriptor to a trusted, separately
// provisioned directory. The caller must qualify the medium and ensure
// that every writer uses the same lock. No trial is created on open.
func OpenJournal(directory *os.File) (*Journal, error) {
	store, err := revisionstore.OpenDirectoryWithCodec(directory, journalCodec())
	if err != nil {
		return nil, err
	}
	return &Journal{store: store}, nil
}

func journalCodec() revisionstore.Codec[Record] {
	return revisionstore.Codec[Record]{
		CurrentName: currentName,
		PendingName: pendingName,
		IntentName:  intentName,
		MaxBytes:    MaxRecordBytes,
		Decode: func(reader io.Reader) (Record, error) {
			data, err := io.ReadAll(io.LimitReader(reader, MaxRecordBytes+1))
			if err != nil {
				return Record{}, err
			}
			return Decode(data)
		},
		Validate:           Record.Validate,
		Revision:           Record.Revision,
		ValidateTransition: ValidateTransition,
		RefusePending:      true,
		RefuseExtraEntries: true,
	}
}

func (j *Journal) Load() (Record, error) { return j.store.Load() }

// Begin publishes the initial trial in a pristine directory. The owner
// independently verifies the staged candidate and fallback.
func (j *Journal) Begin(initial Record) error {
	return j.store.CommitPristine(initial)
}

// Advance validates a compare-and-swap transition on an existing trial.
func (j *Journal) Advance(expected uint64, next Record) error {
	if expected == 0 {
		return ErrTransition
	}
	return j.store.Commit(expected, next)
}

func (j *Journal) Close() error { return j.store.Close() }
