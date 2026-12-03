// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package admincredentials

import (
	"context"
	"math"
	"os"
	"sync"

	"github.com/PhantoNull/phantowd-ex4/phantowd-api/internal/revisionstore"
)

// Store owns a dedicated 0700 directory under trusted parents on a local
// filesystem with flock/rename/fsync support. All writers must honor its
// lifetime lock; do not run it alongside the old setup-only account writer.
// No method creates a directory, resets state, changes a name, or grants a
// session. The caller must independently authorize each credential change.
// A Store must not be copied after construction.
type Store struct {
	mu     sync.Mutex
	engine *revisionstore.Store[Document]
}

// OpenDirectory borrows a trusted startup directory; the Store owns a confined
// clone and its independent lifetime lock. It is not bootstrap reconciliation.
// PendingName is the private file used until the account document is published.
const PendingName = ".accounts.pending"

func OpenDirectory(directory *os.File) (*Store, error) {
	return openDirectory(directory, credentialCodec())
}

// OpenManagedDirectory preserves unpublished evidence for offline review.
// The managed API cannot serve or replace credentials while a stage is present.
func OpenManagedDirectory(directory *os.File) (*Store, error) {
	codec := credentialCodec()
	codec.RefusePending = true
	return openDirectory(directory, codec)
}

// OpenRecoveryDirectory refuses pending and unrecognized entries.
// The caller must authorize any replacement.
func OpenRecoveryDirectory(directory *os.File) (*Store, error) {
	codec := credentialCodec()
	codec.RefuseExtraEntries = true
	return openDirectory(directory, codec)
}

func openDirectory(directory *os.File, codec revisionstore.Codec[Document]) (*Store, error) {
	engine, err := revisionstore.OpenDirectoryWithCodec(directory, codec)
	if err != nil {
		return nil, err
	}
	return &Store{engine: engine}, nil
}

func Open(directory string) (*Store, error) {
	engine, err := revisionstore.OpenWithCodec(directory, credentialCodec())
	if err != nil {
		return nil, err
	}
	return &Store{engine: engine}, nil
}

func credentialCodec() revisionstore.Codec[Document] {
	return revisionstore.Codec[Document]{
		CurrentName: "accounts.json", PendingName: PendingName,
		MaxBytes: MaxBytes, Decode: Decode, Validate: Document.Validate,
		Revision: func(d Document) uint64 { return d.Revision },
	}
}

// Review is a point-in-time credential store observation. It carries no
// account identity, verifier, or authority to initialize or change a store.
type Review struct {
	SchemaVersion int    `json:"schema_version"`
	State         string `json:"state"`
	Revision      uint64 `json:"revision,omitempty"`
}

func ReviewDirectory(ctx context.Context, directory *os.File) (Review, error) {
	observed, err := revisionstore.ObserveBootstrapDirectoryWithCodec(ctx, directory, credentialCodec())
	if err != nil {
		return Review{}, err
	}
	report := Review{SchemaVersion: 1}
	switch observed.Kind {
	case revisionstore.BootstrapEmptyDirectory:
		report.State = "empty-directory"
	case revisionstore.BootstrapPendingEvidence:
		report.State = "pending-evidence"
	case revisionstore.BootstrapValidCurrentPolicy:
		report.State, report.Revision = "current-record", observed.Revision
	case revisionstore.BootstrapInvalidPolicy:
		report.State = "invalid-record"
	case revisionstore.BootstrapUnrecognizedEntries:
		report.State = "unrecognized-entries"
	default:
		return Review{}, revisionstore.ErrReview
	}
	return report, nil
}

// Load never serves a cached verifier. An uncertain publication poisons all
// operations until Close and a successful Open re-establish a sync boundary.
// Returned state is private: do not serialize it into logs or HTTP responses.
func (s *Store) Load() (Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return Document{}, revisionstore.ErrClosed
	}
	return s.engine.Load()
}

func (s *Store) Initialize(username, verifier string) error {
	return s.initialize(username, verifier, false)
}

// InitializePristine starts a new installation only with an empty credential
// directory and independently authorized local provisioning.
func (s *Store) InitializePristine(username, verifier string) error {
	return s.initialize(username, verifier, true)
}

func (s *Store) initialize(username, verifier string, pristine bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	d := Document{Version: Version, Revision: 1, Admin: Account{Username: username, PasswordHash: verifier}}
	if d.Validate() != nil {
		return ErrInvalid
	}
	if pristine {
		return s.engine.CommitPristine(d)
	}
	return s.engine.Commit(0, d)
}

// Replace preserves the administrator identity and publishes exactly one next
// revision. The caller must authorize replacement against the expected
// snapshot. This method accepts a validated verifier, not
// plaintext, and performs no authentication, KDF work, or session revocation.
// Replaying an uncertain response must use Load/reconciliation, never blind
// retries with an updated revision. ErrUncertain must fail authentication
// closed in the controller adapter, not fall back to cached state.
func (s *Store) Replace(expected uint64, verifier string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return revisionstore.ErrClosed
	}
	d, err := s.engine.Load()
	if err != nil {
		return err
	}
	if expected == 0 || expected == math.MaxUint64 || d.Revision != expected {
		return revisionstore.ErrConflict
	}
	if verifier == d.Admin.PasswordHash {
		return ErrInvalid
	}
	d.Version, d.Revision, d.Admin.PasswordHash = Version, expected+1, verifier
	if d.Validate() != nil {
		return ErrInvalid
	}
	return s.engine.Commit(expected, d)
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engine == nil {
		return nil
	}
	err := s.engine.Close()
	s.engine = nil
	return err
}
