// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package revisionstore provides single-document desired-policy transactions.
// Its Linux backend requires a private, pre-provisioned local directory.
package revisionstore

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"golang.org/x/sys/unix"
)

var (
	ErrNotInitialized = errors.New("share configuration is not initialized")
	ErrConflict       = errors.New("share configuration revision conflict")
	ErrInvalid        = errors.New("invalid share configuration")
	ErrUnsafe         = errors.New("unsafe share configuration storage")
	ErrBusy           = errors.New("share configuration storage is locked")
	ErrIO             = errors.New("share configuration storage I/O failure")
	ErrUncertain      = errors.New("share configuration durability uncertain; close and reopen storage")
	ErrClosed         = errors.New("share configuration storage is closed")
)

// Codec is trusted in-process schema code, not an HTTP-supplied option. Decode
// must enforce the full schema and its size limit; Revision must be pure.
type Codec[T any] struct {
	CurrentName string
	PendingName string
	MaxBytes    int
	Decode      func(io.Reader) (T, error)
	Validate    func(T) error
	Revision    func(T) uint64

	// Optional trusted pure check between decoded states; no mutation, I/O or reentry.
	ValidateTransition func(current, next T) error
	// RefusePending makes any pending entry evidence that requires review.
	// Opening, loading and committing refuse it without reading or deleting it.
	RefusePending bool
	// RefuseExtraEntries reserves the directory for this store. Opening,
	// loading and committing require review if any entry besides CurrentName exists.
	RefuseExtraEntries bool
	// IntentName optionally retains a durable review marker across publication.
	// It requires RefusePending and a third fixed name in the same directory.
	IntentName string
}

func (codec Codec[T]) valid() bool {
	validName := func(name string) bool {
		return len(name) > 0 && len(name) <= 64 && name != "." && name != ".." && filepath.Base(name) == name
	}
	return validName(codec.CurrentName) && validName(codec.PendingName) && codec.CurrentName != codec.PendingName &&
		(codec.IntentName == "" || (codec.RefusePending && validName(codec.IntentName) &&
			codec.IntentName != codec.CurrentName && codec.IntentName != codec.PendingName)) &&
		codec.MaxBytes > 0 && codec.MaxBytes <= 1<<20 && codec.Decode != nil && codec.Validate != nil && codec.Revision != nil
}

// Store holds an exclusive advisory directory lock until Close. All writers
// must use this store, and no other code may modify/replace its directory.
// It is safe for concurrent method calls, but callers must not concurrently
// mutate a Config passed to Commit. It must not be copied after construction.
type Store[T any] struct {
	mu        sync.Mutex
	dir       int
	ready     bool
	closed    bool
	uncertain bool
	noAtime   bool // private owned-policy reads must not update file access time
	io        fileOps
	codec     Codec[T]
}

// These unexported operations allow deterministic syscall-failure tests.
type fileOps struct {
	write   func(*os.File, []byte) (int, error)
	sync    func(*os.File) error
	close   func(*os.File) error
	rename  func(int, string, int, string) error
	syncDir func(int) error
}

func systemOps() fileOps {
	return fileOps{(*os.File).Write, (*os.File).Sync, (*os.File).Close, unix.Renameat, unix.Fsync}
}

// Open does not create the directory or initialize/reset configuration. The
// caller must provision a 0700 directory owned by the effective UID under
// trusted parents on a local filesystem with flock, rename and fsync support.
// No symlink is accepted as the final directory component. Descendant access
// uses fixed names relative to the retained directory descriptor.
func OpenWithCodec[T any](directory string, codec Codec[T]) (*Store[T], error) {
	// Bound the trusted adapter too; no path traversal or unbounded file reads.
	if !codec.valid() {
		return nil, ErrUnsafe
	}
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return nil, ErrUnsafe
	}
	fd, err := unix.Open(directory, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, ErrUnsafe
	}
	return openDescriptorWithCodec(fd, codec, false)
}

// The caller validates its codec and transfers exclusive ownership of fd.
func openDescriptorWithCodec[T any](fd int, codec Codec[T], noAtime bool) (*Store[T], error) {
	s := &Store[T]{dir: fd, ready: true, noAtime: noAtime, io: systemOps(), codec: codec}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		unix.Close(fd)
		return nil, ErrUnsafe
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, ErrIO
	}
	// Refuse corruption; never select a staged document or silently reset it.
	if _, err := s.load(); err != nil && !errors.Is(err, ErrNotInitialized) {
		s.Close()
		return nil, err
	}
	// Re-establish a successful sync boundary when reopening after uncertainty.
	// A valid file alone cannot establish the outcome of a failed directory sync.
	if err := s.syncCurrent(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store[T]) check() error {
	if !s.ready || s.closed {
		return ErrClosed
	}
	if s.uncertain {
		return ErrUncertain
	}
	return nil
}

func (s *Store[T]) openCurrent() (*os.File, error) {
	currentName := s.codec.CurrentName
	var before unix.Stat_t
	err := unix.Fstatat(s.dir, currentName, &before, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil, ErrNotInitialized
	}
	if err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, ErrUnsafe
	}
	flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	if s.noAtime {
		flags |= unix.O_NOATIME
	}
	var fd int
	if s.noAtime {
		fd, err = unix.Openat2(s.dir, currentName, &unix.OpenHow{Flags: uint64(flags),
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	} else {
		fd, err = unix.Openat(s.dir, currentName, flags, 0)
	}
	if errors.Is(err, unix.ENOENT) {
		return nil, ErrNotInitialized
	}
	if err != nil {
		return nil, ErrUnsafe
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG ||
		st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size > int64(s.codec.MaxBytes) ||
		st.Dev != before.Dev || st.Ino != before.Ino {
		unix.Close(fd)
		return nil, ErrUnsafe
	}
	return os.NewFile(uintptr(fd), currentName), nil
}

func (s *Store[T]) syncCurrent() error {
	f, err := s.openCurrent()
	if err != nil && !errors.Is(err, ErrNotInitialized) {
		return err
	}
	if f != nil {
		syncErr := f.Sync()
		closeErr := f.Close()
		if syncErr != nil || closeErr != nil {
			return ErrIO
		}
	}
	if unix.Fsync(s.dir) != nil {
		return ErrIO
	}
	return nil
}

func (s *Store[T]) load() (T, error) {
	var zero T
	if s.codec.RefuseExtraEntries {
		if err := s.checkDirectoryEntries(s.codec.CurrentName); err != nil {
			return zero, err
		}
	} else if s.codec.RefusePending {
		for _, name := range []string{s.codec.PendingName, s.codec.IntentName} {
			if name == "" {
				continue
			}
			var entry unix.Stat_t
			err := unix.Fstatat(s.dir, name, &entry, unix.AT_SYMLINK_NOFOLLOW)
			if err == nil {
				return zero, ErrReview
			}
			if !errors.Is(err, unix.ENOENT) {
				return zero, ErrIO
			}
		}
	}
	f, err := s.openCurrent()
	if err != nil {
		return zero, err
	}
	c, decodeErr := s.codec.Decode(f)
	closeErr := f.Close()
	if decodeErr != nil {
		return zero, ErrInvalid
	}
	if closeErr != nil {
		return zero, ErrIO
	}
	return c, nil
}

// Load returns a newly decoded snapshot. Missing state is distinct from empty
// configured state, corruption and an uncertain previous commit.
func (s *Store[T]) Load() (T, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.check(); err != nil {
		var zero T
		return zero, err
	}
	return s.load()
}

// Commit requires next.Revision == expected+1. expected=0 is initialization,
// allowed only when no current file exists. Success means file sync, rename
// and directory sync all succeeded. It does not mean any NAS service changed.
// On ErrUncertain publication was attempted but durability was not confirmed: do
// not retry or activate services; close, reopen and reconcile the loaded state.
func (s *Store[T]) Commit(expected uint64, next T) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(expected, next, false, nil)
}

// CommitWithPublicationCheck rechecks external authority after syncing the
// replacement and before removing the publication intent. A check failure
// keeps both the durable replacement and the intent for review. The check
// runs under the store lock and must not access the locked directory.
func (s *Store[T]) CommitWithPublicationCheck(expected uint64, next T, check func() error) error {
	if check == nil {
		return ErrInvalid
	}
	return s.CommitWithPublicationDecision(expected, next, func() (*T, error) {
		return nil, check()
	})
}

// CommitWithPublicationDecision allows a trusted check to substitute another
// valid outcome for the same revision before the intent is retired. Both
// outcomes remain protected by the same durable intent until the selected
// record is synced. The decision must not access the locked directory.
func (s *Store[T]) CommitWithPublicationDecision(expected uint64, next T, decide func() (*T, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if decide == nil || s.codec.IntentName == "" {
		return ErrInvalid
	}
	return s.commitLocked(expected, next, false, decide)
}

// CommitPristine publishes revision 1 only in an empty, exclusively locked
// directory. Any preexisting entry requires review. The caller independently
// authorizes first provisioning on the intended medium.
func (s *Store[T]) CommitPristine(next T) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.commitLocked(0, next, true, nil)
}

func (s *Store[T]) commitLocked(expected uint64, next T, pristine bool, decide func() (*T, error)) error {
	if err := s.check(); err != nil {
		return err
	}
	data, persisted, err := s.encodeReplacement(expected, next)
	if err != nil {
		return err
	}
	current, err := s.load()
	if err != nil && !errors.Is(err, ErrNotInitialized) {
		return err
	}
	currentRevision := uint64(0)
	if err == nil {
		currentRevision = s.codec.Revision(current)
	}
	if currentRevision != expected {
		return ErrConflict
	}
	if currentRevision != 0 && s.codec.ValidateTransition != nil &&
		s.codec.ValidateTransition(current, persisted) != nil {
		return ErrInvalid
	}
	var beforeStage error
	if pristine {
		beforeStage = s.checkDirectoryEntries("")
	} else if !s.codec.RefusePending {
		beforeStage = s.discardPending()
	}
	if beforeStage != nil {
		return beforeStage
	}
	if err := s.writeStage(data); err != nil {
		return err
	}
	if s.codec.IntentName != "" {
		if err := s.publishIntent(); err != nil {
			return err
		}
	}
	if err := s.replaceStaged(pristine); err != nil {
		return err
	}
	if decide != nil {
		alternative, err := decide()
		if err != nil {
			return err
		}
		if alternative != nil {
			data, persisted, err := s.encodeReplacement(expected, *alternative)
			if err != nil {
				return err
			}
			if currentRevision != 0 && s.codec.ValidateTransition != nil &&
				s.codec.ValidateTransition(current, persisted) != nil {
				return ErrInvalid
			}
			if err := s.writeStage(data); err != nil {
				return err
			}
			if err := s.replaceStaged(false); err != nil {
				return err
			}
		}
	}
	if s.codec.IntentName != "" {
		// The selected record is durable before we remove the review marker.
		// If removal is interrupted, either the final record or review remains.
		if unix.Unlinkat(s.dir, s.codec.IntentName, 0) != nil || s.io.syncDir(s.dir) != nil {
			s.uncertain = true
			return ErrUncertain
		}
	}
	return nil
}

func (s *Store[T]) encodeReplacement(expected uint64, next T) ([]byte, T, error) {
	var zero T
	if expected == math.MaxUint64 || s.codec.Revision(next) != expected+1 {
		return nil, zero, ErrConflict
	}
	// Bound constructed input before JSON allocation and check the encoded
	// document against the same persistence rules as a future reader.
	if s.codec.Validate(next) != nil {
		return nil, zero, ErrInvalid
	}
	data, err := json.Marshal(next)
	if err != nil || len(data) > s.codec.MaxBytes {
		return nil, zero, ErrInvalid
	}
	persisted, err := s.codec.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, zero, ErrInvalid
	}
	return data, persisted, nil
}

func (s *Store[T]) writeStage(data []byte) error {
	pendingName := s.codec.PendingName
	fd, err := unix.Openat(s.dir, pendingName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrIO
	}
	f := os.NewFile(uintptr(fd), pendingName)
	n, writeErr := s.io.write(f, data)
	var syncErr error
	if writeErr == nil && n == len(data) {
		syncErr = s.io.sync(f)
	}
	closeErr := s.io.close(f)
	// Retain an unsuccessful stage. Pristine enrollment never discards it.
	if writeErr != nil || n != len(data) || syncErr != nil || closeErr != nil {
		return ErrIO
	}
	return nil
}

func (s *Store[T]) replaceStaged(pristine bool) error {
	currentName, pendingName := s.codec.CurrentName, s.codec.PendingName
	var err error
	if pristine {
		err = unix.Renameat2(s.dir, pendingName, s.dir, currentName, unix.RENAME_NOREPLACE)
	} else {
		err = s.io.rename(s.dir, pendingName, s.dir, currentName)
	}
	if err != nil {
		s.uncertain = true
		return ErrUncertain
	}
	if s.io.syncDir(s.dir) != nil {
		s.uncertain = true
		return ErrUncertain
	}
	return nil
}

func (s *Store[T]) publishIntent() error {
	fd, err := unix.Openat(s.dir, s.codec.IntentName,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return ErrIO
	}
	syncErr := unix.Fsync(fd)
	closeErr := unix.Close(fd)
	if syncErr != nil || closeErr != nil || s.io.syncDir(s.dir) != nil {
		return ErrIO
	}
	return nil
}

// checkDirectoryEntries accepts only the given names. An empty allowed name
// requires a pristine directory.
func (s *Store[T]) checkDirectoryEntries(allowedNames ...string) error {
	fd, err := unix.Openat2(s.dir, ".", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOATIME,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_XDEV | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return ErrIO
	}
	dir := os.NewFile(uintptr(fd), "revision-store-directory")
	limit := len(allowedNames) + 1
	names, readErr := dir.Readdirnames(limit)
	if len(names) < limit && readErr == nil {
		var extra []string
		extra, readErr = dir.Readdirnames(1)
		names = append(names, extra...)
	}
	if closeErr := dir.Close(); closeErr != nil {
		return ErrIO
	}
	if len(names) >= limit {
		return ErrReview
	}
	for _, name := range names {
		if !slices.Contains(allowedNames, name) {
			return ErrReview
		}
	}
	if !errors.Is(readErr, io.EOF) {
		return ErrIO
	}
	return nil
}

// Only the reserved, validated pending file is disposable in a normal commit.
func (s *Store[T]) discardPending() error {
	pending := s.codec.PendingName
	var st unix.Stat_t
	err := unix.Fstatat(s.dir, pending, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return ErrIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 ||
		st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return ErrUnsafe
	}
	if unix.Unlinkat(s.dir, pending, 0) != nil {
		return ErrIO
	}
	return nil
}

// Close releases the directory and its lock. It is idempotent.
func (s *Store[T]) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ready || s.closed {
		return nil
	}
	s.closed = true
	if unix.Close(s.dir) != nil {
		return ErrIO
	}
	return nil
}
