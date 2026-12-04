// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

//go:build linux && qemu

package revisionstore

// PauseBeforeRenameForQEMU holds a disposable fixture writer just before
// rename. The update trial uses it after syncing its stage and intent.
func (s *Store[T]) PauseBeforeRenameForQEMU(hold func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rename := s.io.rename
	s.io.rename = func(oldDir int, oldName string, newDir int, newName string) error {
		hold()
		return rename(oldDir, oldName, newDir, newName)
	}
}

// PauseAfterRenameForQEMU installs a barrier for a disposable fixture writer.
// The barrier runs after rename succeeds and before the directory is synced.
func (s *Store[T]) PauseAfterRenameForQEMU(hold func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rename := s.io.rename
	s.io.rename = func(oldDir int, oldName string, newDir int, newName string) error {
		if err := rename(oldDir, oldName, newDir, newName); err != nil {
			return err
		}
		hold()
		return nil
	}
}
