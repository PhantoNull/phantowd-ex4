// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
)

func expectedReleaseKeyIDFlag(flags *flag.FlagSet) *string {
	expected := new(string)
	flags.Func("expected-key-id", "independently trusted sha256:<lowercase hex> fingerprint", func(id string) error {
		if *expected != "" {
			return errors.New("--expected-key-id may be supplied once")
		}
		raw, ok := strings.CutPrefix(id, "sha256:")
		if !ok || len(raw) != 2*sha256.Size || strings.ToLower(raw) != raw {
			return errors.New("invalid --expected-key-id fingerprint")
		}
		if _, err := hex.DecodeString(raw); err != nil {
			return errors.New("invalid --expected-key-id fingerprint")
		}
		*expected = id
		return nil
	})
	return expected
}

func readTrustedReleaseKey(path, expectedID string) (ed25519.PublicKey, error) {
	file, size, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if size != ed25519.PublicKeySize {
		return nil, errors.New("trusted Ed25519 public key must be exactly 32 bytes")
	}
	key, err := io.ReadAll(io.LimitReader(file, ed25519.PublicKeySize+1))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("cannot read trusted Ed25519 public key")
	}
	if expectedID != "" && expectedID != fmt.Sprintf("sha256:%x", sha256.Sum256(key)) {
		return nil, errors.New("trusted public key does not match --expected-key-id")
	}
	return key, nil
}
