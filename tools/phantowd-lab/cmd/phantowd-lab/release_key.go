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

func bindExpectedReleaseKeyID(flags *flag.FlagSet, name string, expected *string) {
	flags.Func(name, "independently trusted sha256:<lowercase hex> fingerprint", func(id string) error {
		if *expected != "" {
			return fmt.Errorf("--%s may be supplied once", name)
		}
		raw, ok := strings.CutPrefix(id, "sha256:")
		if !ok || !validSHA256(raw) {
			return fmt.Errorf("invalid --%s fingerprint", name)
		}
		*expected = id
		return nil
	})
}

func validSHA256(digest string) bool {
	if len(digest) != sha256.Size*2 || digest != strings.ToLower(digest) {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

func readTrustedReleaseKey(path, expectedID, expectedIDFlag string) (ed25519.PublicKey, error) {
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
		return nil, fmt.Errorf("trusted public key does not match --%s", expectedIDFlag)
	}
	return key, nil
}
