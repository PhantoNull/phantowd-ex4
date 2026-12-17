// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"io"
	"path/filepath"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/releaseverify"
)

type fallbackFlags struct {
	directory, pin, keyPath, keyID string
	comparison                     *rc0ReceiptInput
	nativeXZ                       bool
}

func (f *fallbackFlags) bind(flags *flag.FlagSet) {
	flags.Func("fallback-bundle", "local directory holding the approved fallback manifest, signature and payloads", func(directory string) error {
		if directory == "" || f.directory != "" {
			return errors.New("--fallback-bundle requires one nonempty directory")
		}
		f.directory = directory
		return nil
	})
	flags.Func("expected-fallback-manifest", "independently recorded SHA-256 of the exact fallback manifest", func(pin string) error {
		if f.pin != "" {
			return errors.New("--expected-fallback-manifest may be supplied once")
		}
		if err := releaseverify.ValidateFallbackPin(pin); err != nil {
			return err
		}
		f.pin = pin
		return nil
	})
	flags.Func("fallback-public-key", "separately approved raw Ed25519 public key for the fallback", func(path string) error {
		if path == "" || f.keyPath != "" {
			return errors.New("--fallback-public-key requires one nonempty path")
		}
		f.keyPath = path
		return nil
	})
	bindExpectedReleaseKeyID(flags, "expected-fallback-key-id", &f.keyID)
	f.comparison = bindRC0ComparisonReceiptFlags(flags, "fallback-rc0-comparison-receipt")
	flags.BoolVar(&f.nativeXZ, "native-fallback", false, "select the verified RC0 SquashFS fallback for the QEMU trial")
}

func (f fallbackFlags) validate(currentVersion string, stage bool) error {
	if (f.keyPath == "") != (f.keyID == "") {
		return errors.New("--fallback-public-key and --expected-fallback-key-id must be supplied together")
	}
	if !f.nativeXZ && f.directory == "" && f.pin == "" && f.keyPath == "" &&
		(f.comparison == nil || f.comparison.path == "" && f.comparison.pin == "") {
		return nil
	}
	if f.directory == "" || f.pin == "" || currentVersion == "" || !stage {
		return errors.New("fallback rehearsal requires --fallback-bundle, --expected-fallback-manifest, --current-version and --verify-staging")
	}
	if f.nativeXZ && (f.comparison == nil || f.comparison.path == "" || f.comparison.pin == "") {
		return errors.New("--native-fallback requires a pinned fallback RC0 comparison receipt")
	}
	return nil
}

func (f fallbackFlags) preview(ctx context.Context, manifest, signature io.Reader, key, fallbackKey ed25519.PublicKey, artifacts, model, revision, channel string, prerequisites releaseverify.InspectionPrerequisites, comparison *releaseverify.RC0ComparisonReceipt, stage bool) (releaseverify.InstallationPreview, error) {
	if f.directory == "" {
		return releaseverify.PreviewInstallationContext(ctx, manifest, signature, key, artifacts, model, revision, channel, prerequisites, stage)
	}
	fallbackManifest, _, err := openRegular(filepath.Join(f.directory, releaseverify.ManifestFilename))
	if err != nil {
		return releaseverify.InstallationPreview{}, err
	}
	defer fallbackManifest.Close()
	fallbackSignature, size, err := openRegular(filepath.Join(f.directory, releaseverify.SignatureFilename))
	if err != nil {
		return releaseverify.InstallationPreview{}, err
	}
	defer fallbackSignature.Close()
	if size != ed25519.SignatureSize {
		return releaseverify.InstallationPreview{}, errors.New("fallback detached Ed25519 signature must be exactly 64 bytes")
	}
	return releaseverify.PreviewUpgradeWithFallbackContext(ctx, manifest, signature, key, artifacts, model, revision, channel, prerequisites,
		releaseverify.FallbackInput{
			Manifest: fallbackManifest, Signature: fallbackSignature, PublicKey: fallbackKey,
			ArtifactDirectory: f.directory, ExpectedManifestSHA256: f.pin, RC0ComparisonReceipt: comparison,
			NativeXZ: f.nativeXZ,
		})
}
