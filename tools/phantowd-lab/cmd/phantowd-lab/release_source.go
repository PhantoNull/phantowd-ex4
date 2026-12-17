// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"flag"
	"fmt"

	"github.com/PhantoNull/phantowd-ex4/phantowd-lab/releaseverify"
)

func expectedReleaseSourceFlag(flags *flag.FlagSet) *string {
	expected := new(string)
	flags.Func("expected-source-commit", "full Git object ID from the independent build record", func(commit string) error {
		if *expected != "" {
			return errors.New("--expected-source-commit may be supplied once")
		}
		if err := releaseverify.ValidateSourceCommit(commit); err != nil {
			return err
		}
		*expected = commit
		return nil
	})
	return expected
}

func expectedArtifactChecksumsFlag(flags *flag.FlagSet) *string {
	path := new(string)
	flags.Func("expected-artifact-checksums", "independently obtained sha256sum file for the exact artifact set", func(value string) error {
		if *path != "" || value == "" {
			return errors.New("--expected-artifact-checksums requires one file")
		}
		*path = value
		return nil
	})
	return path
}

func readExpectedArtifactChecksums(path string) (*releaseverify.ArtifactChecksums, error) {
	if path == "" {
		return nil, nil
	}
	file, _, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return releaseverify.ReadArtifactChecksums(file)
}

type rc0ReceiptInput struct {
	flag, path, pin string
}

func bindRC0ComparisonReceiptFlags(flags *flag.FlagSet, name string) *rc0ReceiptInput {
	input := &rc0ReceiptInput{flag: "--" + name}
	flags.Func(name, "trusted full RC0 image comparison or research release receipt", func(value string) error {
		if input.path != "" || value == "" {
			return fmt.Errorf("%s requires one file", input.flag)
		}
		input.path = value
		return nil
	})
	flags.Func(name+"-sha256", "independently recorded SHA-256 of the full RC0 receipt", func(pin string) error {
		if input.pin != "" || !validSHA256(pin) {
			return fmt.Errorf("invalid or repeated %s-sha256", input.flag)
		}
		input.pin = pin
		return nil
	})
	return input
}

func (input *rc0ReceiptInput) read() (*releaseverify.RC0ComparisonReceipt, error) {
	if input == nil {
		return nil, nil
	}
	if input.path == "" {
		if input.pin != "" {
			return nil, fmt.Errorf("%s-sha256 requires %s", input.flag, input.flag)
		}
		return nil, nil
	}
	file, _, err := openRegular(input.path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	receipt, err := releaseverify.ReadRC0ComparisonReceipt(file)
	if err != nil {
		return nil, err
	}
	if input.pin != "" && receipt.SHA256() != input.pin {
		return nil, fmt.Errorf("%s differs from the independently recorded SHA-256", input.flag)
	}
	return receipt, nil
}

type releaseBuildFlags struct {
	manifest, source, checksums *string
	comparison                  *rc0ReceiptInput
}

func bindReleaseBuildFlags(flags *flag.FlagSet) releaseBuildFlags {
	manifest := new(string)
	flags.Func("expected-manifest-sha256", "independently recorded SHA-256 of the signed manifest", func(value string) error {
		if *manifest != "" {
			return errors.New("--expected-manifest-sha256 may be supplied once")
		}
		if err := releaseverify.ValidateManifestSHA256(value); err != nil {
			return err
		}
		*manifest = value
		return nil
	})
	return releaseBuildFlags{
		manifest: manifest, source: expectedReleaseSourceFlag(flags), checksums: expectedArtifactChecksumsFlag(flags),
		comparison: bindRC0ComparisonReceiptFlags(flags, "rc0-comparison-receipt"),
	}
}

func (flags releaseBuildFlags) read(model, revision, channel string) (releaseverify.InspectionPrerequisites, *releaseverify.RC0ComparisonReceipt, error) {
	if flags.comparison.path != "" && (*flags.source != "" || *flags.checksums != "") {
		return releaseverify.InspectionPrerequisites{}, nil, errors.New("use either --rc0-comparison-receipt or separate source and checksum expectations")
	}
	receipt, err := flags.comparison.read()
	if err != nil {
		return releaseverify.InspectionPrerequisites{}, nil, err
	}
	if receipt == nil {
		checksums, err := readExpectedArtifactChecksums(*flags.checksums)
		return releaseverify.InspectionPrerequisites{
			ExpectedManifestSHA256: *flags.manifest, ExpectedSourceCommit: *flags.source, ExpectedArtifactChecksums: checksums,
		}, nil, err
	}
	prerequisites, err := receipt.InspectionPrerequisites(model, revision, channel)
	prerequisites.ExpectedManifestSHA256 = *flags.manifest
	return prerequisites, receipt, err
}
