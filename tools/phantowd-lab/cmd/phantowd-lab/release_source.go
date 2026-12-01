// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package main

import (
	"errors"
	"flag"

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

func rc0ComparisonReceiptFlag(flags *flag.FlagSet) *string {
	path := new(string)
	bindRC0ComparisonReceiptFlag(flags, "rc0-comparison-receipt", path)
	return path
}

func bindRC0ComparisonReceiptFlag(flags *flag.FlagSet, name string, path *string) {
	flags.Func(name, "trusted full RC0 image comparison or research release receipt", func(value string) error {
		if *path != "" || value == "" {
			return errors.New("--" + name + " requires one file")
		}
		*path = value
		return nil
	})
}

func readRC0ComparisonReceipt(path string) (*releaseverify.RC0ComparisonReceipt, error) {
	if path == "" {
		return nil, nil
	}
	file, _, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return releaseverify.ReadRC0ComparisonReceipt(file)
}

type releaseBuildFlags struct {
	source, checksums, comparison *string
}

func bindReleaseBuildFlags(flags *flag.FlagSet) releaseBuildFlags {
	return releaseBuildFlags{
		source: expectedReleaseSourceFlag(flags), checksums: expectedArtifactChecksumsFlag(flags),
		comparison: rc0ComparisonReceiptFlag(flags),
	}
}

func (flags releaseBuildFlags) read(model, revision, channel string) (releaseverify.InspectionPrerequisites, string, error) {
	if *flags.comparison == "" {
		checksums, err := readExpectedArtifactChecksums(*flags.checksums)
		return releaseverify.InspectionPrerequisites{
			ExpectedSourceCommit: *flags.source, ExpectedArtifactChecksums: checksums,
		}, "", err
	}
	if *flags.source != "" || *flags.checksums != "" {
		return releaseverify.InspectionPrerequisites{}, "", errors.New("use either --rc0-comparison-receipt or separate source and checksum expectations")
	}
	receipt, err := readRC0ComparisonReceipt(*flags.comparison)
	if err != nil {
		return releaseverify.InspectionPrerequisites{}, "", err
	}
	prerequisites, err := receipt.InspectionPrerequisites(model, revision, channel)
	return prerequisites, receipt.SHA256(), err
}
