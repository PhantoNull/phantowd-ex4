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
