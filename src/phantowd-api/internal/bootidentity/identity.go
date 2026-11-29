// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

// Package bootidentity handles the canonical Linux kernel boot identifier.
package bootidentity

import "strings"

// Valid accepts the nonzero, lowercase, hyphenated kernel representation.
func Valid(id string) bool {
	return len(id) == 36 && id[8] == '-' && id[13] == '-' && id[18] == '-' && id[23] == '-' &&
		strings.Count(id, "-") == 4 && strings.Trim(id, "0123456789abcdef-") == "" &&
		strings.Trim(id, "0-") != ""
}
