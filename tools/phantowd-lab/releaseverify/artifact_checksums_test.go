// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

package releaseverify

import (
	"fmt"
	"strings"
	"testing"
)

func TestReadArtifactChecksumsRequiresBoundedUniqueFlatRoster(t *testing.T) {
	first := strings.Repeat("a", 64)
	second := strings.Repeat("b", 64)
	row := first + "  first.bin\n"
	text := second + "  second.bin\n" + row
	checksums, err := ReadArtifactChecksums(strings.NewReader(text))
	signed := []Artifact{{Name: "first.bin", SHA256: first}, {Name: "second.bin", SHA256: second}}
	if err != nil || checksums.digest != digest([]byte(text)) || !checksums.matches(signed) {
		t.Fatalf("order-independent roster comparison failed: %v", err)
	}
	if checksums.matches(signed[:1]) {
		t.Fatal("omitted signed payload accepted")
	}
	var tooMany strings.Builder
	for index := 0; index <= maxArtifacts; index++ {
		fmt.Fprintf(&tooMany, "%s  file%d.bin\n", first, index)
	}
	for name, invalid := range map[string]string{
		"empty": "", "duplicate": row + row, "path": first + "  sub/first.bin\n",
		"without newline": strings.TrimSuffix(row, "\n"), "blank row": row + "\n",
		"uppercase":       strings.ToUpper(first) + "  first.bin\n",
		"wrong separator": first + " first.bin\n", "too many": tooMany.String(),
		"oversized": strings.Repeat("a", 64*1024),
	} {
		t.Run(name, func(t *testing.T) {
			if parsed, err := ReadArtifactChecksums(strings.NewReader(invalid)); err == nil || parsed != nil {
				t.Fatal("invalid checksums accepted")
			}
		})
	}
}
