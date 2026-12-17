#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

[ "$#" = 2 ] || exit 1
tool="$1/sbin/mke2fs"
version=$2
[ -f "$tool" ] && [ ! -L "$tool" ] && [ -x "$tool" ]
installed=$(LC_ALL=C "$tool" -V 2>&1)
if ! printf '%s\n' "$installed" | awk -v expected="$version" '
    $1 == "mke2fs" && $2 == expected { tool = 1 }
    $1 == "Using" && $2 == "EXT2FS" && $5 == expected { library = 1 }
    END { exit !(tool && library) }
'; then
    printf 'Expected Buildroot host mke2fs and libext2fs %s.\n%s\n' "$version" "$installed" >&2
    exit 1
fi
printf '%s\n' "$installed"
