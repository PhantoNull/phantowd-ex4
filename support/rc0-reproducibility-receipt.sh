#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

set -eu

if [ "$#" -ne 4 ]; then
    echo "usage: $0 BUILD-A-DIRECTORY BUILD-B-DIRECTORY RUN-ID RUN-ATTEMPT" >&2
    exit 2
fi

left=$1
right=$2
run_id=$3
run_attempt=$4
for number in "$run_id" "$run_attempt"; do
    case "$number" in
        ''|0*|*[!0123456789]*)
            echo "run ID and attempt must be positive decimal integers" >&2
            exit 2
            ;;
    esac
done

if [ "$left" -ef "$right" ]; then
    echo "comparison requires two distinct build directories" >&2
    exit 1
fi

commit=$(git rev-parse --verify 'HEAD^{commit}')
tree=$(git rev-parse --verify "$commit^{tree}")
for build in "$left" "$right"; do
    source="$build/source-commit.txt"
    if [ ! -f "$source" ] || [ -L "$source" ] || ! printf '%s\n' "$commit" | cmp -s -- "$source" -; then
        echo "build source commit does not match the checkout: $build" >&2
        exit 1
    fi
done

sh "$(dirname "$0")/compare-build-artifacts.sh" --rc0 "$left" "$right" >&2
checksums=$(cat -- "$left/rc0-armv5/SHA256SUMS")
printf '%s\n' format=phantowd-rc0-reproducibility-v1 "commit=$commit" "tree=$tree" \
    "run_id=$run_id" "run_attempt=$run_attempt" flashable=no installable=no \
    comparison=byte-for-byte sha256sums= "$checksums"
