#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

set -eu

scope=full
if [ "${1:-}" = --compiled ]; then
    scope=compiled
    shift
fi
if [ "$#" -ne 4 ]; then
    echo "usage: $0 [--compiled] BUILD-A-DIRECTORY BUILD-B-DIRECTORY RUN-ID RUN-ATTEMPT" >&2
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

# The Linux builder uses an inode comparison to reject directory aliases.
# shellcheck disable=SC3013
if [ "$left" -ef "$right" ]; then
    echo "comparison requires two distinct build directories" >&2
    exit 1
fi

commit=$(git rev-parse --verify 'HEAD^{commit}')
tree=$(git rev-parse --verify "$commit^{tree}")
if [ "$scope" = compiled ]; then
    validate_compiled_receipt() {
        build=$1
        source="$build/source.txt"
        manifest="$build/rc0-compiled-images.sha256"
        if [ ! -f "$source" ] || [ -L "$source" ] || ! printf '%s\n' \
            format=phantowd-rc0-research-source-v1 "commit=$commit" "tree=$tree" \
            "run_id=$run_id" "run_attempt=$run_attempt" flashable=no installable=no |
            cmp -s -- "$source" -; then
            echo 'compiled evidence has a mismatched source or workflow attempt' >&2
            return 1
        fi
        if [ ! -f "$manifest" ] || [ -L "$manifest" ] || ! python3 -B - "$manifest" <<'PY'
import re
import sys

names = (b"zImage", b"versatile-pb.dtb", b"rootfs.ext2")
pattern = b"".join(rb"[0-9a-f]{64}  " + re.escape(name) + b"\n" for name in names)
limit = sum(67 + len(name) for name in names)
with open(sys.argv[1], "rb") as manifest:
    if re.fullmatch(pattern, manifest.read(limit + 1)) is None:
        sys.exit(1)
PY
        then
            echo 'compiled image manifest is missing or malformed' >&2
            return 1
        fi
    }
    validate_compiled_receipt "$left"
    validate_compiled_receipt "$right"
    if ! cmp -s -- "$left/rc0-compiled-images.sha256" "$right/rc0-compiled-images.sha256"; then
        echo 'compiled image hashes differ between the two build lanes' >&2
        exit 1
    fi
    printf '%s\n' format=phantowd-rc0-compiled-image-comparison-v1 \
        "commit=$commit" "tree=$tree" "run_id=$run_id" "run_attempt=$run_attempt" \
        flashable=no installable=no qemu_qualified=no comparison=sha256-manifests sha256sums=
    cat -- "$left/rc0-compiled-images.sha256"
    exit 0
fi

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
