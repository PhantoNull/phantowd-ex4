#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

set -eu

case "${1:-}" in
    --lane-source)
        if [ "$#" -ne 4 ]; then
            echo "usage: $0 --lane-source RUN-ID RUN-ATTEMPT {one|two}" >&2
            exit 2
        fi
        mode=source
        run_id=$2
        run_attempt=$3
        lane=$4
        ;;
    --verify-candidate)
        if [ "$#" -ne 6 ]; then
            echo "usage: $0 --verify-candidate BUILD-DIRECTORY RECEIPT RUN-ID RUN-ATTEMPT {one|two}" >&2
            exit 2
        fi
        mode=verify
        left=$2
        receipt=$3
        run_id=$4
        run_attempt=$5
        lane=$6
        ;;
    *)
        mode=full
        if [ "${1:-}" = --compiled ]; then
            mode=compiled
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
        ;;
esac
if [ "$mode" = source ] || [ "$mode" = verify ]; then
    case "$lane" in
        one|two) ;;
        *) echo 'build lane must be one or two' >&2; exit 2 ;;
    esac
fi
for number in "$run_id" "$run_attempt"; do
    case "$number" in
        ''|0*|*[!0123456789]*)
            echo "run ID and attempt must be positive decimal integers" >&2
            exit 2
            ;;
    esac
done

commit=$(git rev-parse --verify 'HEAD^{commit}')
tree=$(git rev-parse --verify "$commit^{tree}")
lane_source() {
    printf '%s\n' format=phantowd-rc0-research-source-v2 "commit=$commit" "tree=$tree" \
        "run_id=$run_id" "run_attempt=$run_attempt" "lane=$1" flashable=no installable=no
}

if [ "$mode" = source ]; then
    lane_source "$lane"
    exit 0
fi

check_lane() {
    if [ ! -d "$1" ] || [ -L "$1" ] || [ ! -f "$1/source.txt" ] || [ -L "$1/source.txt" ] ||
        ! lane_source "$2" | cmp -s -- "$1/source.txt" -; then
        echo "build evidence for lane $2 has a mismatched identity, source or workflow attempt" >&2
        return 1
    fi
}
check_checkout_source() {
    source="$1/source-commit.txt"
    if [ ! -f "$source" ] || [ -L "$source" ] || ! printf '%s\n' "$commit" | cmp -s -- "$source" -; then
        echo "build source commit does not match the checkout: $1" >&2
        return 1
    fi
}

write_full_receipt() {
    checksums=$(cat -- "$1/rc0-armv5/SHA256SUMS") || return 1
    printf '%s\n' format=phantowd-rc0-reproducibility-v2 "commit=$commit" "tree=$tree" \
        "run_id=$run_id" "run_attempt=$run_attempt" lanes=one,two flashable=no installable=no \
        comparison=byte-for-byte sha256sums= "$checksums"
}

comparator="$(dirname "$0")/compare-build-artifacts.sh"
if [ "$mode" = verify ]; then
    if [ ! -f "$receipt" ] || [ -L "$receipt" ]; then
        echo 'a regular full RC0 comparison receipt is required' >&2
        exit 1
    fi
    check_lane "$left" "$lane"
    check_checkout_source "$left"
    sh "$comparator" --verify-one --rc0-with-lane-evidence "$left" >&2
    if ! write_full_receipt "$left" | cmp -s -- "$receipt" -; then
        echo 'candidate does not match the full comparison receipt' >&2
        exit 1
    fi
    printf '%s\n' format=phantowd-rc0-candidate-check-v1 "commit=$commit" "tree=$tree" \
        "run_id=$run_id" "run_attempt=$run_attempt" "lane=$lane" flashable=no installable=no \
        matches_comparison_receipt=yes
    exit 0
fi

# The Linux builder uses an inode comparison to reject directory aliases.
# shellcheck disable=SC3013
if [ "$left" -ef "$right" ]; then
    echo "comparison requires two distinct build directories" >&2
    exit 1
fi

check_lane "$left" one
check_lane "$right" two

if [ "$mode" = compiled ]; then
    validate_compiled_receipt() {
        build=$1
        manifest="$build/rc0-compiled-images.sha256"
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
    # shellcheck disable=SC3013
    if [ "$left/rc0-compiled-images.sha256" -ef "$right/rc0-compiled-images.sha256" ]; then
        echo 'compiled hash manifests share one file object' >&2
        exit 1
    fi
    if ! cmp -s -- "$left/rc0-compiled-images.sha256" "$right/rc0-compiled-images.sha256"; then
        echo 'compiled image hashes differ between the two build lanes' >&2
        exit 1
    fi
    printf '%s\n' format=phantowd-rc0-compiled-image-comparison-v2 \
        "commit=$commit" "tree=$tree" "run_id=$run_id" "run_attempt=$run_attempt" lanes=one,two \
        flashable=no installable=no qemu_qualified=no comparison=sha256-manifests sha256sums=
    cat -- "$left/rc0-compiled-images.sha256"
    exit 0
fi

check_checkout_source "$left"
check_checkout_source "$right"
sh "$comparator" --rc0-with-lane-evidence "$left" "$right" >&2
write_full_receipt "$left"
