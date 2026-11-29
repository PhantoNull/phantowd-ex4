#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

# The caller serializes an authenticated Buildroot source tree. This helper
# recognizes a complete upstream, previous, or current recipe pair.
[ "$#" = 3 ] || exit 1
source_dir=$1
previous_patch=$2
current_patch=$3
for directory in "$source_dir" "$source_dir/package" "$source_dir/package/go"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
done
make_file="$source_dir/package/go/go.mk"
hash_file="$source_dir/package/go/go.hash"
for file in "$make_file" "$hash_file" "$previous_patch" "$current_patch"; do
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
done
digest() {
    checksum=$(sha256sum -- "$1")
    printf '%s\n' "${checksum%% *}"
}
if [ "$(digest "$previous_patch")" != f0db70a80d256011a98c014a64787e38daeca54229d0edebe4c6297c44cbe014 ] ||
    [ "$(digest "$current_patch")" != f03b2de5058c0a29276b59bfe386812b2d428c216a12de9d69dd00b0828470ec ]; then
    echo 'Unknown Buildroot Go maintenance patch bytes' >&2
    exit 1
fi
original_make=e8317542fe0b1eeda5654e6c3bb37c62b42e45004eb0a7a6ebc05408f540b3d1
original_hash=3309fcb7fd8818a029b2e8d1b7f9051d501c0c44cc1a73d47a42421cb258ef37
previous_make=6168d0cfa8f4d0ad9ad021afcbc2f52e36ce8dfd6814b5fddca6946375f60bc2
previous_hash=bab632d7977da6cc98c7fd88ea752d2cbe32954b1df37a88a4d3cd20ad5cada2
current_make=ea468342aac6c893530eee63e6dec6064720e2d2612bd1d0917b2d6c5d56ff08
current_hash=5cbc0381f518e75c694387da68f79f734dab705ce287f938897e8bd70a2775db
apply() {
    patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
        --no-backup-if-mismatch --dry-run < "$1" >/dev/null
    patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
        --no-backup-if-mismatch < "$1" >&2
}
make_digest=$(digest "$make_file")
hash_digest=$(digest "$hash_file")
case "$make_digest $hash_digest" in
    "$original_make $original_hash")
        apply "$previous_patch"
        [ "$(digest "$make_file")" = "$previous_make" ]
        [ "$(digest "$hash_file")" = "$previous_hash" ]
        apply "$current_patch"
        result=applied
        ;;
    "$previous_make $previous_hash")
        apply "$current_patch"
        result=upgraded
        ;;
    "$current_make $current_hash")
        result=already-applied
        ;;
    *)
        echo 'Unknown or mixed Buildroot Go recipe; refusing maintenance patch' >&2
        exit 1
        ;;
esac
[ "$(digest "$make_file")" = "$current_make" ]
[ "$(digest "$hash_file")" = "$current_hash" ]
printf '%s\n' "$result"
