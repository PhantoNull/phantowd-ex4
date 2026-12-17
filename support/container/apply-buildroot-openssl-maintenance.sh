#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

# The caller serializes an authenticated Buildroot source tree. Never repair
# individual files or retry an interrupted/mixed maintenance application.
[ "$#" = 2 ] || exit 1
source_dir=$1
current_patch=$2
for directory in "$source_dir" "$source_dir/package" "$source_dir/package/libopenssl"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
done
make_file="$source_dir/package/libopenssl/libopenssl.mk"
hash_file="$source_dir/package/libopenssl/libopenssl.hash"
for file in "$make_file" "$hash_file" "$current_patch"; do
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
done
digest() {
    checksum=$(sha256sum -- "$1")
    printf '%s\n' "${checksum%% *}"
}
if [ "$(digest "$current_patch")" != 3ef5a2a649bf3e4746501e3fb28531ef0091f123f4bfd409ddab93212aff588c ]; then
    echo 'Unknown Buildroot OpenSSL maintenance patch bytes' >&2
    exit 1
fi
patch_count=0
for input in "$source_dir/package/libopenssl/"*.patch; do
    [ -f "$input" ] && [ ! -L "$input" ] || exit 1
    case "${input##*/}" in
        0001-Reproducible-build-do-not-leak-compiler-path.patch)
            expected=dabe2ee1ec9a53b94b43a8974b8f66f145b1d2d7987734cb5da8d066b947084b ;;
        0002-Revert-Fix-static-builds.patch)
            expected=b3d30cc63d85ae8c7a5d780a02eb503e16c17155ae335e2b517730043390ec5b ;;
        0003-Serialize-install-process-to-avoid-multiple-make-dep.patch)
            expected=3d9967848a83e7cce532e9be51189912746369daa7590398228ae8b22658867a ;;
        *) echo 'Unknown Buildroot OpenSSL upstream patch roster' >&2; exit 1 ;;
    esac
    [ "$(digest "$input")" = "$expected" ] || exit 1
    patch_count=$((patch_count + 1))
done
[ "$patch_count" = 3 ] || exit 1
original_make=80be96cc7fff539c3426fb42a64555a165c893ae9e14b76b6c2912de5f7d475a
original_hash=372d49e1a794fe661e22cdafec8c952d601777da229c74a46d000dce51ce995b
current_make=efe70401964de7c7a30d7404e252b6e236a97b14632b5b79412ed64138012ab2
current_hash=dd9bab7a66b9a14f316ccef0ec8143b6b86db253dc8b1c71c3c1dd416945fee6
apply() {
    patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
        --no-backup-if-mismatch --dry-run < "$1" >/dev/null
    patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
        --no-backup-if-mismatch < "$1" >&2
    [ "$(digest "$make_file")" = "$2" ]
    [ "$(digest "$hash_file")" = "$3" ]
}
make_digest=$(digest "$make_file")
hash_digest=$(digest "$hash_file")
case "$make_digest $hash_digest" in
    "$original_make $original_hash")
        apply "$current_patch" "$current_make" "$current_hash"
        result=applied
        ;;
    "$current_make $current_hash")
        result=already-applied
        ;;
    *)
        echo 'Unknown or mixed Buildroot OpenSSL recipe; refusing maintenance patch' >&2
        exit 1
        ;;
esac
printf '%s\n' "$result"
