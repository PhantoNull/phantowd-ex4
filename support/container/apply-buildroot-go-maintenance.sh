#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

# The caller owns and serializes the authenticated Buildroot 2025.02.20 tree.
[ "$#" = 2 ] || exit 1
source_dir=$1
maintenance_patch=$2
go_dir="$source_dir/package/go"
make_file="$go_dir/go.mk"
hash_file="$go_dir/go.hash"
for directory in "$source_dir" "$source_dir/package" "$go_dir"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
done
for file in "$make_file" "$hash_file" "$maintenance_patch"; do
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
done
digest() {
    checksum=$(sha256sum -- "$1")
    printf '%s\n' "${checksum%% *}"
}
if [ "$(digest "$maintenance_patch")" != ecd8bab309a71edb86152b5e9110a1415bfd3f8295af76699457a156d08abaa9 ]; then
    echo 'Unknown Buildroot Go maintenance patch bytes' >&2
    exit 1
fi

original_make=c4df165328c2591e506565cb2170c1766775b4d4a48c39d23d78c1b5dbe12664
original_hash=5011256cac2ea09c7f569636c9c583107ea5365bbe9dc75f709bf8468120d647
current_make=916c4bc8b1e230aa6ce1d90d30171381140e769f6598d924301580d63c2456f6
current_hash=17fad53a62276ed3dbeb6f4c1409880d7c65d6eaac63a8bf3f4165cdb90d7330
case "$(digest "$make_file") $(digest "$hash_file")" in
    "$original_make $original_hash")
        patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
            --no-backup-if-mismatch --dry-run < "$maintenance_patch" >/dev/null
        patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
            --no-backup-if-mismatch < "$maintenance_patch" >&2
        [ "$(digest "$make_file")" = "$current_make" ]
        [ "$(digest "$hash_file")" = "$current_hash" ]
        printf '%s\n' applied
        ;;
    "$current_make $current_hash")
        printf '%s\n' already-applied
        ;;
    *)
        echo 'Unknown or mixed Buildroot Go recipe; refusing maintenance patch' >&2
        exit 1
        ;;
esac
