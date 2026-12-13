#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

[ "$#" = 2 ] || exit 1
source_dir=$1
patch_file=$2
package="$source_dir/package/e2fsprogs"
for directory in "$source_dir" "$source_dir/package" "$package"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
done
recipe="$package/e2fsprogs.mk"
hash_file="$package/e2fsprogs.hash"
for file in "$recipe" "$hash_file" "$patch_file"; do
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
done
set -- "$package/"*.patch
if [ "$#" != 1 ] || [ -e "$1" ] || [ -L "$1" ]; then
    echo 'Unexpected patches in the Buildroot e2fsprogs package' >&2
    exit 1
fi

digest() {
    checksum=$(sha256sum -- "$1")
    printf '%s\n' "${checksum%% *}"
}

if [ "$(digest "$patch_file")" != 06e4430544ad3b483375ac5058943f295bb78f66a2153a345623ac056d44ee00 ]; then
    echo 'Unexpected Buildroot e2fsprogs maintenance patch' >&2
    exit 1
fi
original_recipe=2cf9fac9fcc7b7ef3d476024fe8789e2a68330f91ac4df1d278e71670d1e322e
original_hash=6cfe9b8f9c268313b8660b3966da5fdda26fefec0489e68fcf10f15d6276ef79
updated_recipe=14c96d30735fa22ca63470a89ea0ad6e1b02fe9f5a18617e7bf4c0eb8292f68b
updated_hash=7bd82648ac8ad25473626a79724282d2a555f8199383ddb0061c1f3731905e7d
case "$(digest "$recipe") $(digest "$hash_file")" in
    "$original_recipe $original_hash")
        patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
            --no-backup-if-mismatch --dry-run < "$patch_file" >/dev/null
        patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
            --no-backup-if-mismatch < "$patch_file" >&2
        [ "$(digest "$recipe")" = "$updated_recipe" ]
        [ "$(digest "$hash_file")" = "$updated_hash" ]
        printf '%s\n' applied
        ;;
    "$updated_recipe $updated_hash") printf '%s\n' already-applied ;;
    *) echo 'Unknown or mixed Buildroot e2fsprogs recipe' >&2; exit 1 ;;
esac
