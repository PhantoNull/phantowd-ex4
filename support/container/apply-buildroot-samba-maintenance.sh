#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

[ "$#" = 2 ] || exit 1
source_dir=$1
patch_file=$2
package_dir="$source_dir/package/samba4"
make_file="$package_dir/samba4.mk"
hash_file="$package_dir/samba4.hash"
heimdal="$package_dir/0001-build-find-pre-built-heimdal-build-tools-in-case-of-.patch"
ldap="$package_dir/0002-ldap_message_test.c-include-stdint.h-before-cmoka.h.patch"
for directory in "$source_dir" "$source_dir/package" "$package_dir"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
done
for file in "$make_file" "$hash_file" "$heimdal" "$patch_file"; do
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
done

digest() {
    checksum=$(sha256sum -- "$1")
    printf '%s\n' "${checksum%% *}"
}
[ "$(digest "$patch_file")" = e5e8984753ef8d6c24f771bb4946cbefbc5dea5c073a0c008c1bf3ddef8e7e5a ] || {
    echo 'Unknown Buildroot Samba maintenance patch bytes' >&2
    exit 1
}

original_make=0a36e55f7321aefe3b741456a6af85693b223635f7b98825923718f0007fae44
original_json_make=a9152d14c5fed05829bdadc6dbfbdcc0305e4e7a7c13b6ba91103d7265af25ac
original_hash=6c039c930773072f66e2ac513bb7dd0fb13edf1d59eaca133de694dc01e6ab81
original_heimdal=3256203589fd6765deefacdfd2a610e4ca70a82bb10ee326927d471a89c43b22
original_ldap=e4060570ea376bacf13397272168320ab01f3a2c5e0a9c4f680488eae99125e4
current_make=572d35783a2c23685a421d653223f9a06a15e9f517f6fdf5aa8b9b4265a1166a
current_json_make=1bdfb549ce78579aa4b6446cbaf87f6e41e0d47c04c05cfd11192a455ccd063e
current_hash=dd5e14a9c74e643868f1be95eb443679bfb006408cf9aa62364a3ca9f74453ec
current_heimdal=5b11b042503e5f03c6b697315bda80a0a48863f5355f225b63d382893e4f7bd7

make_digest=$(digest "$make_file")
hash_digest=$(digest "$hash_file")
heimdal_digest=$(digest "$heimdal")
case "$make_digest $hash_digest $heimdal_digest" in
    "$original_make $original_hash $original_heimdal" | "$original_json_make $original_hash $original_heimdal")
        [ -f "$ldap" ] && [ ! -L "$ldap" ] && [ "$(digest "$ldap")" = "$original_ldap" ] || exit 1
        expected_make=$current_make
        if [ "$make_digest" = "$original_json_make" ]; then
            expected_make=$current_json_make
        fi
        patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
            --no-backup-if-mismatch --dry-run < "$patch_file" >/dev/null
        patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
            --no-backup-if-mismatch < "$patch_file" >&2
        result=applied
        ;;
    "$current_make $current_hash $current_heimdal" | "$current_json_make $current_hash $current_heimdal")
        expected_make=$make_digest
        result=already-applied
        ;;
    *)
        echo 'Unknown or mixed Buildroot Samba recipe' >&2
        exit 1
        ;;
esac
[ "$(digest "$make_file")" = "$expected_make" ]
[ "$(digest "$hash_file")" = "$current_hash" ]
[ "$(digest "$heimdal")" = "$current_heimdal" ]
[ ! -e "$ldap" ] && [ ! -L "$ldap" ] || exit 1
printf '%s\n' "$result"
