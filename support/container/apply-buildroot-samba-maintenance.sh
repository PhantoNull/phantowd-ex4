#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

[ "$#" = 3 ] || exit 1
source_dir=$1
previous_patch=$2
current_patch=$3
package_dir="$source_dir/package/samba4"
make_file="$package_dir/samba4.mk"
hash_file="$package_dir/samba4.hash"
heimdal="$package_dir/0001-build-find-pre-built-heimdal-build-tools-in-case-of-.patch"
ldap="$package_dir/0002-ldap_message_test.c-include-stdint.h-before-cmoka.h.patch"
for directory in "$source_dir" "$source_dir/package" "$package_dir"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
done
for file in "$make_file" "$hash_file" "$heimdal" "$previous_patch" "$current_patch"; do
    [ -f "$file" ] && [ ! -L "$file" ] || exit 1
done

digest() {
    checksum=$(sha256sum -- "$1")
    printf '%s\n' "${checksum%% *}"
}
if [ "$(digest "$previous_patch")" != e5e8984753ef8d6c24f771bb4946cbefbc5dea5c073a0c008c1bf3ddef8e7e5a ] ||
    [ "$(digest "$current_patch")" != 29d5fdec136d990dbd7b966976cb332d729497cbc96bf97659dd54af77a44658 ]; then
    echo 'Unknown Buildroot Samba maintenance patch bytes' >&2
    exit 1
fi

original_make=0a36e55f7321aefe3b741456a6af85693b223635f7b98825923718f0007fae44
original_json_make=a9152d14c5fed05829bdadc6dbfbdcc0305e4e7a7c13b6ba91103d7265af25ac
original_hash=6c039c930773072f66e2ac513bb7dd0fb13edf1d59eaca133de694dc01e6ab81
original_heimdal=3256203589fd6765deefacdfd2a610e4ca70a82bb10ee326927d471a89c43b22
original_ldap=e4060570ea376bacf13397272168320ab01f3a2c5e0a9c4f680488eae99125e4
previous_make=572d35783a2c23685a421d653223f9a06a15e9f517f6fdf5aa8b9b4265a1166a
previous_json_make=1bdfb549ce78579aa4b6446cbaf87f6e41e0d47c04c05cfd11192a455ccd063e
previous_hash=dd5e14a9c74e643868f1be95eb443679bfb006408cf9aa62364a3ca9f74453ec
current_make=03d9ed63fb929d65daf3e38316c69acbde039591c3e3224cca01bfec2a209223
current_json_make=98c43527637477ce5e75cfd6232f9abd339f4d2b54b402d66e05b2467fd194e8
current_hash=6a7eedcccb63793e8be80e3a951458077001e0c9e5c2cafec7281a42c8cdefeb
current_heimdal=5b11b042503e5f03c6b697315bda80a0a48863f5355f225b63d382893e4f7bd7

apply() {
    patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
        --no-backup-if-mismatch --dry-run < "$1" >/dev/null
    patch --directory "$source_dir" --strip=1 --fuzz=0 --forward --batch \
        --no-backup-if-mismatch < "$1" >&2
    [ "$(digest "$make_file")" = "$2" ]
    [ "$(digest "$hash_file")" = "$3" ]
    [ "$(digest "$heimdal")" = "$current_heimdal" ]
    [ ! -e "$ldap" ] && [ ! -L "$ldap" ]
}

make_digest=$(digest "$make_file")
hash_digest=$(digest "$hash_file")
heimdal_digest=$(digest "$heimdal")
case "$make_digest $hash_digest $heimdal_digest" in
    "$original_make $original_hash $original_heimdal" | "$original_json_make $original_hash $original_heimdal")
        [ -f "$ldap" ] && [ ! -L "$ldap" ] && [ "$(digest "$ldap")" = "$original_ldap" ] || exit 1
        intermediate_make=$previous_make
        expected_make=$current_make
        if [ "$make_digest" = "$original_json_make" ]; then
            intermediate_make=$previous_json_make
            expected_make=$current_json_make
        fi
        apply "$previous_patch" "$intermediate_make" "$previous_hash"
        apply "$current_patch" "$expected_make" "$current_hash"
        result=applied
        ;;
    "$previous_make $previous_hash $current_heimdal" | "$previous_json_make $previous_hash $current_heimdal")
        [ ! -e "$ldap" ] && [ ! -L "$ldap" ] || exit 1
        expected_make=$current_make
        if [ "$make_digest" = "$previous_json_make" ]; then
            expected_make=$current_json_make
        fi
        apply "$current_patch" "$expected_make" "$current_hash"
        result=upgraded
        ;;
    "$current_make $current_hash $current_heimdal" | "$current_json_make $current_hash $current_heimdal")
        [ ! -e "$ldap" ] && [ ! -L "$ldap" ] || exit 1
        result=already-applied
        ;;
    *)
        echo 'Unknown or mixed Buildroot Samba recipe' >&2
        exit 1
        ;;
esac
printf '%s\n' "$result"
