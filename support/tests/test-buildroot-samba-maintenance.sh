#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

source_dir=${1:?Buildroot source required}
root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
patch_dir="$root/support/buildroot-patches/2025.02.18"
previous="$patch_dir/0007-samba4-4.25.1-maintenance.patch"
maintenance="$patch_dir/0009-samba4-4.25.3-maintenance.patch"
json="$patch_dir/0002-samba4-json-without-ad-dc.patch"
helper="$root/support/container/apply-buildroot-samba-maintenance.sh"
json_helper="$root/support/container/apply-buildroot-samba-json-patch.sh"
work=$(mktemp -d "${TMPDIR:-/tmp}/phantowd-samba-maintenance.XXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM

mkdir -p "$work/original/package"
cp -a "$source_dir/package/samba4" "$work/original/package/samba4"
original="$work/original/package/samba4"
reverse_patch() {
    patch --directory "$work/original" --strip=1 --fuzz=0 --reverse \
        --batch --no-backup-if-mismatch < "$1" >/dev/null
}
if grep -Fx 'SAMBA4_VERSION = 4.25.3' "$original/samba4.mk" >/dev/null; then
    [ "$(sh "$helper" "$work/original" "$previous" "$maintenance")" = already-applied ]
    reverse_patch "$maintenance"
fi
if grep -Fx 'SAMBA4_VERSION = 4.25.1' "$original/samba4.mk" >/dev/null; then
    reverse_patch "$previous"
fi
if grep -Fx 'SAMBA4_CONF_OPTS += --without-ad-dc --with-json' "$original/samba4.mk" >/dev/null; then
    reverse_patch "$json"
fi

cp -a "$work/original" "$work/fresh"
cp -a "$work/original" "$work/cached"
[ "$(sh "$helper" "$work/fresh" "$previous" "$maintenance")" = applied ]
[ "$(sh "$helper" "$work/fresh" "$previous" "$maintenance")" = already-applied ]
sh "$json_helper" "$work/fresh" "$json" >/dev/null
sh "$json_helper" "$work/cached" "$json" >/dev/null
[ "$(sh "$helper" "$work/cached" "$previous" "$maintenance")" = applied ]
[ "$(sh "$helper" "$work/cached" "$previous" "$maintenance")" = already-applied ]
diff -qr "$work/fresh/package/samba4" "$work/cached/package/samba4"
grep -F -- '--libdir=/usr/lib \' "$work/fresh/package/samba4/samba4.mk" >/dev/null
for recipe in previous-json previous-default; do
    cp -a "$work/original" "$work/$recipe"
    patch --directory "$work/$recipe" --strip=1 --fuzz=0 --forward \
        --batch --no-backup-if-mismatch < "$previous" >/dev/null
done
sh "$json_helper" "$work/previous-json" "$json" >/dev/null
cp -a "$work/previous-json" "$work/previous-with-ldap"
for recipe in previous-json previous-default; do
    [ "$(sh "$helper" "$work/$recipe" "$previous" "$maintenance")" = upgraded ]
    sh "$json_helper" "$work/$recipe" "$json" >/dev/null
    diff -qr "$work/fresh/package/samba4" "$work/$recipe/package/samba4"
done

snapshot() {
    (cd "$1" && {
        find . -printf '%y %p %l\n' | LC_ALL=C sort
        find . -type f -exec sha256sum -- {} + | LC_ALL=C sort
    })
}
refuse() {
    before=$(snapshot "$1")
    if sh "$helper" "$1" "$previous" "$2" >/dev/null 2>&1; then
        echo 'Samba maintenance accepted an invalid recipe' >&2
        exit 1
    fi
    [ "$before" = "$(snapshot "$1")" ]
}
cp -a "$work/original" "$work/mixed"
cp "$work/fresh/package/samba4/samba4.hash" "$work/mixed/package/samba4/"
refuse "$work/mixed" "$maintenance"
cp "$original/0002-ldap_message_test.c-include-stdint.h-before-cmoka.h.patch" "$work/cached/package/samba4/"
refuse "$work/cached" "$maintenance"
cp "$original/0002-ldap_message_test.c-include-stdint.h-before-cmoka.h.patch" "$work/previous-with-ldap/package/samba4/"
refuse "$work/previous-with-ldap" "$maintenance"
cp "$maintenance" "$work/altered.patch"
printf '\nunknown\n' >> "$work/altered.patch"
refuse "$work/original" "$work/altered.patch"
printf 'Samba maintenance fresh and cached convergence, idempotence and no-effect refusals passed\n'
