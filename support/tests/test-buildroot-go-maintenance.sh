#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

source_dir=${1:?usage: test-buildroot-go-maintenance.sh BUILDROOT_SOURCE}
repo_root=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
patch_dir="$repo_root/support/buildroot-patches/2025.02.18"
first_patch="$patch_dir/0004-go-1.26.8-maintenance.patch"
previous_patch="$patch_dir/0006-go-1.26.11-security.patch"
current_patch="$patch_dir/0008-go-1.26.12-maintenance.patch"
helper="$repo_root/support/container/apply-buildroot-go-maintenance.sh"
temporary=$(mktemp -d "${TMPDIR:-/tmp}/phantowd-go-maintenance.XXXXXX")
trap 'rm -rf -- "$temporary"' EXIT HUP INT TERM

mkdir -p "$temporary/package/go"
cp "$source_dir/package/go/go.mk" "$temporary/package/go/go.mk"
cp "$source_dir/package/go/go.hash" "$temporary/package/go/go.hash"
if grep -Fx 'GO_VERSION = 1.26.12' "$temporary/package/go/go.mk" >/dev/null; then
    patch --directory "$temporary" --strip=1 --fuzz=0 --reverse --batch \
        < "$current_patch" >/dev/null
fi
if grep -Fx 'GO_VERSION = 1.26.11' "$temporary/package/go/go.mk" >/dev/null; then
    patch --directory "$temporary" --strip=1 --fuzz=0 --reverse --batch \
        < "$previous_patch" >/dev/null
fi
if grep -Fx 'GO_VERSION = 1.26.8' "$temporary/package/go/go.mk" >/dev/null; then
    patch --directory "$temporary" --strip=1 --fuzz=0 --reverse --batch \
        < "$first_patch" >/dev/null
fi
mkdir "$temporary/original" "$temporary/first" "$temporary/previous"
cp "$temporary/package/go/go.mk" "$temporary/package/go/go.hash" "$temporary/original/"

[ "$(sh "$helper" "$temporary" "$first_patch" "$previous_patch" "$current_patch")" = applied ]
[ "$(sh "$helper" "$temporary" "$first_patch" "$previous_patch" "$current_patch")" = already-applied ]
grep -Fx 'GO_VERSION = 1.26.12' "$temporary/package/go/go.mk" >/dev/null
[ "$(grep -c 'go1.26.12.*tar.gz$' "$temporary/package/go/go.hash")" = 7 ]
grep -Fx 'sha256  911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad  LICENSE' \
    "$temporary/package/go/go.hash" >/dev/null

fresh_case() {
    rm -rf -- "$temporary/case"
    mkdir -p "$temporary/case/package/go"
    cp "$temporary/original/go.mk" "$temporary/original/go.hash" "$temporary/case/package/go/"
}
snapshot() {
    (cd "$temporary/case" && {
        find . -printf '%y %p %l\n' | LC_ALL=C sort
        find . -type f -exec sha256sum -- {} + | LC_ALL=C sort
    })
}
refuse_without_changes() {
    before=$(snapshot)
    if sh "$helper" "$temporary/case" "${2:-$first_patch}" "${3:-$previous_patch}" \
        "${4:-$current_patch}" >/dev/null 2>&1; then
        echo "Go maintenance accepted an invalid case: $1" >&2
        exit 1
    fi
    [ "$before" = "$(snapshot)" ] || {
        echo "Go maintenance modified a refused case: $1" >&2
        exit 1
    }
}
fresh_case
patch --directory "$temporary/case" --strip=1 --fuzz=0 --forward --batch \
    < "$first_patch" >/dev/null
cp "$temporary/case/package/go/go.mk" "$temporary/case/package/go/go.hash" "$temporary/first/"
patch --directory "$temporary/case" --strip=1 --fuzz=0 --forward --batch \
    < "$previous_patch" >/dev/null
cp "$temporary/case/package/go/go.mk" "$temporary/case/package/go/go.hash" "$temporary/previous/"
for recipe in "$temporary/first" "$temporary/previous"; do
    fresh_case
    cp "$recipe/go.mk" "$recipe/go.hash" "$temporary/case/package/go/"
    [ "$(sh "$helper" "$temporary/case" "$first_patch" "$previous_patch" "$current_patch")" = upgraded ]
    [ "$(sh "$helper" "$temporary/case" "$first_patch" "$previous_patch" "$current_patch")" = already-applied ]
    cmp "$temporary/package/go/go.mk" "$temporary/case/package/go/go.mk"
    cmp "$temporary/package/go/go.hash" "$temporary/case/package/go/go.hash"
done
for file in go.mk go.hash; do
    for recipe in "$temporary/original" "$temporary/first" "$temporary/previous" "$temporary/package/go"; do
        for mixed in "$temporary/original" "$temporary/first" "$temporary/previous" "$temporary/package/go"; do
            [ "$recipe" != "$mixed" ] || continue
            fresh_case
            cp "$recipe/go.mk" "$recipe/go.hash" "$temporary/case/package/go/"
            cp "$mixed/$file" "$temporary/case/package/go/$file"
            refuse_without_changes "mixed-$file"
        done
    done
    fresh_case
    printf '\nunknown bytes\n' >> "$temporary/case/package/go/$file"
    refuse_without_changes "unknown-$file"
    fresh_case
    mv "$temporary/case/package/go/$file" "$temporary/case/package/go/$file.real"
    ln -s "$file.real" "$temporary/case/package/go/$file"
    refuse_without_changes "symlink-$file"
    fresh_case
    rm "$temporary/case/package/go/$file"
    refuse_without_changes "missing-$file"
done
fresh_case
mv "$temporary/case/package/go" "$temporary/case/package/go-real"
ln -s go-real "$temporary/case/package/go"
refuse_without_changes symlink-package-directory
fresh_case
cp "$current_patch" "$temporary/unknown.patch"
printf '\nunknown patch bytes\n' >> "$temporary/unknown.patch"
refuse_without_changes unknown-current-patch "$first_patch" "$previous_patch" "$temporary/unknown.patch"
refuse_without_changes unknown-previous-patch "$first_patch" "$temporary/unknown.patch" "$current_patch"
refuse_without_changes unknown-first-patch "$temporary/unknown.patch" "$previous_patch" "$current_patch"
ln -s "$current_patch" "$temporary/link.patch"
refuse_without_changes symlink-patch "$first_patch" "$previous_patch" "$temporary/link.patch"
refuse_without_changes missing-patch "$first_patch" "$previous_patch" "$temporary/missing.patch"
printf 'Buildroot Go maintenance fresh install, cached upgrade, idempotence and no-effect refusals passed\n'
