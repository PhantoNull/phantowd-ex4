#!/bin/sh
set -eu

profile=research
lane_evidence=no
verify_one=no
if [ "${1:-}" = --verify-one ]; then
    verify_one=yes
    shift
fi
case "${1:-}" in
    --rc0|--rc0-with-lane-evidence)
        profile=rc0
        if [ "$1" = --rc0-with-lane-evidence ]; then
            lane_evidence=yes
        fi
        shift
        ;;
esac
if { [ "$verify_one" = yes ] && [ "$#" -ne 1 ]; } ||
    { [ "$verify_one" = no ] && [ "$#" -ne 2 ]; }; then
    echo "usage: $0 [--verify-one] [--rc0|--rc0-with-lane-evidence] BUILD-A-DIRECTORY [BUILD-B-DIRECTORY]" >&2
    exit 2
fi

left=$1

if [ "$profile" = rc0 ]; then
    expected_directories='d rc0-armv5'
    expected_files=$(printf '%s\n' \
        source-commit.txt \
        rc0-armv5/SHA256SUMS \
        rc0-armv5/buildroot-show-info.json \
        rc0-armv5/buildroot.config \
        rc0-armv5/host-license-manifest.csv \
        rc0-armv5/legal-files.sha256 \
        rc0-armv5/license-manifest.csv \
        rc0-armv5/linux.config \
        rc0-armv5/rootfs.ext2 \
        rc0-armv5/sbom.cdx.json \
        rc0-armv5/versatile-pb.dtb \
        rc0-armv5/zImage | LC_ALL=C sort)
else
    expected_directories=$(printf '%s\n' 'd ex4-dtb-research' 'd qemu-armv5')
    expected_files=$(printf '%s\n' \
        source-commit.txt \
        ex4-dtb-research/SHA256SUMS \
        ex4-dtb-research/kirkwood-wd-mycloud-ex4.dtb \
        qemu-armv5/SHA256SUMS \
        qemu-armv5/buildroot-show-info.json \
        qemu-armv5/license-manifest.csv \
        qemu-armv5/phantowd-api \
        qemu-armv5/rootfs.ext2 \
        qemu-armv5/sbom.cdx.json \
        qemu-armv5/versatile-pb.dtb \
        qemu-armv5/zImage | LC_ALL=C sort)
fi
expected_entries=$(
    {
        printf '%s\n' "$expected_directories"
        printf '%s\n' "$expected_files" | sed 's/^/f /'
        # The receipt wrapper validates the lane-specific text separately.
        if [ "$lane_evidence" = yes ]; then
            printf '%s\n' 'f source.txt'
        fi
    } | LC_ALL=C sort
)

validate_manifest() {
    manifest_directory=$1
    shift
    expected_manifest=$(cd "$manifest_directory" && sha256sum "$@") || return 1
    if ! printf '%s\n' "$expected_manifest" | cmp -s -- "$manifest_directory/SHA256SUMS" -; then
        echo "checksum manifest is invalid or outside the fixed allowlist: $manifest_directory/SHA256SUMS" >&2
        return 1
    fi
}

validate_build_directory() {
    directory=$1
    if [ ! -d "$directory" ] || [ -L "$directory" ]; then
        echo "not a real build-artifact directory: $directory" >&2
        return 1
    fi
    if find "$directory" -type l -print -quit | grep -q .; then
        echo "symbolic links are not allowed in build-artifact sets: $directory" >&2
        return 1
    fi

    actual_entries=$(cd "$directory" && find . -mindepth 1 -printf '%y %P\n' | LC_ALL=C sort)
    if [ "$actual_entries" != "$expected_entries" ]; then
        echo "build-artifact inventory does not match the comparison allowlist: $directory" >&2
        return 1
    fi

    if [ "$profile" = rc0 ]; then
        validate_manifest "$directory/rc0-armv5" zImage versatile-pb.dtb rootfs.ext2 \
            buildroot.config linux.config buildroot-show-info.json sbom.cdx.json \
            license-manifest.csv host-license-manifest.csv legal-files.sha256
        return
    fi

    validate_manifest "$directory/qemu-armv5" zImage versatile-pb.dtb rootfs.ext2 \
        phantowd-api buildroot-show-info.json sbom.cdx.json license-manifest.csv
    validate_manifest "$directory/ex4-dtb-research" kirkwood-wd-mycloud-ex4.dtb
}

file_identities() (
    cd "$1"
    find . -type f -printf '%D %i\n'
)

validate_build_directory "$left"
if [ "$verify_one" = yes ]; then
    echo 'Build artifact inventory and checksums verified.'
    exit 0
fi
right=$2
validate_build_directory "$right"

# Compare device/inode pairs across the entire allowlist. Copies on separate
# paths can still refer to the same file via a hard link or a bind mount.
left_ids=$(file_identities "$left")
right_ids=$(file_identities "$right")
shared=$(printf '%s\n' "$left_ids" --- "$right_ids" | awk '
    $0 == "---" { second = 1; next }
    !second { first[$0] = 1; next }
    $0 in first { print "yes"; exit }
')
if [ -n "$shared" ]; then
    echo 'build-artifact sets share file objects' >&2
    exit 1
fi

different=0
for artifact in $expected_files; do
    if ! cmp -s "$left/$artifact" "$right/$artifact"; then
        left_hash=$(sha256sum "$left/$artifact" | cut -d ' ' -f 1)
        right_hash=$(sha256sum "$right/$artifact" | cut -d ' ' -f 1)
        echo "artifact differs: $artifact (build-a=$left_hash build-b=$right_hash)" >&2
        different=1
    fi
done
[ "$different" -eq 0 ] || exit 1

artifact_count=$(printf '%s\n' "$expected_files" | wc -l | tr -d '[:space:]')
echo "Independent build artifacts match byte-for-byte ($artifact_count allowlisted paths)."
