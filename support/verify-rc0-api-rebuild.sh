#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu
umask 077
export GIT_NO_REPLACE_OBJECTS=1

if [ "$#" -ne 7 ]; then
    echo "Usage: $0 EXTRACTED-LANE COMPARISON-RECEIPT RUN-ID RUN-ATTEMPT LANE HOST-GO ARM-STRIP" >&2
    exit 2
fi
support=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ "$(git rev-parse --show-toplevel)" != "$(pwd -P)" ]; then
    echo 'Run from the root of the exact trusted RC0 checkout' >&2
    exit 1
fi
commit=$(git rev-parse --verify 'HEAD^{commit}')
lane=$(realpath -- "$1")
receipt=$(realpath -- "$2")
host_go=$(realpath -- "$6")
strip=$(realpath -- "$7")
if [ ! -f "$host_go" ] || [ ! -x "$host_go" ] || [ ! -f "$strip" ] || [ ! -x "$strip" ]; then
    echo 'Pass executable files for the host Go SDK and ARM strip' >&2
    exit 1
fi
go_version=$(git show "$commit:versions.env" | sed -n 's/^GO_VERSION=//p')
sh "$support/container/check-buildroot-go-sdk.sh" "$host_go" "$go_version" >&2
verify_lane() {
    test "$(git rev-parse --verify 'HEAD^{commit}')" = "$commit"
    sh "$support/rc0-reproducibility-receipt.sh" --verify-candidate "$lane" "$receipt" "$@" >&2
}
verify_lane "$3" "$4" "$5"
config="$lane/rc0-armv5/buildroot.config"
for setting in 'BR2_ARM_CPU_ARMV5=y' 'BR2_PACKAGE_PHANTOWD_API=y' \
    '# BR2_PACKAGE_PHANTOWD_API_QEMU_SELFTEST is not set' 'BR2_PACKAGE_HOST_GO_BIN=y' \
    'BR2_SHARED_LIBS=y' 'BR2_STRIP_strip=y'; do
    if ! grep -Fxq "$setting" "$config"; then
        echo "The lane must use the RC0 API configuration setting $setting" >&2
        exit 1
    fi
done

scratch_parent=$(realpath -e -- "${TMPDIR:-/tmp}")
scratch=$(mktemp -d "$scratch_parent/rc0-api-rebuild.XXXXXXXX")
trap 'find "$scratch" -xdev -depth -delete' EXIT
trap 'exit 1' HUP INT TERM
git archive --format=tar --output="$scratch/source.tar" "$commit" src/phantowd-api
tar -xf "$scratch/source.tar" -C "$scratch"
(
    cd "$scratch/src/phantowd-api"
    env -i PATH="$PATH" GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local \
        GOPATH="$scratch/gopath" GOCACHE="$scratch/gocache" CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 \
        "$host_go" build -mod=vendor -modcacherw -tags '' -trimpath -buildvcs=false -ldflags '-s -w' \
        -o "$scratch/rebuilt-api" github.com/PhantoNull/phantowd-ex4/phantowd-api/.
)
"$strip" --remove-section=.comment --remove-section=.note "$scratch/rebuilt-api"
(cd "$scratch" && debugfs -R 'dump /usr/bin/phantowd-api archived-api' "$lane/rc0-armv5/rootfs.ext2") >&2
if ! cmp -s -- "$scratch/archived-api" "$scratch/rebuilt-api"; then
    echo 'The rebuilt management executable differs from the verified RC0 image' >&2
    exit 1
fi
verify_lane "$3" "$4" "$5"
digest=$(sha256sum < "$scratch/rebuilt-api")
printf '%s\n' format=phantowd-rc0-api-rebuild-v1 "commit=$commit" "run_id=$3" "run_attempt=$4" "lane=$5" \
    "go_version=$go_version" "api_sha256=${digest%% *}"
