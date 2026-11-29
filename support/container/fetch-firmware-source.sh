#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

case "$#" in
    2|3) ;;
    *) echo 'Usage: fetch-firmware-source.sh URL DESTINATION [SHA256]' >&2; exit 2 ;;
esac
url=$1
destination=$2
digest=${3:-}
name=${destination##*/}

valid_asset() {
    [ -f "$1" ] && [ ! -L "$1" ] && [ -s "$1" ] || return 1
    if [ -n "$digest" ]; then
        checksum=$(sha256sum -- "$1") || return 1
        [ "${checksum%% *}" = "$digest" ]
    fi
}

if [ -e "$destination" ] || [ -L "$destination" ]; then
    valid_asset "$destination" || { printf 'Cached source refused for %s\n' "$name" >&2; exit 1; }
    exit 0
fi

temporary=$(mktemp -- "$destination.part.XXXXXXXX")
trap 'rm -f -- "$temporary"' EXIT
trap 'exit 1' HUP INT TERM
printf 'Downloading firmware source %s\n' "$name"
curl_status=0
curl --disable --fail --location --silent --show-error \
    --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --connect-timeout 20 --max-time 300 --retry 2 --retry-max-time 120 \
    --output "$temporary" -- "$url" || curl_status=$?
if [ "$curl_status" -ne 0 ]; then
    printf 'Source download failed for %s (curl status %s)\n' "$name" "$curl_status" >&2
    exit "$curl_status"
fi
valid_asset "$temporary" || { printf 'Downloaded source refused for %s\n' "$name" >&2; exit 1; }
chmod 0644 -- "$temporary"
# A concurrent fetch may already have published these same bytes.
if ! ln -T -- "$temporary" "$destination" 2>/dev/null; then
    if ! valid_asset "$destination" || ! cmp -s -- "$temporary" "$destination"; then
        printf 'Could not publish firmware source %s\n' "$name" >&2
        exit 1
    fi
fi
