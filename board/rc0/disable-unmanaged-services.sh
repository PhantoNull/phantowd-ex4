#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -eu

[ "$#" -eq 1 ] || exit 2
target=$1
for directory in "$target" "$target/etc" "$target/etc/init.d" "$target/etc/phantowd" \
    "$target/usr" "$target/usr/lib" "$target/usr/sbin"; do
    [ -d "$directory" ] && [ ! -L "$directory" ] || exit 1
done
profile="$target/etc/phantowd/product-profile"
[ -f "$profile" ] && [ ! -L "$profile" ] && [ "$(cat "$profile")" = rc0 ] || exit 1

# Leave a mount point for admitted volume paths on a read-only root.
[ ! -L "$target/srv" ] && { [ ! -e "$target/srv" ] || [ -d "$target/srv" ]; } || exit 1
install -d -m 0755 -- "$target/srv"

# Keep the packaged tools for use by a managed runtime and remove stock
# launchers and configuration from the default boot profile. The supervisor
# refreshes the random seed on admitted state after kernel RNG readiness.
exports="$target/etc/exports"
samba="$target/etc/samba"
[ ! -L "$samba" ] && { [ ! -e "$samba" ] || [ -d "$samba" ]; } || exit 1
for file in "$target/etc/init.d/S01seedrng" "$target/etc/init.d/S30rpcbind" "$target/etc/init.d/S60nfs" \
    "$target/etc/init.d/S91smb" "$exports" "$samba/smb.conf"; do
    [ ! -L "$file" ] && { [ ! -e "$file" ] || [ -f "$file" ]; } || exit 1
done
if [ -s "$exports" ]; then
    echo 'RC0 has an unexpected static NFS export configuration' >&2
    exit 1
fi
rm -f -- "$target/etc/init.d/S01seedrng" "$target/etc/init.d/S30rpcbind" "$target/etc/init.d/S60nfs" \
    "$target/etc/init.d/S91smb" "$exports" "$samba/smb.conf"

# RC0 ships the SMART program for future managed collection. Omit the
# upstream daemon, its configuration and the helper that updates the drive DB.
# The libstdc++ GDB auto-loader embeds the build path and is not needed at runtime.
smartctl="$target/usr/sbin/smartctl"
[ -f "$smartctl" ] && [ ! -L "$smartctl" ] && [ -x "$smartctl" ] || exit 1
for file in "$target/usr/sbin/smartd" "$target/usr/sbin/update-smart-drivedb" \
    "$target/etc/smartd.conf" "$target/etc/smartd.conf.sample" \
    "$target/usr/lib"/libstdc++.so.*-gdb.py; do
    [ ! -L "$file" ] && { [ ! -e "$file" ] || [ -f "$file" ]; } || exit 1
    if [ -f "$file" ]; then unlink -- "$file"; fi
done
