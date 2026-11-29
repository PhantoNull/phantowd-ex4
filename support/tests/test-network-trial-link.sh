#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -euo pipefail

[[ $# == 1 && -x "$1" ]]
binary=$(realpath -- "$1")
outside=$(readlink /proc/self/ns/net)
exec unshare -Urn bash -s -- "$binary" "$outside" <<'ISOLATED'
set -euo pipefail
[[ $(readlink /proc/self/ns/net) != "$2" ]]
[[ $(ip -o link show | wc -l) -eq 1 ]]
ip link set lo up
unshare -n sleep 25 &
peer=$!
trap 'kill "$peer" 2>/dev/null || true; wait "$peer" 2>/dev/null || true' EXIT
for check in {1..20}; do
    if [[ $(readlink "/proc/$peer/ns/net") != "$(readlink /proc/self/ns/net)" ]]; then
        break
    fi
    sleep 0.05
done
[[ $(readlink "/proc/$peer/ns/net") != "$(readlink /proc/self/ns/net)" ]]
ip link add trial-server type veth peer name trial-client
ip link set trial-client netns "$peer"
ip addr add 192.0.2.10/24 dev trial-server
ip link set trial-server up
nsenter -t "$peer" -n ip addr add 192.0.2.20/24 dev trial-client
nsenter -t "$peer" -n ip link set trial-client up
PHANTOWD_NETWORK_TRIAL_PEER="$peer" PHANTOWD_NETWORK_TRIAL_OUTSIDE="$2" \
    "$1" -test.run '^TestNetworkTrialOverPrivateLink$' -test.count=1 -test.timeout=20s -test.v
ISOLATED
