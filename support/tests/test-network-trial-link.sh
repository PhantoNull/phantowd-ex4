#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors
set -euo pipefail

[[ ( $# == 2 || $# == 3 || ( $# == 4 && $4 == --root-recovery ) ) && -x "$1" && -x "$2" && $(id -u) -ne 0 ]]
binary=$(realpath -- "$1")
api=$(realpath -- "$2")
confirmation=
if [[ $# -ge 3 ]]; then
    [[ -x "$3" ]]
    confirmation=$(realpath -- "$3")
fi
mapping=-cn
if [[ $# == 4 ]]; then
    mapping=-rn
fi
outside=$(readlink /proc/self/ns/net)
exec unshare "$mapping" --keep-caps bash -s -- "$binary" "$outside" "$api" "$confirmation" "$mapping" <<'ISOLATED'
set -euo pipefail
[[ $(readlink /proc/self/ns/net) != "$2" ]]
[[ $(ip -o link show | wc -l) -eq 1 ]]
ip link set lo up
unshare -n sleep 90 &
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
if [[ $5 == -cn ]]; then
    PHANTOWD_NETWORK_TRIAL_PEER="$peer" PHANTOWD_NETWORK_TRIAL_OUTSIDE="$2" PHANTOWD_NETWORK_TRIAL_API="$3" \
        "$1" -test.run '^TestNetworkTrialOverPrivateLink$' -test.count=1 -test.timeout=34s -test.v
fi
if [[ -n "$4" ]]; then
    PHANTOWD_NETWORK_TRIAL_PEER="$peer" PHANTOWD_NETWORK_TRIAL_OUTSIDE="$2" \
        "$4" -test.run '^TestIPv4TrialConfirmationHTTPS$' -test.count=1 -test.timeout=45s -test.v
fi
ISOLATED
