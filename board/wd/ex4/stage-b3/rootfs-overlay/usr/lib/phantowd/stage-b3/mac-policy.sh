# shellcheck shell=sh
# SPDX-License-Identifier: Apache-2.0
# Shared MAC classification for the diskless Stage B3 observation probe.

PHANTOWD_STAGE_B3_PLACEHOLDER_MAC='00:50:43:00:02:02'

stage_b3_valid_unicast_mac() {
	case "$1" in
		[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F]:[0-9a-fA-F][0-9a-fA-F])
			;;
		*)
			return 1
			;;
	esac

	[ "$1" != '00:00:00:00:00:00' ] || return 1
	first_octet=${1%%:*}
	last_nibble=${first_octet#?}
	case "$last_nibble" in
		[13579bBdDfF]) return 1 ;;
	esac
	return 0
}

stage_b3_mac_handoff_status() {
	[ -n "$1" ] && [ -n "$2" ] || return 2
	stage_b3_valid_unicast_mac "$1" || return 2
	stage_b3_valid_unicast_mac "$2" || return 2
	[ "$1" != "$2" ] || return 1

	if [ "$1" = "$PHANTOWD_STAGE_B3_PLACEHOLDER_MAC" ] ||
		[ "$2" = "$PHANTOWD_STAGE_B3_PLACEHOLDER_MAC" ]; then
		echo 'placeholder-warning'
	else
		echo 'distinct-nonplaceholder'
	fi
}

# Compare the runtime address with the valid property selected on the port
# actually bound to this netdev. Emit only classifications, never addresses.
stage_b3_dt_mac_evidence() (
	netdev=$1
	tree=$2
	runtime_mac=$3
	node="$netdev/device/of_node"
	assign_type=unavailable
	if IFS= read -r assigned 2>/dev/null < "$netdev/addr_assign_type"; then
		case "$assigned" in
			0) assign_type=permanent ;;
			1) assign_type=random ;;
			2) assign_type=inherited ;;
			3) assign_type=set ;;
		esac
	fi
	# shellcheck disable=SC3013
	if [ "$node" -ef "$tree/ocp@f1000000/ethernet-controller@72000/ethernet0-port@0" ]; then
		port=ethernet0
	# shellcheck disable=SC3013
	elif [ "$node" -ef "$tree/ocp@f1000000/ethernet-controller@76000/ethernet1-port@0" ]; then
		port=ethernet1
	else
		echo "dt_port=unresolved dt_property=none dt_match=unavailable addr_assign=$assign_type"
		return
	fi

	set -f
	# Match the pinned kernel's precedence for properties on the port itself.
	for property in mac-address local-mac-address address; do
		[ -f "$node/$property" ] || continue
		if ! bytes="$(hexdump -n 7 -v -e '1/1 "%02x "' "$node/$property" 2>/dev/null)"; then
			echo "dt_port=$port dt_property=$property dt_match=unavailable addr_assign=$assign_type"
			return
		fi
		# The hexdump format emits one space-delimited token per byte.
		# shellcheck disable=SC2086
		set -- $bytes
		[ "$#" -eq 6 ] || continue
		mac="${1}:${2}:${3}:${4}:${5}:${6}"
		stage_b3_valid_unicast_mac "$mac" || continue
		match=mismatch
		[ "$mac" != "$runtime_mac" ] || match=matched
		echo "dt_port=$port dt_property=$property dt_match=$match addr_assign=$assign_type"
		return
	done
	echo "dt_port=$port dt_property=none dt_match=unavailable addr_assign=$assign_type"
)
