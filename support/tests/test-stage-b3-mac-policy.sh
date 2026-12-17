#!/bin/sh
set -eu

policy_file=${1:?usage: test-stage-b3-mac-policy.sh POLICY_FILE}

# Stage B3 BusyBox is built without its printf applet and ash printf builtin.
# Shadow printf in this host-side test to reproduce that target constraint.
printf() {
	echo 'printf: not found' >&2
	return 127
}

# shellcheck disable=SC1090
. "$policy_file"

expect_status() {
	expected_rc="$1"
	expected_status="$2"
	mac0="$3"
	mac1="$4"

	if actual_status="$(stage_b3_mac_handoff_status "$mac0" "$mac1")"; then
		actual_rc=0
	else
		actual_rc=$?
	fi

	[ "$actual_rc" -eq "$expected_rc" ] || {
		echo "unexpected MAC policy rc=$actual_rc expected=$expected_rc" >&2
		exit 1
	}
	[ "$actual_status" = "$expected_status" ] || {
		echo "unexpected MAC policy status=$actual_status expected=$expected_status" >&2
		exit 1
	}
}

expect_status 0 distinct-nonplaceholder 00:90:a9:6a:6a:0a 00:90:a9:6a:6a:0b
expect_status 0 distinct-nonplaceholder 02:aa:bb:cc:dd:ee 00:90:a9:6a:6a:0b
expect_status 0 placeholder-warning 00:90:a9:6a:6a:0a 00:50:43:00:02:02
expect_status 1 '' 00:90:a9:6a:6a:0a 00:90:a9:6a:6a:0a
expect_status 1 '' 00:50:43:00:02:02 00:50:43:00:02:02
expect_status 2 '' '' 00:50:43:00:02:02
expect_status 2 '' 00:00:00:00:00:00 00:90:a9:6a:6a:0b
expect_status 2 '' 01:23:45:67:89:ab 00:90:a9:6a:6a:0b
expect_status 2 '' ff:ff:ff:ff:ff:ff 00:90:a9:6a:6a:0b
expect_status 2 '' 00:90:a9:6a:6a:0g 00:90:a9:6a:6a:0b
expect_status 2 '' 00:90:a9:6a:6a 00:90:a9:6a:6a:0b

echo 'STAGE_B3_MAC_POLICY_TESTS_OK cases=11'

fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT HUP INT TERM
tree="$fixture/tree"
port0="$tree/ocp@f1000000/ethernet-controller@72000/ethernet0-port@0"
port1="$tree/ocp@f1000000/ethernet-controller@76000/ethernet1-port@0"
mkdir -p "$port0" "$port1" "$fixture/net0/device" "$fixture/net1/device" "$fixture/unknown/device"
ln -s "$port0" "$fixture/net0/device/of_node"
ln -s "$port1" "$fixture/net1/device/of_node"
echo 0 > "$fixture/net0/addr_assign_type"
echo 1 > "$fixture/net1/addr_assign_type"
echo 'unrecognized' > "$fixture/unknown/addr_assign_type"

# The build host only needs Python. A local validation can invoke the real
# minimal BusyBox applet and ash with STAGE_B3_TEST_BUSYBOX set.
hexdump() {
	if [ -n "${STAGE_B3_TEST_BUSYBOX:-}" ]; then
		"$STAGE_B3_TEST_BUSYBOX" hexdump "$@"
		return
	fi
	python3 -B - "$@" <<'PY'
import sys

assert sys.argv[1:6] == ['-n', '7', '-v', '-e', '1/1 "%02x "']
with open(sys.argv[6], 'rb') as stream:
    print(' '.join(f'{octet:02x}' for octet in stream.read(7)))
PY
}

write_bytes() {
	python3 -B - "$@" <<'PY'
import pathlib
import sys

pathlib.Path(sys.argv[1]).write_bytes(bytes.fromhex(sys.argv[2]))
PY
}

expect_evidence() {
	expected="$4"
	actual="$(stage_b3_dt_mac_evidence "$fixture/$1" "$tree" "$2")"
	[ "$actual" = "$expected" ] || {
		echo "unexpected MAC evidence for $3: $actual" >&2
		exit 1
	}
}

stable='02:11:22:33:44:55'
alternate='02:11:22:33:44:66'
write_bytes "$port0/mac-address" '02 11 22 33 44 55'
write_bytes "$port0/local-mac-address" '02 11 22 33 44 66'
expect_evidence net0 "$stable" preferred 'dt_port=ethernet0 dt_property=mac-address dt_match=matched addr_assign=permanent'
expect_evidence net0 "$alternate" 'valid lower-priority property' 'dt_port=ethernet0 dt_property=mac-address dt_match=mismatch addr_assign=permanent'
write_bytes "$port0/mac-address" '00 00 00 00 00 00'
expect_evidence net0 "$alternate" 'zero preferred property' 'dt_port=ethernet0 dt_property=local-mac-address dt_match=matched addr_assign=permanent'
write_bytes "$port0/local-mac-address" '01 11 22 33 44 66'
write_bytes "$port0/address" '02 11 22 33 44 55'
expect_evidence net0 "$stable" 'legacy after multicast' 'dt_port=ethernet0 dt_property=address dt_match=matched addr_assign=permanent'
write_bytes "$port1/mac-address" '02 11 22 33 44 55 66'
write_bytes "$port1/local-mac-address" '02 11 22 33 44'
expect_evidence net1 "$stable" 'oversized and truncated properties' 'dt_port=ethernet1 dt_property=none dt_match=unavailable addr_assign=random'
write_bytes "$port1/mac-address" '02 11 22 33 44 66'
expect_evidence net1 "$alternate" 'second port' 'dt_port=ethernet1 dt_property=mac-address dt_match=matched addr_assign=random'
expect_evidence unknown "$stable" 'missing port' 'dt_port=unresolved dt_property=none dt_match=unavailable addr_assign=unavailable'
ln -s "$port1" "$fixture/unknown/device/of_node"
expect_evidence unknown "$alternate" 'port follows the bound OF node' 'dt_port=ethernet1 dt_property=mac-address dt_match=matched addr_assign=unavailable'

echo 'STAGE_B3_DT_MAC_EVIDENCE_TESTS_OK cases=8 redacted=true'
