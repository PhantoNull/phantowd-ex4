#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Check the exact device tree packaged with an EX4 Stage B2 or B3 build."""

import argparse
from pathlib import Path
import re
import subprocess


OCP = "/ocp@f1000000"
MBUS = "/mbus@f1000000"
PCIE = MBUS + "/pcie@82000000"
THERMAL = OCP + "/thermal@10078"
SERIAL = OCP + "/serial@12000"
MDIO = OCP + "/mdio-bus@72004"
ETHERNET = (OCP + "/ethernet-controller@72000",
            OCP + "/ethernet-controller@76000")
DISABLED = (
    MBUS + "/nand@12f", MBUS + "/sa-sram@301",
    PCIE, PCIE + "/pcie@1,0", PCIE + "/pcie@2,0",
    *(OCP + "/" + node for node in (
        "audio-controller@a0000", "crypto@30000", "gpio@10100", "gpio@10140",
        "i2c@11000", "i2c@11100", "mvsdio@90000", "rtc@10300", "sata@80000",
        "sata-phy@82000", "sata-phy@84000", "serial@12100", "spi@10600",
        "usb@50000", "watchdog-timer@20300", "xor@60800", "xor@60900",
    )),
)


def audit(fdtget, dtb, stage):
    if dtb.is_symlink() or not dtb.is_file():
        raise ValueError("compiled device tree must be a regular file")

    def query(options, node, *keys):
        try:
            return subprocess.run(
                [fdtget, *options, dtb, node, *keys],
                check=True, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, timeout=5,
            ).stdout.strip()
        except subprocess.CalledProcessError:
            raise ValueError(f"{' '.join((node, *keys))} is unreadable") from None

    def read(kind, node, key, options=()):
        return query(("-t", kind, *options), node, key)

    def expect(kind, node, key, expected):
        if read(kind, node, key) != expected:
            raise ValueError(
                f"{node} {key} differs from the Stage {stage.upper()} profile")

    def strings(node, key, *values):
        # A string list is a sequence of NUL-terminated strings. Comparing
        # fdtget's space-joined rendering could admit a different list.
        encoded = b"\0".join(value.encode("ascii") for value in values) + b"\0"
        expect("bu", node, key, " ".join(str(byte) for byte in encoded))

    def cells(node, key, *values):
        encoded = b"".join(value.to_bytes(4, "big") for value in values)
        expect("bx", node, key, " ".join(f"{byte:x}" for byte in encoded))

    def properties(node, *names):
        if sorted(query(("-p",), node).splitlines()) != sorted(names):
            raise ValueError(f"{node} property list differs from the Stage {stage.upper()} profile")

    model = f"Western Digital My Cloud EX4 Stage {stage.upper()}"
    strings("/", "model", model + " (compile only)")
    strings("/", "compatible",
            "wd,my-cloud-ex4", "marvell,kirkwood-88f6282", "marvell,kirkwood")
    cells("/", "#address-cells", 1)
    cells("/", "#size-cells", 1)
    properties("/memory@0", "device_type", "reg")
    strings("/memory@0", "device_type", "memory")
    cells("/memory@0", "reg", 0, 0x20000000)
    memory_type = [str(byte) for byte in b"memory\0"]
    for child in query(("-l",), "/").splitlines():
        if child == "memory@0":
            continue
        node = f"/{child}"
        device_type = read("bu", node, "device_type", ("-d", "")).split()
        if (child == "memory" or child.startswith("memory@")
                or device_type[:len(memory_type)] == memory_type):
            raise ValueError(f"{node} is an additional RAM node")
    properties("/chosen", "stdout-path")
    if query(("-l",), "/chosen"):
        raise ValueError("/chosen must have no child nodes")
    strings("/chosen", "stdout-path", "serial0:115200n8")
    strings("/aliases", "serial0", SERIAL)
    strings(THERMAL, "compatible", "marvell,kirkwood-thermal")
    strings(THERMAL, "status", "okay" if stage == "b3" else "disabled")
    for node in (SERIAL, MDIO, *ETHERNET):
        strings(node, "status", "okay")
    for node in DISABLED:
        strings(node, "status", "disabled")

    phandles = []
    for number, controller in enumerate(ETHERNET):
        port = f"{controller}/ethernet{number}-port@0"
        phy = f"{MDIO}/ethernet-phy@{number}"
        strings("/aliases", f"ethernet{number}", port)
        strings(port, "compatible", "marvell,kirkwood-eth-port")
        expect("x", phy, "reg", str(number))
        for node in (port, phy):
            if read("s", node, "status", ("-d", "okay")) != "okay":
                raise ValueError(f"{node} is not available")
        phandle = read("x", phy, "phandle")
        if (not re.fullmatch(r"[1-9a-f][0-9a-f]{0,7}", phandle)
                or phandle == "ffffffff"):
            raise ValueError(f"{phy} does not have one usable phandle")
        expect("x", port, "phy-handle", phandle)
        phandles.append(phandle)
    if len(set(phandles)) != len(ETHERNET):
        raise ValueError("Ethernet ports must resolve to distinct PHYs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("b2", "b3"))
    parser.add_argument("fdtget", type=Path)
    parser.add_argument("dtb", type=Path)
    args = parser.parse_args()
    try:
        audit(args.fdtget, args.dtb, args.stage)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"EX4 {args.stage} device tree check failed: {error}\n")
    print(f"EX4 {args.stage} compiled device tree audit passed")


if __name__ == "__main__":
    main()
