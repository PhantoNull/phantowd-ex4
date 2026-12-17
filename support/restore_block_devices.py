# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Read the Linux block topology used by a quiesced restore check."""

from itertools import islice
import os
from pathlib import Path
import re


MAX_NODES = 64
DEVICE_NUMBER = re.compile(r"[0-9]+:[0-9]+")


class BackupDeviceReview(ValueError):
    pass


def block_topology(device, sysfs=Path("/sys")):
    devices = sysfs / "devices"
    index = sysfs / "dev/block"
    nodes, active, disks = {}, set(), set()

    def visit(path):
        node = path.resolve(strict=True)
        if not node.is_relative_to(devices) or node in active:
            raise ValueError("unconfirmed block topology")
        if node in nodes:
            return node
        if len(active) + len(nodes) == MAX_NODES:
            raise ValueError("block topology exceeds its review limit")
        number = (node / "dev").read_text(encoding="ascii").strip()
        if not DEVICE_NUMBER.fullmatch(number) or (index / number).resolve(strict=True) != node:
            raise ValueError("unconfirmed block device identity")

        active.add(node)
        if (node / "partition").exists():
            parents = (node.parent,)
        else:
            parents = tuple(sorted(islice((node / "slaves").iterdir(), MAX_NODES + 1)))
            if len(parents) > MAX_NODES:
                raise ValueError("block topology exceeds its review limit")
            if not parents:
                if node.is_relative_to(devices / "virtual") or not (node / "device").exists():
                    raise ValueError("block backing device unavailable")
                disks.add(number)
        for parent in parents:
            visit(parent)
        active.remove(node)
        nodes[node] = (number, node.stat().st_ino, parents)
        return node

    number = f"{os.major(device)}:{os.minor(device)}"
    root = visit(index / number)
    if nodes[root][0] != number:
        raise ValueError("unconfirmed filesystem backing device")
    return frozenset(disks), nodes


class BackupBlockDevices:
    """Check every retained backup device against the destination's disk set."""

    def __init__(self, destination):
        self.destination = destination
        self.observed = {destination: self.observe(destination)}

    @staticmethod
    def observe(device):
        try:
            return block_topology(device)
        except (OSError, ValueError, RuntimeError) as error:
            raise BackupDeviceReview("Backup or destination block backing is unavailable") from error

    def check(self, device):
        if device not in self.observed:
            self.observed[device] = self.observe(device)
        if self.observed[device][0] & self.observed[self.destination][0]:
            raise BackupDeviceReview("Backup and destination share a backing block device")

    def recheck(self):
        if any(self.observe(device) != topology for device, topology in self.observed.items()):
            raise BackupDeviceReview("Backup or destination block topology changed during verification")
