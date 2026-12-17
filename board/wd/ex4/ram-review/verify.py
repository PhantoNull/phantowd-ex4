import gzip
import hashlib
import re
import runpy
import struct
import sys
import zlib
from pathlib import Path

b = Path(__file__).resolve().parent
w = b / "work"
k = w / "linux-6.18.68"
v = runpy.run_path(str(Path(sys.argv[1]) / "support/verify-ex4-stage-b3-artifact.py"))


def h(raw):
    return hashlib.sha256(raw).hexdigest()


raw = (b / "review/ex4-ram.uImage").read_bytes()


def crc(raw):
    magic, hdr, time, size, load, entry, data, os, arch, kind, compression, label = (
        struct.unpack(">7I4B32s", raw[:64])
    )
    assert (
        magic,
        time,
        size,
        load,
        entry,
        os,
        arch,
        kind,
        compression,
        label.rstrip(b"\0"),
    ) == (
        0x27051956,
        0,
        len(raw) - 64,
        0x8000,
        0x8000,
        5,
        2,
        2,
        0,
        b"PhantoWD EX4 RAM 5e4d23ba",
    )
    assert hdr == zlib.crc32(raw[:4] + bytes(4) + raw[8:64]) and data == zlib.crc32(
        raw[64:]
    )


crc(raw)
for i in [4, 64, len(raw) - 1]:
    try:
        crc(raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1 :])
    except AssertionError:
        pass
    else:
        raise ValueError("accepted corruption")
dt = next((w / "base").glob("*.dtb")).read_bytes()
assert h(dt) == "088e8e6d030344b1e2e91c531330a7e43bdb1d870da60cfc4e9b5c4d9631d333"
z = (k / "arch/arm/boot/zImage").read_bytes()
assert raw[64:] == z + dt
image = (k / "arch/arm/boot/Image").read_bytes()
assert zlib.decompress(z[z.index(b"\x1f\x8b\x08") :], 31) == image
config = (b / "linux.config").read_bytes()
v["audit_kernel_config"](image, config)
enabled = set(re.findall(r"^CONFIG_(\w+)=[ym]$", config.decode(), re.M))
assert (
    set(
        "CPU_FEROCEON MACH_KIRKWOOD ARM_APPENDED_DTB ARM_ATAG_DTB_COMPAT INITRAMFS_FORCE CMDLINE_FORCE KIRKWOOD_THERMAL MV643XX_ETH HIGH_RES_TIMERS".split()
    )
    <= enabled
)
assert not enabled.intersection(
    "MTD BLOCK ATA SCSI MMC USB_SUPPORT DEVMEM DEVKMEM KEXEC KEXEC_FILE MODULES PACKET IP_PNP NFS_FS IPV6 PCI_MVEBU PCI_VERSATILE SMP".split()
)
assert b"PHANTOWD_EX4_RAM_TACH samples=" in image
compressed = (k / "usr/initramfs_inc_data").read_bytes()
assert image.count(compressed) == 1
cpio = gzip.decompress(compressed)
assert cpio == (w / "rootfs.cpio").read_bytes()
entries = v["cpio_files"](cpio)
assert entries[b"init"][4] == (b / "init").read_bytes()
assert (
    h(entries[b"usr/bin/phantowd-api"][4])
    == "93c667142af181f3e4662a492b9f8ad46fb84e6ddcf8c1d7cf1b551a4de2e61d"
)
for name, d in [
    ("uImage", raw),
    ("zImage", z),
    ("dtb", dt),
    ("Image", image),
    ("cpio", cpio),
    ("config", config),
    ("api", entries[b"usr/bin/phantowd-api"][4]),
]:
    print(name, len(d), h(d))
print(
    "Both CRCs, 3 rejection cases, payload, DTB, embedded config, kernel, cpio, API OK"
)
