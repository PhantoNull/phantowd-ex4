import os
import subprocess as sp
import sys
import time
from pathlib import Path

b = Path(__file__).resolve().parent
log = b / "armv5-boot.log"
with log.open("wb") as f:
    p = sp.Popen(
        [
            os.environ.get("QEMU_SYSTEM_ARM", "qemu-system-arm"),
            "-M",
            "versatilepb",
            "-cpu",
            "arm926",
            "-m",
            "256M",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-no-reboot",
            "-nic",
            "none",
            "-kernel",
            sys.argv[2],
            "-dtb",
            sys.argv[1],
        ],
        stdin=sp.DEVNULL,
        stderr=sp.STDOUT,
        stdout=f,
        env=dict(os.environ, QEMU_AUDIO_DRV="none"),
    )
    try:
        for _ in range(250):
            if b"reboot: System halted" in log.read_bytes():
                break
            assert p.poll() is None
            time.sleep(0.1)
        else:
            raise ValueError("no bounded halt")
    finally:
        p.terminate()
        p.wait(timeout=5)
s = log.read_text()
a = [line for line in s.splitlines() if line.startswith("PHANTOWD_")]
assert a == [
    "PHANTOWD_EX4_RAM_START api=5e4d23ba storage=absent fan=unverified",
    "PHANTOWD_EX4_RAM_RC0 cooling=qemu-research soc_temperature_status=not-applicable",
    "PHANTOWD_EX4_RAM_ERROR reason=unsupported-board-or-sensor",
]
assert not any(
    t in s
    for t in [
        "panic -",
        "can't open",
        "BUG:",
        "WARNING:",
        "Oops:",
        "Call trace:",
        "PHANTOWD_EX4_RAM_TACH",
    ]
)
print(*a, "System halted", sep="\n")
