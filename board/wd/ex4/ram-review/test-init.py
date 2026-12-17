import subprocess as sp
import sys
import tempfile
from pathlib import Path

b = Path(__file__).resolve().parent
repo = Path(sys.argv[1])
with tempfile.TemporaryDirectory(dir=b / "work") as d:
    d = Path(d)

    def put(name, s):
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(s + "\n")

    put(
        "etc/phantowd-release",
        "PHANTOWD_TARGET=ex4-ram-review-5e4d23ba\nPHANTOWD_FLASHABLE=no\nPHANTOWD_HARDWARE_VALIDATED=no\nPHANTOWD_STORAGE_ENABLED=no\nPHANTOWD_NETWORK_MODE=dual-link-and-internal-thermal-observation-only\nPHANTOWD_KERNEL_VERSION=6.18.68",
    )
    for i in [0, 1]:
        put("sys/bus/mdio_bus/devices/" + str(i), "")
        for k, v in dict(
            address="02:00:00:00:00:0" + str(i + 1),
            carrier="1",
            operstate="up",
            speed="1000",
            duplex="full",
        ).items():
            put(f"sys/class/net/eth{i}/{k}", v)
    s = (b / "init").read_text()
    s = (
        s.replace("/sys/", str(d) + "/sys/")
        .replace("/proc/", str(d) + "/proc/")
        .replace("/etc/phantowd-release", str(d) + "/etc/phantowd-release")
        .replace(
            "/usr/lib/phantowd/stage-b3/mac-policy.sh",
            str(
                repo
                / "board/wd/ex4/stage-b3/rootfs-overlay/usr/lib/phantowd/stage-b3/mac-policy.sh"
            ),
        )
        .replace("/usr/bin/phantowd-api", "fake_api")
    )
    s = "\n".join(line for line in s.splitlines() if not line.startswith("( sleep 20;"))
    for name, reading, fail in [
        ("healthy", "39000", ""),
        ("at-limit", "60000", "trial-limit"),
        ("negative", "-100", "temperature-range"),
        ("invalid", "bad", "temperature-range"),
        ("missing", "", "unsupported-board-or-sensor"),
        ("lost", "38000", "trial-limit"),
        ("duplicate", "30000", "invalid-or-duplicate-mac"),
    ]:
        if name == "duplicate":
            put("sys/class/net/eth1/address", "02:00:00:00:00:01")
        (d / "events").write_text("")
        pre = """mount() { :; }
uname() { if [ "$1" = -r ]; then echo 6.18.68; else echo armv5tel; fi; }
ifconfig() { echo "$*" >>events; }
sleep() { :; }
halt() { exit 0; }
fake_api() {
  test "$1 $2" = "-rc0-boot-service cooling-status" || return 1
  if [ "$CASE" = lost ] && [ -s events ]; then VALUE=61000; fi
  if [ -n "$VALUE" ]; then echo "cooling=unverified soc_temperature_status=observed soc_temperature_millicelsius=$VALUE"; else echo "cooling=unverified soc_temperature_status=unavailable"; fi
}
"""
        r = sp.run(
            ["sh", "-c", pre + s],
            cwd=d,
            env={"CASE": name, "VALUE": reading},
            capture_output=True,
            text=True,
            timeout=3,
            check=True,
        )
        events = (d / "events").read_text().splitlines()
        assert events == (
            ["eth0 up", "eth1 up"] if name in ["healthy", "lost"] else []
        ) + ["eth0 down", "eth1 down"], (name, r.stdout, r.stderr, events)
        assert ("PHANTOWD_EX4_RAM_HALT" in r.stdout) == (not fail)
        if fail:
            assert "PHANTOWD_EX4_RAM_ERROR reason=" + fail in r.stdout
        else:
            assert (
                r.stdout.count("_LINK sample=") == 8
                and r.stdout.count("_THERMAL sample=") == 4
            )
        print(name, events, fail or "4 x 2 samples, halted")
