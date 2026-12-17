import hashlib
import runpy
import sys
from pathlib import Path

B = Path(__file__).resolve().parent
W = B / "work"
repo = Path(sys.argv[1])
v = runpy.run_path(str(repo / "support/verify-ex4-stage-b3-artifact.py"))
archive = (W / "base/rootfs.cpio").read_bytes()
assert (
    hashlib.sha256(archive).hexdigest()
    == "429bf00c71d1b6899114aa1344fe531250d9fb5b63b33edf2a6f74e22f6ab414"
)
files = v["cpio_files"](archive)


def digest(data):
    return hashlib.sha256(data).hexdigest()


original = files[b"init"][4]
assert original == (repo / "board/wd/ex4/stage-b3/rootfs-overlay/init").read_bytes()
assert (
    digest(original)
    == "49afc5aefada94eb72c401ea1b3e5a92d36f2e4548789a07982c33ba4c7d3101"
)
api = (W / "phantowd-api").read_bytes()
assert digest(api) == "93c667142af181f3e4662a492b9f8ad46fb84e6ddcf8c1d7cf1b551a4de2e61d"
init = (B / "init").read_bytes()
new = {
    b"init": init,
    b"etc/phantowd-release": files[b"etc/phantowd-release"][4].replace(
        b"ex4-stage-b3-compile-only", b"ex4-ram-review-5e4d23ba"
    ),
    b"usr/bin/phantowd-api": api,
}
out = bytearray()


def add(name, fields, content):
    fields[6] = len(content)
    fields[11] = len(name) + 1
    out.extend(b"070701" + b"".join(b"%08X" % f for f in fields) + name + b"\0")
    out.extend(b"\0" * (-len(out) % 4))
    out.extend(content)
    out.extend(b"\0" * (-len(out) % 4))


i = 0
while True:
    assert archive[i : i + 6] == b"070701"
    fields = [int(archive[j : j + 8], 16) for j in range(i + 6, i + 110, 8)]
    i += 110
    name = archive[i : i + fields[11] - 1]
    i = (i + fields[11] + 3) & ~3
    data = archive[i : i + fields[6]]
    i = (i + fields[6] + 3) & ~3
    if name == b"TRAILER!!!":
        add(b"dev/null", [0x6FFFFFFE, 0o020666, 0, 0, 1, 0, 0, 0, 0, 1, 3, 0, 0], b"")
        add(
            b"usr/bin/phantowd-api",
            [0x6FFFFFFF, 0o100700, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            api,
        )
        add(name, fields, data)
        break
    add(name, fields, new.get(name, data))
out.extend(b"\0" * (-len(out) % 512))
decoded = v["cpio_files"](bytes(out))
assert set(decoded) == set(files) | {b"usr/bin/phantowd-api", b"dev/null"}
for name, entry in decoded.items():
    if name == b"dev/null":
        assert entry == (0o020666, 0, 0, 1, b"")
    elif name in new:
        assert entry[4] == new[name] and entry[1:3] == (0, 0)
    else:
        assert entry == files[name]
assert 12000000 < len(out) < 16 * 1024**2
(W / "rootfs.cpio").write_bytes(out)
print(digest(out), len(out))
