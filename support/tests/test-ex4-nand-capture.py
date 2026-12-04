#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Exercise the offline capture command with synthetic page and block data."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).resolve().parents[1] / "verify-ex4-nand-capture.py"
PAGE = 2048
OOB = 64
ERASE = 131072
WINDOW = 3 * ERASE
CHIP = 5 * ERASE


class NANDCapture(unittest.TestCase):
    def invoke(self, path, digest, representation, omitted, extra=(), *, launcher=(), **overrides):
        geometry = {
            "chip-bytes": CHIP, "offset-bytes": ERASE, "window-bytes": WINDOW,
            "page-bytes": PAGE, "oob-bytes": OOB, "erase-bytes": ERASE,
            "omitted-blocks": omitted,
        }
        geometry.update(overrides)
        command = [sys.executable, "-B", *launcher, str(TOOL), str(path),
                   "--sha256", digest, "--representation", representation]
        for field, value in geometry.items():
            command.extend(("--" + field, str(value)))
        command.extend(extra)
        return subprocess.run(command, capture_output=True, timeout=5)

    def test_raw_and_packed_byte_layouts_and_integrity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture"
            for name, length, omitted in (
                    ("raw-page-oob", 405504, 0), ("packed-data", 262144, 1)):
                with self.subTest(representation=name):
                    # The expected lengths are independent of the command.
                    sample = bytes(range(256)) * (length // 256)
                    digest = hashlib.sha256(sample).hexdigest()
                    path.write_bytes(sample)
                    result = self.invoke(path, digest, name, omitted)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertEqual(report["expected_file_bytes"], length)
                    self.assertEqual(report["sha256"], digest)
                    self.assertTrue(report["verified"])
                    self.assertFalse(report["recovery_qualified"])
                    for data, reason in (
                            (sample[:-1], "capacity"),
                            (sample + b"x", "capacity"),
                            (b"x" + sample[1:], "digest")):
                        path.write_bytes(data)
                        result = self.invoke(path, digest, name, omitted)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        report = json.loads(result.stdout)
                        self.assertEqual(report["reason"], reason)
                        self.assertFalse(report["verified"])

    def test_independent_packed_view_matches_recorded_physical_omissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "raw"
            packed = root / "packed"
            pages = [bytes([index]) * PAGE for index in range(WINDOW // PAGE)]
            raw_data = b"".join(page + bytes([255 - index]) * OOB
                                for index, page in enumerate(pages))
            pages_per_block = ERASE // PAGE
            packed_data = b"".join(pages[:pages_per_block] + pages[2 * pages_per_block:])
            raw.write_bytes(raw_data)
            packed.write_bytes(packed_data)
            raw_digest = hashlib.sha256(raw_data).hexdigest()
            packed_digest = hashlib.sha256(packed_data).hexdigest()
            base = ["--packed-projection", str(packed), "--packed-sha256", packed_digest]
            correct = base + ["--skip-block-offset", str(2 * ERASE)]
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, correct)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["packed_projection"], "matched")
            self.assertEqual(report["packed_file_bytes"], 2 * ERASE)
            self.assertEqual(report["packed_sha256"], packed_digest)
            self.assertEqual(report["skipped_blocks"], 1)
            self.assertEqual(report["skipped_blocks_sha256"],
                             hashlib.sha256(f"{2 * ERASE}\n".encode()).hexdigest())
            self.assertFalse(report["recovery_qualified"])

            wrong = base + ["--skip-block-offset", str(ERASE)]
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, wrong)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)["reason"], "packed-projection-mismatch")

            raw.write_bytes(raw_data[:PAGE] + b"!" + raw_data[PAGE + 1:])
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, correct)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)["reason"], "raw-digest")
            raw.write_bytes(raw_data)
            packed.write_bytes(packed_data[:-1])
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, correct)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(json.loads(result.stdout)["reason"], "packed-capacity")
            packed.write_bytes(packed_data)
            self.assertEqual(raw.read_bytes(), raw_data)
            self.assertEqual(packed.read_bytes(), packed_data)

    def test_packed_projection_is_bound_to_two_retained_bad_block_scans(self):
        header = (
            f"format=phantowd-ex4-nand-bad-block-scan-v1\nchip_bytes={CHIP}\n"
            f"offset_bytes={ERASE}\nwindow_bytes={WINDOW}\npage_bytes={PAGE}\n"
            f"oob_bytes={OOB}\nerase_bytes={ERASE}\nbad_block_offsets=\n"
        ).encode("ascii")
        first_record = header + f"{2 * ERASE}\n".encode("ascii")
        first_pin = hashlib.sha256(first_record).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw, packed = root / "raw", root / "packed"
            first, repeat = root / "first", root / "repeat"
            raw_bytes = (b"p" * PAGE + b"o" * OOB) * (WINDOW // PAGE)
            packed_bytes = b"p" * (2 * ERASE)
            first.write_bytes(first_record)
            repeat.write_bytes(first_record)
            raw.write_bytes(raw_bytes)
            packed.write_bytes(packed_bytes)
            raw_pin = hashlib.sha256(raw_bytes).hexdigest()
            packed_pin = hashlib.sha256(packed_bytes).hexdigest()
            base = ["--packed-projection", str(packed), "--packed-sha256", packed_pin,
                    "--bad-block-scan", str(first), "--bad-block-scan-sha256", first_pin,
                    "--repeat-bad-block-scan", str(repeat)]

            def invoke(expected, path=raw, repeat_pin=first_pin, offset=2 * ERASE, launcher=()):
                result = self.invoke(path, raw_pin, "raw-page-oob", 0, (
                    *base, "--repeat-bad-block-scan-sha256", repeat_pin,
                    "--skip-block-offset", str(offset)), launcher=launcher)
                self.assertEqual(result.returncode, expected, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["recovery_qualified"])
                return report

            report = invoke(0)
            self.assertTrue(report["verified"])
            self.assertEqual(report["bad_block_scans"], {
                "scope": "recorded-scan-offsets-only", "first_sha256": first_pin,
                "repeat_sha256": first_pin, "first_bad_blocks": 1,
                "repeat_bad_blocks": 1, "scans_agree": True, "packed_omissions_match": True,
            })
            report = invoke(1, raw, offset=ERASE)
            self.assertEqual(report["reason"], "bad-block-scan-omissions-mismatch")
            self.assertTrue(report["bad_block_scans"]["scans_agree"])
            self.assertFalse(report["bad_block_scans"]["packed_omissions_match"])

            different = header + f"{ERASE}\n".encode("ascii")
            repeat.write_bytes(different)
            report = invoke(1, root / "absent", hashlib.sha256(different).hexdigest())
            self.assertEqual(report["reason"], "bad-block-scan-disagreement")
            self.assertFalse(report["bad_block_scans"]["scans_agree"])
            self.assertEqual(invoke(1, root / "absent")["reason"], "repeat-bad-block-scan-digest")

            for record in (header + b"1\n", header + b"0262144\n", first_record + b"262144\n",
                           first_record.replace(b"offset_bytes=131072", b"offset_bytes=0"),
                           first_record.rstrip(b"\n")):
                repeat.write_bytes(record)
                report = invoke(1, root / "absent", hashlib.sha256(record).hexdigest())
                self.assertEqual(report["reason"], "repeat-bad-block-scan-format")
                self.assertNotIn("bad_block_scans", report)
            repeat.unlink()
            os.link(first, repeat)
            self.assertEqual(invoke(1, root / "absent")["reason"], "shared-bad-block-scan-input")
            repeat.unlink()
            repeat.write_bytes(first_record)

            # Replace a scan with identical bytes after the real capture comparison.
            # Its digest is unchanged, so the retained file witness must reject it.
            replace_after_capture = """
import runpy
import sys
from pathlib import Path
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
main = runpy.run_path(sys.argv[0])["main"]
original = main.__globals__["verify_raw_capture"]
def replace_scan(*args):
    result = original(*args)
    assert result[0] is None
    scan = Path(sys.argv[sys.argv.index("--repeat-bad-block-scan") + 1])
    replacement = scan.with_suffix(".replacement")
    replacement.write_bytes(scan.read_bytes())
    replacement.replace(scan)
    return result
main.__globals__["verify_raw_capture"] = replace_scan
sys.exit(main())
"""
            report = invoke(1, launcher=("-c", replace_after_capture))
            self.assertEqual(report["reason"], "repeat-bad-block-scan-unavailable-or-changed")
            self.assertFalse(report["verified"])
            self.assertNotIn("bad_block_scans", report)
            self.assertEqual(first.read_bytes(), first_record)
            self.assertEqual(repeat.read_bytes(), first_record)

            result = self.invoke(root / "absent", raw_pin, "raw-page-oob", 0, base)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertFalse(result.stdout)

            first.write_bytes(header)
            repeat.write_bytes(header)
            packed.write_bytes(b"p" * WINDOW)
            empty_pin = hashlib.sha256(header).hexdigest()
            result = self.invoke(raw, raw_pin, "raw-page-oob", 0, (
                "--packed-projection", str(packed), "--packed-sha256", hashlib.sha256(packed.read_bytes()).hexdigest(),
                "--bad-block-scan", str(first), "--bad-block-scan-sha256", empty_pin,
                "--repeat-bad-block-scan", str(repeat), "--repeat-bad-block-scan-sha256", empty_pin,
            ))
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["skipped_blocks"], 0)
            self.assertTrue(report["bad_block_scans"]["scans_agree"])
            self.assertTrue(report["bad_block_scans"]["packed_omissions_match"])

    def test_repeat_raw_checks_both_files_including_oob(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw, repeat = root / "raw", root / "repeat"
            sample = (b"\xa5" * PAGE + b"\x3c" * OOB) * (WINDOW // PAGE)
            digest = hashlib.sha256(sample).hexdigest()
            raw.write_bytes(sample)
            repeat.write_bytes(sample)

            def compare(path, expected, status):
                result = self.invoke(raw, digest, "raw-page-oob", 0, (
                    "--repeat-raw", str(path), "--repeat-raw-sha256", expected))
                self.assertEqual(result.returncode, status, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual(report["verified"], status == 0)
                self.assertFalse(report["recovery_qualified"])
                return report

            report = compare(repeat, digest, 0)
            self.assertEqual(report["repeat_raw"], "matched")
            self.assertEqual(report["repeat_raw_sha256"], digest)
            self.assertNotIn("repeat_raw_differences", report)
            hardlink = root / "alias"
            os.link(raw, hardlink)
            self.assertEqual(compare(hardlink, digest, 1)["reason"], "shared-capture-input")
            symlink = root / "symlink"
            symlink.symlink_to(repeat)
            self.assertEqual(compare(symlink, digest, 1)["reason"], "repeat-raw-input-type")

            repeat.write_bytes(sample[:-1])
            self.assertEqual(compare(repeat, digest, 1)["reason"], "repeat-raw-capacity")
            changed = bytearray(sample)
            second_page = PAGE + OOB
            second_block = (ERASE // PAGE) * (PAGE + OOB)
            for offset in (PAGE, second_page, second_page + PAGE, second_block):
                changed[offset] ^= 1
            repeat.write_bytes(changed)
            report = compare(repeat, digest, 1)
            self.assertEqual(report["reason"], "repeat-raw-digest")
            self.assertNotIn("repeat_raw_differences", report)
            changed_digest = hashlib.sha256(changed).hexdigest()
            report = compare(repeat, changed_digest, 1)
            self.assertEqual(report["reason"], "repeat-raw-disagreement")
            self.assertNotIn("repeat_raw", report)
            self.assertEqual(report["repeat_raw_differences"], {
                "raw_sha256": digest,
                "repeat_raw_sha256": changed_digest,
                "matching_pages": WINDOW // PAGE - 3,
                "data_only_pages": 1,
                "oob_only_pages": 1,
                "data_and_oob_pages": 1,
                "affected_erase_blocks": 2,
            })
            self.assertEqual(raw.read_bytes(), sample)
            self.assertEqual(repeat.read_bytes(), changed)

    def test_stream_capacity_uses_verified_packed_window_and_reserves(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw, repeat, packed, stream = (root / name for name in ("raw", "repeat", "packed", "stream"))
            bootloader, linux = root / "bootloader", root / "linux"
            pages = [bytes([index]) * PAGE for index in range(WINDOW // PAGE)]
            raw_bytes = b"".join(page + b"\xff" * OOB for page in pages)
            packed_bytes = b"".join(pages[:ERASE // PAGE] + pages[2 * ERASE // PAGE:])
            raw_digest = hashlib.sha256(raw_bytes).hexdigest()
            raw.write_bytes(raw_bytes)
            repeat.write_bytes(raw_bytes)
            packed.write_bytes(packed_bytes)
            bootloader.write_text(f"boot 0 {ERASE}\nrootfs {ERASE} {WINDOW}\n")
            linux.write_text(f"rootfs\t{ERASE}\t{WINDOW}\nboot\t0\t{ERASE}\n")
            base = [
                "--bootloader-map", str(bootloader), "--linux-map", str(linux),
                "--partition-role", "rootfs",
                "--packed-projection", str(packed), "--packed-sha256", hashlib.sha256(packed_bytes).hexdigest(),
                "--skip-block-offset", str(2 * ERASE),
                "--repeat-raw", str(repeat), "--repeat-raw-sha256", raw_digest,
            ]

            def budget_flags(path, size, digest, reserve):
                return ["--stream-file", str(path), "--stream-bytes", str(size),
                        "--stream-sha256", digest, "--reserve-erase-blocks", str(reserve)]

            for size, reserve, required, remaining, fit in (
                    (ERASE - 1, 1, 1, 0, True), (ERASE, 1, 1, 0, True),
                    (ERASE + 1, 1, 2, -1, False), (ERASE, 2, 1, -1, False)):
                with self.subTest(size=size, reserve=reserve):
                    contents = b"p" * size
                    stream.write_bytes(contents)
                    checksum = hashlib.sha256(contents).hexdigest()
                    result = self.invoke(raw, raw_digest, "raw-page-oob", 0,
                                         base + budget_flags(stream, size, checksum, reserve))
                    self.assertEqual(result.returncode, 0 if fit else 1, result.stderr)
                    report = json.loads(result.stdout)
                    self.assertTrue(report["verified"])
                    self.assertFalse(report["recovery_qualified"])
                    self.assertEqual(report["capacity_assessment"], {
                        "scope": "observed-packed-data-only", "stream_bytes": size,
                        "stream_sha256": checksum, "stream_erase_blocks": required,
                        "packed_erase_blocks": 2, "reserve_erase_blocks": reserve,
                        "remaining_erase_blocks": remaining, "fits": fit,
                    })
                    self.assertEqual(stream.read_bytes(), contents)

            checksum = hashlib.sha256(stream.read_bytes()).hexdigest()
            opts = budget_flags(stream, ERASE, checksum, 1)
            for extra in (opts, base[:-4] + opts, base + opts[:-2],
                          base + budget_flags(stream, ERASE, checksum, 0)):
                result = self.invoke("absent", raw_digest, "raw-page-oob", 0, extra)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0, base + opts[:-4] + [
                "--stream-sha256", "0" * 64, "--reserve-erase-blocks", "1",
            ])
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["reason"], "stream-digest")
            self.assertNotIn("capacity_assessment", report)
            packed_hash = hashlib.sha256(packed_bytes).hexdigest()
            result = self.invoke(raw, raw_digest, "raw-page-oob", 0,
                                 base + budget_flags(packed, len(packed_bytes), packed_hash, 1))
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["reason"], "shared-capture-input")
            self.assertNotIn("capacity_assessment", report)

    def test_repeat_raw_options_require_a_complete_raw_window_and_digest(self):
        flags = ["--repeat-raw", "absent", "--repeat-raw-sha256", "b" * 64]
        for representation, extra in (
                ("raw-page-oob", flags[:2]), ("raw-page-oob", flags[2:]),
                ("raw-page-oob", flags[:3] + ["invalid"]), ("packed-data", flags)):
            with self.subTest(representation=representation, extra=extra):
                result = self.invoke("absent", "a" * 64, representation, 0, extra)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_invalid_projection_options_before_opening_files(self):
        raw_hash = "a" * 64
        base = ["--packed-projection", "absent", "--packed-sha256", "b" * 64]
        for representation, extra in (
                ("packed-data", base), ("raw-page-oob", base[:2]),
                ("raw-page-oob", ["--skip-block-offset", str(ERASE)]),
                ("raw-page-oob", base + ["--skip-block-offset", str(4 * ERASE)]),
                ("raw-page-oob", base + ["--skip-block-offset", str(ERASE + 1)]),
                ("raw-page-oob", base + ["--skip-block-offset", str(2 * ERASE)] * 2),
                ("raw-page-oob", base + ["--skip-block-offset", str(2 * ERASE),
                                         "--skip-block-offset", str(ERASE)])):
            with self.subTest(representation=representation, extra=extra):
                result = self.invoke("absent", raw_hash, representation, 0, extra)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_stock_hamming_reference_distinguishes_matching_and_all_ff_pages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw = root / "raw"
            packed = root / "packed"
            # Byte 16, bit 0 yields a9 aa ab in the published Linux
            # non-SmartMedia ordering. Swapping the first two bytes changes it.
            first_page = bytes(16) + b"\x01" + bytes(PAGE - 17)
            first_spare = b"\xff" * 40 + bytes.fromhex("a9aaab") + b"\xff" * 21
            all_ff = b"\xff" * (PAGE + OOB)
            third_page = bytes(PAGE)
            spare_with_metadata = b"\xff" * 12 + b"\x00" + b"\xff" * (OOB - 13)
            raw_bytes = first_page + first_spare + all_ff + third_page + spare_with_metadata
            packed_bytes = first_page + all_ff[:PAGE] + third_page
            packed.write_bytes(packed_bytes)
            raw.write_bytes(raw_bytes)
            extra = ["--reference-ecc", "linux-hamming-256", "--packed-projection", str(packed),
                     "--packed-sha256", hashlib.sha256(packed_bytes).hexdigest()]
            geometry = {"offset-bytes": 0, "window-bytes": 3 * PAGE,
                        "chip-bytes": 3 * PAGE, "erase-bytes": PAGE}

            def check(data, expected, *arguments):
                result = self.invoke(raw, hashlib.sha256(data).hexdigest(),
                                     "raw-page-oob", 0, arguments, **geometry)
                self.assertEqual(result.returncode, expected, result.stderr)
                return json.loads(result.stdout)

            report = check(raw_bytes, 0, *extra)
            self.assertEqual(report["reference_ecc"], {
                "profile": "linux-hamming-256", "matching_pages": 2,
                "different_pages": 0, "all_ff_pages": 1})
            self.assertEqual(report["packed_projection"], "matched")
            self.assertFalse(report["recovery_qualified"])

            ecc_index = PAGE + 40
            changed = raw_bytes[:ecc_index] + bytes.fromhex("aaa9") + raw_bytes[ecc_index + 2:]
            raw.write_bytes(changed)
            report = check(changed, 1, *extra)
            self.assertEqual(report["reason"], "reference-ecc-mismatch")
            self.assertEqual(report["reference_ecc"]["different_pages"], 1)
            self.assertEqual(report["sha256"], hashlib.sha256(changed).hexdigest())
            report = check(raw_bytes, 1, *extra)
            self.assertEqual(report["reason"], "raw-digest")
            self.assertNotIn("reference_ecc", report)

            raw.write_bytes(all_ff * 3)
            report = check(all_ff * 3, 0, *extra[:2])
            self.assertEqual(report["reference_ecc"]["matching_pages"], 0)
            self.assertEqual(report["reference_ecc"]["all_ff_pages"], 3)
            self.assertFalse(report["recovery_qualified"])

    def test_stock_hamming_reference_requires_raw_geometry(self):
        reference = ["--reference-ecc", "linux-hamming-256"]
        result = self.invoke("absent", "a" * 64, "raw-page-oob", 0, reference,
                             **{"oob-bytes": 128})
        self.assertEqual(result.returncode, 2, result.stderr)
        result = self.invoke("absent", "a" * 64, "packed-data", 0, reference)
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_capture_is_bound_to_matching_partition_observations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bootloader = root / "bootloader.tsv"
            linux = root / "linux.tsv"
            raw = root / "capture"
            boot_bytes = f"boot 0 {ERASE}\nrootfs {ERASE} {WINDOW}\n".encode()
            linux_bytes = f"rootfs\t{ERASE}\t{WINDOW}\nboot\t0\t{ERASE}\n".encode()
            bootloader.write_bytes(boot_bytes)
            linux.write_bytes(linux_bytes)
            data = b"\xff" * ((PAGE + OOB) * (WINDOW // PAGE))
            raw.write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            map_flags = ["--bootloader-map", str(bootloader), "--linux-map", str(linux),
                         "--partition-role", "rootfs"]
            args = map_flags + ["--reference-ecc", "linux-hamming-256"]
            result = self.invoke(raw, digest, "raw-page-oob", 0, args)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertTrue(report["verified"])
            self.assertFalse(report["recovery_qualified"])
            self.assertEqual(report["reference_ecc"]["all_ff_pages"], WINDOW // PAGE)
            evidence = report["partition_maps"]
            self.assertTrue(evidence["maps_agree"])
            self.assertEqual(evidence["role"], "rootfs")
            self.assertEqual(evidence["bootloader_sha256"], hashlib.sha256(boot_bytes).hexdigest())
            self.assertEqual(evidence["linux_sha256"], hashlib.sha256(linux_bytes).hexdigest())

            pins = ["--bootloader-map-sha256", evidence["bootloader_sha256"],
                    "--linux-map-sha256", evidence["linux_sha256"]]
            result = self.invoke(raw, digest, "raw-page-oob", 0, args + pins)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json.loads(result.stdout)["partition_maps"]["map_digests_verified"])

            def refused(arguments, reason, **geometry):
                # Using an absent capture proves refusal before capture access.
                result = self.invoke(root / "absent", digest, "raw-page-oob", 0,
                                     arguments, **geometry)
                self.assertEqual(result.returncode, 1, result.stderr)
                parsed = json.loads(result.stdout)
                self.assertEqual(parsed["reason"], reason)
                self.assertFalse(parsed["verified"])
                self.assertFalse(parsed["recovery_qualified"])
                self.assertNotIn("reference_ecc", parsed)
                return parsed["partition_maps"]

            evidence = refused(args, "partition-window-mismatch", **{"offset-bytes": 0})
            self.assertTrue(evidence["maps_agree"])
            self.assertNotIn("role", evidence)
            refused(map_flags[:-1] + ["unknown"], "partition-window-mismatch")
            evidence = refused(args + pins[:-1] + ["a" * 64], "partition-map-unverified")
            self.assertEqual(evidence["source"], "linux")
            self.assertEqual(evidence["reason"], "input-digest-mismatch")

            replace_after_capture = """
import runpy
import sys
from pathlib import Path
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
main = runpy.run_path(sys.argv[0])["main"]
original = main.__globals__["verify_raw_capture"]
def replace_map(*args):
    result = original(*args)
    assert result[0] is None
    path = Path(sys.argv[sys.argv.index("--linux-map") + 1])
    replacement = path.with_suffix(".replacement")
    replacement.write_bytes(path.read_bytes())
    replacement.replace(path)
    return result
main.__globals__["verify_raw_capture"] = replace_map
sys.exit(main())
"""
            result = self.invoke(raw, digest, "raw-page-oob", 0, args + pins,
                                 launcher=("-c", replace_after_capture))
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(result.stdout)
            self.assertFalse(report["verified"])
            self.assertFalse(report["recovery_qualified"])
            self.assertEqual(report["reason"], "partition-map-unverified")
            self.assertNotIn("reference_ecc", report)
            evidence = report["partition_maps"]
            self.assertFalse(evidence["maps_agree"])
            self.assertEqual(evidence["source"], "linux")
            self.assertEqual(evidence["reason"], "input-changed")
            self.assertNotIn("role", evidence)
            self.assertNotIn("map_digests_verified", evidence)
            self.assertEqual(linux.read_bytes(), linux_bytes)
            self.assertEqual(raw.read_bytes(), data)
            without_pins = self.invoke(raw, digest, "raw-page-oob", 0, args,
                                       launcher=("-c", replace_after_capture))
            self.assertEqual(without_pins.returncode, 1, without_pins.stderr)
            self.assertEqual(json.loads(without_pins.stdout)["partition_maps"]["reason"],
                             "input-changed")

            linux.write_bytes(f"boot 0 {ERASE}\nrootfs {ERASE} {2 * ERASE}\n".encode())
            evidence = refused(args, "partition-map-unverified")
            self.assertEqual(evidence["differing_roles"], ["rootfs"])
            linux.unlink()
            os.link(bootloader, linux)
            evidence = refused(args, "partition-map-unverified")
            self.assertEqual(evidence["reason"], "shared-input")

            result = self.invoke(root / "absent", digest, "raw-page-oob", 0, map_flags[:4])
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, b"")
            result = self.invoke(root / "absent", digest, "raw-page-oob", 0, pins)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, b"")

    def test_invalid_geometry_and_omissions_are_refused(self):
        for name, omitted, overrides in (
                ("raw-page-oob", 1, {}),
                ("packed-data", 3, {}),
                ("packed-data", -1, {}),
                ("packed-data", 1, {"offset-bytes": 1}),
                ("packed-data", 1, {"offset-bytes": 3 * ERASE}),
                ("packed-data", 1, {"window-bytes": WINDOW - PAGE}),
                ("packed-data", 1, {"page-bytes": 2049}),
                ("packed-data", 1, {"oob-bytes": 0}),
                ("raw-page-oob", 0, {"oob-bytes": (1 << 63) - 1})):
            with self.subTest(representation=name, omitted=omitted, overrides=overrides):
                result = self.invoke(
                    "absent", "a" * 64, name, omitted, **overrides)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, b"")

    def test_regular_sparse_file_and_special_files(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "capture"
            with path.open("wb") as file:
                file.truncate(2 * ERASE)
            digest = hashlib.sha256(bytes(2 * ERASE)).hexdigest()
            result = self.invoke(path, digest, "packed-data", 1)
            self.assertEqual(result.returncode, 0, result.stderr)
            link = root / "link"
            link.symlink_to(path)
            pipe = root / "pipe"
            os.mkfifo(pipe)
            for invalid_input in (link, pipe, root):
                with self.subTest(file=invalid_input.name):
                    result = self.invoke(invalid_input, digest, "packed-data", 1)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["reason"],
                                     "input-type")


if __name__ == "__main__":
    unittest.main()
