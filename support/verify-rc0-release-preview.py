# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Match a trusted local plan-install report to two verified QEMU archive receipts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


IMAGE_FILES = (
    "zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
    "buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv",
    "host-license-manifest.csv", "legal-files.sha256",
)
SOURCE_FILES = ("rc0-source.tar.gz", "spdx.schema.json")
NATIVE_FILES = ("rootfs.squashfs", "rc0-xz-comparison.txt")
NATIVE_HEADER = b"format=phantowd-rc0-native-release-v1\n"
SHA256 = re.compile(rb"[0-9a-f]{64}")
# Keep the preview's payload limits aligned with the signed manifest reader.
MAX_ARTIFACT_BYTES = 1 << 30
MAX_BUNDLE_BYTES = 2 << 30
MAX_STAGING_LIMIT_BYTES = (1 << 63) - 1
IMAGE_HEADER = re.compile(
    rb"format=phantowd-rc0-reproducibility-v2\ncommit=([0-9a-f]{40})\ntree=[0-9a-f]{40}\n"
    rb"run_id=[1-9][0-9]*\nrun_attempt=[1-9][0-9]*\nlanes=one,two\n"
    rb"flashable=no\ninstallable=no\ncomparison=byte-for-byte\nsha256sums=\n"
)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON field")
        result[key] = value
    return result


def read_bounded(path, limit):
    expected = path.stat()
    if not stat.S_ISREG(expected.st_mode):
        raise ValueError("evidence must be a regular file")
    if expected.st_size > limit:
        raise ValueError("evidence exceeds its size limit")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(expected, opened):
            raise ValueError("evidence changed before it could be read")
        data = stream.read(limit + 1)
        observed = os.fstat(stream.fileno())
    if len(data) > limit:
        raise ValueError("evidence exceeds its size limit")
    if (len(data) != observed.st_size or not os.path.samestat(opened, path.stat())
            or (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns)
            != (observed.st_size, observed.st_mtime_ns, observed.st_ctime_ns)):
        raise ValueError("evidence changed while it was read")
    return data


def checksum_rows_match(rows, names):
    pattern = b"".join(rb"[0-9a-f]{64}  " + re.escape(name.encode("ascii")) + b"\n" for name in names)
    return re.fullmatch(pattern, rows) is not None


def split_native_release(receipt):
    if not receipt.startswith(NATIVE_HEADER):
        return receipt, b""
    base_pin, xz_pin, marker, embedded = receipt[len(NATIVE_HEADER):].split(b"\n", 3)
    base, separator, xz = embedded.partition(b"\nxz_comparison=\n")
    base += b"\n"
    if (marker != b"base_receipt=" or not separator or not xz
            or base_pin != b"base_receipt_sha256=" + hashlib.sha256(base).hexdigest().encode()
            or xz_pin != b"xz_comparison_sha256=" + hashlib.sha256(xz).hexdigest().encode()):
        raise ValueError("invalid embedded native XZ release digest")
    return base, xz


def native_comparison_fields(comparison, image, header):
    fields = {}
    for row in comparison.splitlines(keepends=True):
        match = re.fullmatch(rb"([a-z0-9_]+)=([a-z0-9-]+)\n", row)
        if match is None or match[1] in fields:
            raise ValueError("invalid or duplicate native XZ comparison field")
        fields[match[1]] = match[2]
    version = fields.get(b"format")
    if (version not in (b"phantowd-rc0-native-xz-comparison-v1", b"phantowd-rc0-native-xz-comparison-v2",
                        b"phantowd-rc0-native-xz-comparison-v3")
            or fields.get(b"comparison") != b"byte-for-byte" or fields.get(b"read_only_qemu_boots") != b"2"
            or fields.get(b"flashable") != b"no" or fields.get(b"installable") != b"no"):
        raise ValueError("a complete native XZ comparison is required")
    boot = image[header.end():].splitlines()[:3]
    for row, name in zip(boot, (b"kernel_sha256", b"dtb_sha256", b"ext2_sha256"), strict=True):
        if fields.get(name) != row[:64]:
            raise ValueError("the native XZ comparison differs from the RC0 boot files")
    identity = b"".join(header[0].splitlines(keepends=True)[1:5])
    for lane in (b"one", b"two"):
        prefix = b"lane_" + lane
        source = b"format=phantowd-rc0-research-source-v2\n" + identity + b"lane=" + lane + b"\nflashable=no\ninstallable=no\n"
        if (fields.get(prefix + b"_source_sha256") != hashlib.sha256(source).hexdigest().encode()
                or not SHA256.fullmatch(fields.get(prefix + b"_serial_sha256", b""))):
            raise ValueError("the native XZ comparison differs from the RC0 source lanes")
        if version != b"phantowd-rc0-native-xz-comparison-v1":
            for phase in (b"seed", b"verify", b"rotated"):
                if (fields.get(b"management_qemu_boots") != b"6"
                        or not SHA256.fullmatch(fields.get(prefix + b"_persistence_" + phase + b"_sha256", b""))):
                    raise ValueError("the native XZ comparison lacks management boot evidence")
        if version == b"phantowd-rc0-native-xz-comparison-v3":
            for role in (b"server", b"client"):
                if (fields.get(b"mixed_qemu_boots") != b"4"
                        or not SHA256.fullmatch(fields.get(prefix + b"_mixed_" + role + b"_sha256", b""))):
                    raise ValueError("the native XZ comparison lacks mixed service evidence")
    guest_logs = [b"serial"]
    if version != b"phantowd-rc0-native-xz-comparison-v1":
        guest_logs.extend((b"persistence_seed", b"persistence_verify", b"persistence_rotated"))
    if version == b"phantowd-rc0-native-xz-comparison-v3":
        guest_logs.extend((b"mixed_server", b"mixed_client"))
    for log in guest_logs:
        if fields[b"lane_one_" + log + b"_sha256"] == fields[b"lane_two_" + log + b"_sha256"]:
            raise ValueError(f"the native XZ comparison shares a guest log between lanes ({log.decode('ascii')})")
    for number in (b"squashfs_bytes", b"verified_paths"):
        value = fields.get(number, b"")
        if not re.fullmatch(rb"[1-9][0-9]{0,19}", value) or int(value) >= 1 << 64:
            raise ValueError("the native XZ comparison has invalid file sizes")
    if int(fields[b"squashfs_bytes"]) > MAX_ARTIFACT_BYTES:
        raise ValueError("the native XZ image exceeds the release payload limit")
    xz_hash = fields.get(b"squashfs_sha256", b"")
    if not SHA256.fullmatch(xz_hash) or not SHA256.fullmatch(fields.get(b"packing_report_sha256", b"")):
        raise ValueError("invalid native XZ image or packing evidence")
    return fields


def parse_receipt(receipt):
    """Return the boot comparison, signed payload roster and known versions and sizes."""
    image, native = split_native_release(receipt)
    source_rows = b""
    names = IMAGE_FILES
    versions = None
    format_line, _, remainder = image.partition(b"\n")
    if format_line in (b"format=phantowd-rc0-research-release-v1", b"format=phantowd-rc0-research-release-v2"):
        pin_line, _, embedded = remainder.partition(b"\n")
        if format_line.endswith(b"-v2"):
            version_header = re.match(rb"buildroot_version=([0-9]+\.[0-9]+\.[0-9]+)\n"
                                      rb"kernel_version=([0-9]+\.[0-9]+\.[0-9]+)\n", embedded)
            if version_header is None:
                raise ValueError("invalid RC0 research component versions")
            versions = {"buildroot": version_header[1].decode("ascii"), "kernel": version_header[2].decode("ascii")}
            embedded = embedded[version_header.end():]
        body, separator, source_rows = embedded.partition(b"\nsource_sha256sums=\n")
        image = body + b"\n"
        if not separator or pin_line != b"image_comparison_sha256=" + hashlib.sha256(image).hexdigest().encode():
            raise ValueError("the embedded RC0 image comparison digest differs")
        if not checksum_rows_match(source_rows, SOURCE_FILES):
            raise ValueError("the RC0 research source payload roster differs")
        names += SOURCE_FILES

    header = IMAGE_HEADER.match(image)
    if header is None or not checksum_rows_match(image[header.end():], IMAGE_FILES):
        raise ValueError("expected the full RC0 image comparison")
    checksums = image[header.end():] + source_rows
    sizes = {}
    if native:
        fields = native_comparison_fields(native, image, header)
        checksums += (fields[b"squashfs_sha256"] + b"  rootfs.squashfs\n"
                      + hashlib.sha256(native).hexdigest().encode() + b"  rc0-xz-comparison.txt\n")
        sizes = {"rootfs.squashfs": int(fields[b"squashfs_bytes"]), "rc0-xz-comparison.txt": len(native)}
        names += NATIVE_FILES
    return image, header[1].decode("ascii"), checksums, names, versions, sizes


def verified_payloads(report, receipt, parsed):
    _, commit, checksums, names, versions, sizes = parsed
    if not (
        all(report[key] is True for key in (
            "valid", "signature_valid", "target_matched", "channel_matched",
            "artifacts_checked", "artifacts_valid",
        ))
        and report["installation_authorized"] is False
        and report["hardware_qualified"] is False
        and report["model_id"] == report["requested_model_id"] == "phantowd-ex4-research"
        and report["hardware_revisions"] == ["qemu-armv5-only"]
        and report["requested_hardware_revision"] == "qemu-armv5-only"
        and report["channel"] == report["requested_channel"] == "nightly"
        and report["source_commit"] == report["expected_source_commit"] == commit
        and report["source_commit_status"] == report["artifact_checksums_status"] == "matched"
        and report["expected_rc0_comparison_sha256"] == hashlib.sha256(receipt).hexdigest()
        and report["expected_artifact_checksums_sha256"] == hashlib.sha256(checksums).hexdigest()
        and re.fullmatch(r"[0-9a-f]{64}", report["manifest_sha256"]) is not None
    ):
        return None

    if "signed_rc0_comparison_sha256" in report or "rc0_comparison_status" in report:
        if (report.get("rc0_comparison_status") != "matched"
                or report.get("signed_rc0_comparison_sha256") != report["expected_rc0_comparison_sha256"]):
            return None

    if versions is not None and (report.get("component_versions") != versions
                                 or report.get("expected_component_versions") != versions
                                 or report.get("component_versions_status") != "matched"):
        return None
    artifacts = report["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != len(names):
        return None
    remaining_names = set(names)
    payloads = []
    for artifact in artifacts:
        name, role = artifact["name"], artifact["role"]
        expected, actual = artifact["expected_size_bytes"], artifact["actual_size_bytes"]
        if (not isinstance(name, str) or name not in remaining_names or re.fullmatch(r"[a-z][a-z0-9-]{0,31}", role) is None
                or type(expected) is not int or type(actual) is not int
                or not 0 < expected <= MAX_ARTIFACT_BYTES or actual != expected or expected != sizes.get(name, expected)
                or artifact["sha256_match"] is not True or artifact["valid"] is not True):
            return None
        remaining_names.remove(name)
        payloads.append({"name": name, "role": role, "size_bytes": expected, "destination": "unassigned"})
    if sum(item["size_bytes"] for item in payloads) > MAX_BUNDLE_BYTES:
        return None
    return payloads


def matches_staging_budget(plan, candidate, fallback):
    if "staging_budget" not in plan:
        return True
    budget = plan["staging_budget"]
    if not isinstance(budget, dict) or budget.get("fits") is not True:
        return False

    limit = budget.get("limit_bytes")
    candidate_bytes = sum(item["size_bytes"] for item in candidate)
    fallback_bytes = sum(item["size_bytes"] for item in fallback)
    required_bytes = candidate_bytes + fallback_bytes
    if type(limit) is not int or not required_bytes <= limit <= MAX_STAGING_LIMIT_BYTES:
        return False

    expected_sizes = {
        "candidate_payload_bytes": candidate_bytes,
        "fallback_payload_bytes": fallback_bytes,
        "required_payload_bytes": required_bytes,
    }
    return (
        budget.keys() == expected_sizes.keys() | {"limit_bytes", "fits"}
        and all(type(budget[key]) is int and budget[key] == expected
                for key, expected in expected_sizes.items())
    )


def matches_trial_images(plan, candidate_checksums, fallback_checksums):
    schema = plan["schema_version"]
    if type(schema) is not int:
        return False
    has_native = "rc0_native_trial_images" in plan
    if schema == 1:
        return "rc0_trial_images" not in plan and not has_native
    if schema not in (2, 3, 4) or has_native != (schema in (3, 4)):
        return False
    candidate = candidate_checksums.splitlines(keepends=True)[:3]
    fallback = fallback_checksums.splitlines(keepends=True)[:3]
    legacy = {
        "candidate_sha256": hashlib.sha256(b"".join(candidate)).hexdigest(),
        "fallback_sha256": hashlib.sha256(b"".join(fallback)).hexdigest(),
    }
    if candidate[2] == fallback[2] or plan.get("rc0_trial_images") != legacy:
        return False
    if not has_native:
        return True
    native = next((row for row in candidate_checksums.splitlines(keepends=True)
                   if row.endswith(b"  rootfs.squashfs\n")), None)
    if native is None:
        return False
    fallback_digest = legacy["fallback_sha256"]
    if schema == 4:
        fallback_native = next((row for row in fallback_checksums.splitlines(keepends=True)
                                if row.endswith(b"  rootfs.squashfs\n")), None)
        if fallback_native is None or native == fallback_native:
            return False
        fallback_digest = hashlib.sha256(b"".join(fallback[:2]) + fallback_native).hexdigest()
    return plan["rc0_native_trial_images"] == {
        "candidate_sha256": hashlib.sha256(b"".join(candidate[:2]) + native).hexdigest(),
        "fallback_sha256": fallback_digest,
    }


def matches_approved_manifest(report, payloads, parsed_receipt, manifest_bytes):
    if hashlib.sha256(manifest_bytes).hexdigest() != report["manifest_sha256"]:
        return False

    manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=unique_object)
    schema = manifest["schema_version"]
    fields = ("source_commit", "model_id", "hardware_revisions", "channel", "release_version", "signing_key_id")
    policy = report["installer_policy"]
    if (manifest["format"] != "phantowd-release-manifest" or manifest["product"] != "phantowd"
            or type(schema) is not int or schema not in (1, 2)
            or any(manifest[field] != report[field] for field in fields)
            or policy["evaluated"] is not True or policy["compatible"] is not True
            or policy["installation_authorized"] is not False
            or policy["minimum_installer"] != manifest["minimum_installer"]):
        return False

    if schema == 2:
        if not (manifest.get("rc0_comparison_sha256") == report.get("signed_rc0_comparison_sha256")
                == report["expected_rc0_comparison_sha256"] and report.get("rc0_comparison_status") == "matched"):
            return False
    elif ("rc0_comparison_sha256" in manifest or "signed_rc0_comparison_sha256" in report
          or "rc0_comparison_status" in report):
        return False

    _, _, checksums, _, versions, _ = parsed_receipt
    if versions is not None and (manifest["buildroot_version"] != versions["buildroot"]
                                 or manifest["kernel_version"] != versions["kernel"]):
        return False
    hashes = {name.decode("ascii"): sha256.decode("ascii")
              for sha256, name in (row.split(b"  ", 1) for row in checksums.splitlines())}
    expected = {
        item["name"]: {"name": item["name"], "role": item["role"],
                       "size_bytes": item["size_bytes"], "sha256": hashes[item["name"]]}
        for item in payloads
    }
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or len(artifacts) != len(expected):
        return False
    for artifact in artifacts:
        if type(artifact["size_bytes"]) is not int or artifact != expected.pop(artifact["name"], None):
            return False
    return not expected


def matches_preview(plan, candidate_receipt, fallback_receipt, approved_manifests=None):
    candidate = plan["verification"]
    fallback_pin = plan["fallback"]
    fallback = fallback_pin["verification"]
    if plan["schema_version"] == 4 and (approved_manifests is None
            or any(report.get("rc0_comparison_status") != "matched" for report in (candidate, fallback))):
        return False
    upgrade = candidate["upgrade_prerequisite"]
    parsed_candidate = parse_receipt(candidate_receipt)
    parsed_fallback = parse_receipt(fallback_receipt)
    payloads = verified_payloads(candidate, candidate_receipt, parsed_candidate)
    fallback_payloads = verified_payloads(fallback, fallback_receipt, parsed_fallback)
    matched = (
        plan["format"] == "phantowd-installation-preview"
        and matches_trial_images(plan, parsed_candidate[2], parsed_fallback[2])
        and plan["mode"] == "verify-only" and plan["status"] == "refused"
        and plan["staging_verified"] is True
        and plan["installation_authorized"] is False and plan["write_operations"] == []
        and payloads is not None and type(plan["logical_payloads"]) is list
        and all(type(item["size_bytes"]) is int for item in plan["logical_payloads"])
        and plan["logical_payloads"] == payloads
        and fallback_payloads is not None
        and matches_staging_budget(plan, payloads, fallback_payloads)
        and fallback_pin["expected_manifest_sha256"] == fallback["manifest_sha256"]
        and upgrade["evaluated"] is True and upgrade["strictly_newer"] is True
        and upgrade["current_version"] == fallback["release_version"]
        and upgrade["release_version"] == candidate["release_version"]
    )
    if not matched or approved_manifests is None:
        return matched
    candidate_manifest, fallback_manifest = approved_manifests
    return (
        matches_approved_manifest(candidate, payloads, parsed_candidate, candidate_manifest)
        and matches_approved_manifest(fallback, fallback_payloads, parsed_fallback, fallback_manifest)
    )


def matches_native_fallback_log(plan, serial):
    boot_sets = plan["rc0_native_trial_images"]
    candidate, fallback = boot_sets["candidate_sha256"], boot_sets["fallback_sha256"]
    expected = f"RC0 trial boot sets candidate_sha256={candidate} fallback_sha256={fallback}".encode("ascii")
    binding = f"phantowd_update_trial_images={candidate}:{fallback}".encode("ascii")
    boot_records = []
    kernel_commands = []
    root_mounts = []
    for index, line in enumerate(serial.splitlines()):
        if line.startswith(b"RC0 trial boot sets"):
            boot_records.append((index, line))
        if line.startswith(b"Kernel command line: "):
            kernel_commands.append((index, line.split()))
        if line.startswith(b"VFS: Mounted root "):
            root_mounts.append(index)
    if len(boot_records) != 1 or boot_records[0][1] != expected or len(kernel_commands) != 4 or len(root_mounts) != 4:
        return False
    previous = boot_records[0][0]
    for (index, arguments), mounted, phase in zip(kernel_commands, root_mounts, (None, b"seed", b"reopen", b"audit")):
        boot_binding = [arg for arg in arguments if arg.startswith(b"phantowd_update_trial_images=")]
        phase_args = [arg for arg in arguments if arg.startswith(b"phantowd_update_trial_reboot=")]
        expected_phase = [] if phase is None else [b"phantowd_update_trial_reboot=" + phase]
        if not previous < index < mounted or boot_binding != [binding] or phase_args != expected_phase:
            return False
        previous = mounted
    checker = Path(__file__).with_name("tests") / "verify-rc0-update-trial-log.awk"
    command = ["awk", "-v", "mode=verify-native-trial-native-fallback-approval", "-f", str(checker)]
    return subprocess.run(command, input=serial, timeout=5, check=False).returncode == 0


def main(args):
    if len(args) == 3 and args[0] == "--native-release":
        try:
            base, xz = (read_bounded(Path(path), 8192) for path in args[1:])
            receipt = (NATIVE_HEADER + b"base_receipt_sha256=" + hashlib.sha256(base).hexdigest().encode()
                       + b"\nxz_comparison_sha256=" + hashlib.sha256(xz).hexdigest().encode()
                       + b"\nbase_receipt=\n" + base + b"xz_comparison=\n" + xz)
            if len(receipt) > 8192:
                raise ValueError("combined native XZ release receipt exceeds its size limit")
            parse_receipt(receipt)
        except (OSError, ValueError) as error:
            sys.exit(f"RC0 native release receipt creation failed: {error}")
        sys.stdout.buffer.write(receipt)
        return
    if len(args) == 2 and args[0] == "--xz-receipt":
        try:
            receipt = read_bounded(Path(args[1]), 8192)
            parse_receipt(receipt)
            _, native = split_native_release(receipt)
        except (OSError, ValueError) as error:
            sys.exit(f"RC0 native XZ receipt extraction failed: {error}")
        sys.stdout.buffer.write(native)
        return
    if len(args) == 2 and args[0] == "--image-receipt":
        try:
            image, *_ = parse_receipt(read_bounded(Path(args[1]), 8192))
        except (OSError, ValueError) as error:
            sys.exit(f"RC0 receipt extraction failed: {error}")
        sys.stdout.buffer.write(image)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("preview", "candidate_receipt", "fallback_receipt"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--approved-manifests", nargs=2, type=Path, metavar=("CANDIDATE", "FALLBACK"),
                        help="exact bytes of the two independently signature-verified manifests")
    trial = parser.add_mutually_exclusive_group()
    trial.add_argument("--native-trial", action="store_true",
                       help="require the signed native XZ candidate and ext2 fallback boot sets")
    trial.add_argument("--native-fallback-trial", action="store_true",
                       help="require signed native XZ boot sets for both releases")
    parser.add_argument("--trial-log", type=Path, help="verify the native fallback trial serial output")
    options = parser.parse_args(args)
    if options.trial_log is not None and not options.native_fallback_trial:
        parser.error("--trial-log requires --native-fallback-trial")
    try:
        # The host tool emits UTF-8. Refuse ambiguous duplicate field names.
        plan = json.loads(read_bounded(options.preview, 65536).decode("utf-8"), object_pairs_hook=unique_object)
        manifests = (tuple(read_bounded(path, 65536) for path in options.approved_manifests)
                     if options.approved_manifests is not None else None)
        matched = matches_preview(plan, read_bounded(options.candidate_receipt, 8192),
                                  read_bounded(options.fallback_receipt, 8192), manifests)
        if options.native_trial:
            matched = matched and plan["schema_version"] == 3
        if options.native_fallback_trial:
            matched = matched and plan["schema_version"] == 4
        if matched and options.trial_log is not None:
            matched = matches_native_fallback_log(plan, read_bounded(options.trial_log, 1 << 20))
    except (OSError, ValueError, IndexError, KeyError, TypeError, RecursionError, subprocess.TimeoutExpired):
        matched = False
    if not matched:
        sys.exit("The paired host release preview does not match both verified RC0 archive receipts")


if __name__ == "__main__":
    main(sys.argv[1:])
