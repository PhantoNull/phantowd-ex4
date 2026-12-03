# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Match a trusted local plan-install report to two verified QEMU archive receipts."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


IMAGE_FILES = (
    "zImage", "versatile-pb.dtb", "rootfs.ext2", "buildroot.config", "linux.config",
    "buildroot-show-info.json", "sbom.cdx.json", "license-manifest.csv",
    "host-license-manifest.csv", "legal-files.sha256",
)
SOURCE_FILES = ("rc0-source.tar.gz", "spdx.schema.json")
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
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("evidence exceeds its size limit")
    return data


def checksum_rows_match(rows, names):
    pattern = b"".join(rb"[0-9a-f]{64}  " + re.escape(name.encode("ascii")) + b"\n" for name in names)
    return re.fullmatch(pattern, rows) is not None


def parse_receipt(receipt):
    """Return the exact boot comparison, signed payload roster and locked versions."""
    image = receipt
    source_rows = b""
    names = IMAGE_FILES
    versions = None
    format_line, _, remainder = receipt.partition(b"\n")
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
    return image, header[1].decode("ascii"), image[header.end():] + source_rows, names, versions


def verified_payloads(report, receipt, parsed):
    _, commit, checksums, names, versions = parsed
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
                or not 0 < expected <= MAX_ARTIFACT_BYTES or actual != expected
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
    if schema == 1:
        return "rc0_trial_images" not in plan
    if schema != 2:
        return False
    candidate = candidate_checksums.splitlines(keepends=True)[:3]
    fallback = fallback_checksums.splitlines(keepends=True)[:3]
    return candidate[2] != fallback[2] and plan.get("rc0_trial_images") == {
        "candidate_sha256": hashlib.sha256(b"".join(candidate)).hexdigest(),
        "fallback_sha256": hashlib.sha256(b"".join(fallback)).hexdigest(),
    }


def matches_approved_manifest(report, payloads, parsed_receipt, manifest_bytes):
    if hashlib.sha256(manifest_bytes).hexdigest() != report["manifest_sha256"]:
        return False

    manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=unique_object)
    fields = ("source_commit", "model_id", "hardware_revisions", "channel", "release_version", "signing_key_id")
    policy = report["installer_policy"]
    if (manifest["format"] != "phantowd-release-manifest" or manifest["product"] != "phantowd"
            or type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1
            or any(manifest[field] != report[field] for field in fields)
            or policy["evaluated"] is not True or policy["compatible"] is not True
            or policy["installation_authorized"] is not False
            or policy["minimum_installer"] != manifest["minimum_installer"]):
        return False

    _, _, checksums, _, versions = parsed_receipt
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


def main(args):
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
    options = parser.parse_args(args)
    try:
        # The host tool emits UTF-8. Refuse ambiguous duplicate field names.
        plan = json.loads(read_bounded(options.preview, 65536).decode("utf-8"), object_pairs_hook=unique_object)
        manifests = (tuple(read_bounded(path, 65536) for path in options.approved_manifests)
                     if options.approved_manifests is not None else None)
        matched = matches_preview(plan, read_bounded(options.candidate_receipt, 8192),
                                  read_bounded(options.fallback_receipt, 8192), manifests)
    except (OSError, ValueError, IndexError, KeyError, TypeError, RecursionError):
        matched = False
    if not matched:
        sys.exit("The paired host release preview does not match both verified RC0 archive receipts")


if __name__ == "__main__":
    main(sys.argv[1:])
