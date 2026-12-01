# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Match a trusted local plan-install report to two verified QEMU archive receipts."""

import hashlib
import json
from pathlib import Path
import re
import sys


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


def verified_payloads(report, receipt_path):
    receipt = read_bounded(receipt_path, 8192)
    header, separator, checksums = receipt.partition(b"\nsha256sums=\n")
    lines = header.split(b"\n")
    if not separator or lines[0] != b"format=phantowd-rc0-reproducibility-v2" or lines[-3:] != [
        b"flashable=no", b"installable=no", b"comparison=byte-for-byte",
    ]:
        return None
    commit_row = re.fullmatch(rb"commit=([0-9a-f]{40})", lines[1])
    if commit_row is None:
        return None
    commit = commit_row[1].decode("ascii")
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

    names = set()
    for row in checksums.splitlines(keepends=True):
        match = re.fullmatch(rb"[0-9a-f]{64}  ([A-Za-z0-9._+-]{1,128})\n", row)
        if match is None:
            return None
        name = match[1].decode("ascii")
        if name in names:
            return None
        names.add(name)
    artifacts = report["artifacts"]
    if not isinstance(artifacts, list) or not names or len(artifacts) != len(names):
        return None
    payloads = []
    for artifact in artifacts:
        name, role = artifact["name"], artifact["role"]
        expected, actual = artifact["expected_size_bytes"], artifact["actual_size_bytes"]
        if (not isinstance(name, str) or name not in names or re.fullmatch(r"[a-z][a-z0-9-]{0,31}", role) is None
                or type(expected) is not int or type(actual) is not int or expected <= 0 or actual != expected
                or artifact["sha256_match"] is not True or artifact["valid"] is not True):
            return None
        names.remove(name)
        payloads.append({"name": name, "role": role, "size_bytes": expected, "destination": "unassigned"})
    return payloads


def matches_preview(plan, candidate_receipt, fallback_receipt):
    candidate = plan["verification"]
    fallback_pin = plan["fallback"]
    fallback = fallback_pin["verification"]
    upgrade = candidate["upgrade_prerequisite"]
    payloads = verified_payloads(candidate, candidate_receipt)
    return (
        plan["format"] == "phantowd-installation-preview"
        and type(plan["schema_version"]) is int and plan["schema_version"] == 1
        and plan["mode"] == "verify-only" and plan["status"] == "refused"
        and plan["staging_verified"] is True
        and plan["installation_authorized"] is False and plan["write_operations"] == []
        and payloads is not None and type(plan["logical_payloads"]) is list
        and all(type(item["size_bytes"]) is int for item in plan["logical_payloads"])
        and plan["logical_payloads"] == payloads
        and verified_payloads(fallback, fallback_receipt) is not None
        and fallback_pin["expected_manifest_sha256"] == fallback["manifest_sha256"]
        and upgrade["evaluated"] is True and upgrade["strictly_newer"] is True
        and upgrade["current_version"] == fallback["release_version"]
        and upgrade["release_version"] == candidate["release_version"]
    )


def main(args):
    if len(args) != 3:
        sys.exit("Usage: verify-rc0-release-preview.py PREVIEW CANDIDATE_RECEIPT FALLBACK_RECEIPT")
    preview, candidate, fallback = map(Path, args)
    try:
        # The host tool emits UTF-8. Refuse ambiguous duplicate field names.
        plan = json.loads(read_bounded(preview, 65536).decode("utf-8"), object_pairs_hook=unique_object)
        matched = matches_preview(plan, candidate, fallback)
    except (OSError, ValueError, IndexError, KeyError, TypeError, RecursionError):
        matched = False
    if not matched:
        sys.exit("The paired host release preview does not match both verified RC0 archive receipts")


if __name__ == "__main__":
    main(sys.argv[1:])
