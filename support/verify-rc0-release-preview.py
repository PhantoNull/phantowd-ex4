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


def matches_release(report, receipt_path):
    receipt = read_bounded(receipt_path, 8192)
    commit_line = receipt.split(b"\n", 2)[1]
    if not commit_line.startswith(b"commit="):
        return False
    commit = commit_line.removeprefix(b"commit=").decode("ascii")
    return (
        all(report[key] is True for key in (
            "valid", "signature_valid", "target_matched", "channel_matched",
            "artifacts_checked", "artifacts_valid",
        ))
        and report["installation_authorized"] is False
        and report["hardware_qualified"] is False
        and report["model_id"] == "phantowd-ex4-research"
        and report["requested_hardware_revision"] == "qemu-armv5-only"
        and report["channel"] == "nightly"
        and report["source_commit"] == report["expected_source_commit"] == commit
        and report["source_commit_status"] == report["artifact_checksums_status"] == "matched"
        and report["expected_rc0_comparison_sha256"] == hashlib.sha256(receipt).hexdigest()
        and re.fullmatch(r"[0-9a-f]{64}", report["manifest_sha256"]) is not None
    )


def matches_preview(plan, candidate_receipt, fallback_receipt):
    candidate = plan["verification"]
    fallback_pin = plan["fallback"]
    fallback = fallback_pin["verification"]
    upgrade = candidate["upgrade_prerequisite"]
    return (
        plan["format"] == "phantowd-installation-preview"
        and type(plan["schema_version"]) is int and plan["schema_version"] == 1
        and plan["mode"] == "verify-only" and plan["status"] == "refused"
        and plan["staging_verified"] is True
        and plan["installation_authorized"] is False and plan["write_operations"] == []
        and matches_release(candidate, candidate_receipt)
        and matches_release(fallback, fallback_receipt)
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
