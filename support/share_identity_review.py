#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Check numeric ownership and named Linux POSIX ACL IDs before restoring a share."""

import argparse
import hashlib
import json
import os
import stat
import struct
import sys

from share_restore_evidence import ACL_NAMES, DIGEST, load_entries, opened, stable_metadata, unique_object


ROSTER_FORMAT = "phantowd-share-identity-roster-v1"
MAX_ROSTER_BYTES = 1 << 20
MAX_ACL_BYTES = 1 << 16
# Linux userspace POSIX ACL xattr ABI, version 2.
ACL_VERSION = b"\x02\x00\x00\x00"
ACL_ENTRY = struct.Struct("<HHI")
ACL_USER_OBJ, ACL_USER, ACL_GROUP_OBJ, ACL_GROUP, ACL_MASK, ACL_OTHER = (1, 2, 4, 8, 16, 32)
ACL_REQUIRED = {ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_OTHER}
ACL_TAGS = ACL_REQUIRED | {ACL_USER, ACL_GROUP, ACL_MASK}
UNDEFINED_ID = (1 << 32) - 1


def valid_id(value):
    return type(value) is int and 0 <= value < UNDEFINED_ID


def load_roster(path, expected_sha256):
    with opened(path, os.O_PATH | os.O_NOFOLLOW) as pinned:
        before = os.fstat(pinned)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_ROSTER_BYTES:
            raise ValueError("the identity roster must be a bounded regular file")
        with open(f"/proc/self/fd/{pinned}", "rb") as stream:
            payload = stream.read(before.st_size + 1)
        expected = stable_metadata(before)
        if (len(payload) != before.st_size or stable_metadata(os.fstat(pinned)) != expected or
                stable_metadata(os.stat(path, follow_symlinks=False)) != expected or
                hashlib.sha256(payload).hexdigest() != expected_sha256):
            raise ValueError("the identity roster changed or has the wrong digest")
    roster = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(roster, dict) or set(roster) != {"format", "uids", "gids"} or roster["format"] != ROSTER_FORMAT:
        raise ValueError("invalid identity roster format")
    approved = {}
    for kind in ("uids", "gids"):
        ids = roster[kind]
        if not isinstance(ids, list) or not all(valid_id(value) for value in ids) or len(set(ids)) != len(ids):
            raise ValueError("invalid or duplicate roster ID")
        approved[kind] = set(ids)
    return approved


def acl_identities(encoded):
    if len(encoded) > 2 * MAX_ACL_BYTES:
        raise ValueError("POSIX ACL exceeds the Linux xattr limit")
    data = bytes.fromhex(encoded)
    if not data.startswith(ACL_VERSION) or (len(data) - len(ACL_VERSION)) % ACL_ENTRY.size:
        raise ValueError("invalid Linux POSIX ACL layout")
    users, groups, tags = set(), set(), set()
    previous_tag = 0
    for tag, permissions, principal in ACL_ENTRY.iter_unpack(memoryview(data)[len(ACL_VERSION):]):
        if tag not in ACL_TAGS or tag < previous_tag or permissions > 7:
            raise ValueError("invalid POSIX ACL entry")
        if tag in (ACL_USER, ACL_GROUP):
            ids = users if tag == ACL_USER else groups
            if not valid_id(principal) or principal in ids:
                raise ValueError("invalid or duplicate named POSIX ACL identity")
            ids.add(principal)
        elif tag in tags or principal != UNDEFINED_ID:
            raise ValueError("invalid POSIX ACL object entry")
        tags.add(tag)
        previous_tag = tag
    if not ACL_REQUIRED <= tags or ((users or groups) and ACL_MASK not in tags):
        raise ValueError("incomplete POSIX ACL")
    return users, groups


def review(source, roster, source_sha256, roster_sha256):
    if not DIGEST.fullmatch(source_sha256) or not DIGEST.fullmatch(roster_sha256):
        raise ValueError("both pins must be lowercase SHA-256 digests")
    approved = load_roster(roster, roster_sha256)
    entries = load_entries(source, source_sha256)
    owners, owning_groups, named_users, named_groups = set(), set(), set(), set()
    other_attributes = 0
    for row in entries.values():
        if not valid_id(row["uid"]) or not valid_id(row["gid"]):
            raise ValueError("manifest includes an undefined file identity")
        owners.add(row["uid"])
        owning_groups.add(row["gid"])
        for name, value in row["attributes"].items():
            if name in ACL_NAMES:
                if not stat.S_ISDIR(row["mode"]) and (
                    name == "system.posix_acl_default" or not stat.S_ISREG(row["mode"])
                ):
                    raise ValueError("POSIX ACL is incompatible with the captured entry type")
                users, groups = acl_identities(value)
                named_users.update(users)
                named_groups.update(groups)
            elif name.startswith(("security.", "system.", "trusted.")) or name.casefold() in (
                "user.ntacl", "user.samba_pai",
            ):
                other_attributes += 1
    missing_uids = sorted((owners | named_users) - approved["uids"])
    missing_gids = sorted((owning_groups | named_groups) - approved["gids"])
    return {
        "format": "phantowd-share-identity-review-v1",
        "source_manifest_sha256": source_sha256,
        "identity_roster_sha256": roster_sha256,
        "owner_uid_count": len(owners),
        "owning_gid_count": len(owning_groups),
        "named_acl_uid_count": len(named_users),
        "named_acl_gid_count": len(named_groups),
        "missing_uids": missing_uids,
        "missing_gids": missing_gids,
        "other_attributes_requiring_review": other_attributes,
        "verified": not (missing_uids or missing_gids or other_attributes),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_manifest", help="complete version 2 manifest captured before migration")
    parser.add_argument("identity_roster", help="independently approved numeric destination IDs")
    parser.add_argument("--source-sha256", required=True, help="independently recorded manifest digest")
    parser.add_argument("--roster-sha256", required=True, help="independently recorded identity roster digest")
    args = parser.parse_args()
    try:
        report = review(args.source_manifest, args.identity_roster, args.source_sha256, args.roster_sha256)
    except (OSError, ValueError, RecursionError):
        print("Share identity review input is invalid, changed or unavailable", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0 if report["verified"] else 2


if __name__ == "__main__":
    sys.exit(main())
