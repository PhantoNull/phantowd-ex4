#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors

"""Review destination identities or verify a restored share with an approved numeric mapping."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import stat
import struct
import sys

from share_restore_evidence import (
    ACL_NAMES, DIGEST, add_backup_archive_arguments, backup_archive_argument, collect_entries, compare_restored_entries,
    retained_input_file, unique_object, verified_backup_archive, verified_entries,
)


ROSTER_FORMAT = "phantowd-share-identity-roster-v1"
MAPPING_FORMAT = "phantowd-share-identity-mapping-v1"
MAX_IDENTITY_BYTES = 1 << 20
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


@contextmanager
def verified_identity_document(path, expected_sha256, expected_format, *, excluded_device=None, check_device=None):
    if not DIGEST.fullmatch(expected_sha256):
        raise ValueError("the identity input requires a lowercase SHA-256 digest")
    with retained_input_file(path, "identity input", max_bytes=MAX_IDENTITY_BYTES,
                             excluded_device=excluded_device, check_device=check_device) as (pinned, size, recheck):
        with open(f"/proc/self/fd/{pinned}", "rb") as stream:
            payload = stream.read(size + 1)
        if len(payload) != size or hashlib.sha256(payload).hexdigest() != expected_sha256:
            raise ValueError("the identity input changed or has the wrong digest")
        recheck()
        document = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object)
        if (not isinstance(document, dict) or set(document) != {"format", "uids", "gids"}
                or document["format"] != expected_format):
            raise ValueError("invalid identity input format")
        del payload
        yield document


def approved_roster(roster):
    approved = {}
    for kind in ("uids", "gids"):
        ids = roster[kind]
        if not isinstance(ids, list) or not all(valid_id(value) for value in ids) or len(set(ids)) != len(ids):
            raise ValueError("invalid or duplicate roster ID")
        approved[kind] = set(ids)
    return approved


def approved_mapping(document, roster):
    mapping = {}
    for kind in ("uids", "gids"):
        pairs = document[kind]
        if not isinstance(pairs, list) or not all(isinstance(pair, list) and len(pair) == 2
                and all(valid_id(value) for value in pair) for pair in pairs):
            raise ValueError("invalid identity mapping pair")
        mapped = dict(pairs)
        destinations = set(mapped.values())
        if len(mapped) != len(pairs) or len(destinations) != len(pairs) or destinations - roster[kind]:
            raise ValueError("identity mapping must be one-to-one and approved for the destination")
        mapping[kind] = mapped
    return mapping


def acl_entries(encoded):
    if len(encoded) > 2 * MAX_ACL_BYTES:
        raise ValueError("POSIX ACL exceeds the Linux xattr limit")
    data = bytes.fromhex(encoded)
    if not data.startswith(ACL_VERSION) or (len(data) - len(ACL_VERSION)) % ACL_ENTRY.size:
        raise ValueError("invalid Linux POSIX ACL layout")
    users, groups, tags = set(), set(), set()
    previous_tag = 0
    entries = list(ACL_ENTRY.iter_unpack(memoryview(data)[len(ACL_VERSION):]))
    for tag, permissions, principal in entries:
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
    return entries


def access_acl_mode(entries):
    """Project the ACL's owner, group class and other permission bits."""
    permissions = {tag: value for tag, value, _ in entries
                   if tag in (ACL_USER_OBJ, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER)}
    group = permissions.get(ACL_MASK, permissions[ACL_GROUP_OBJ])
    return (permissions[ACL_USER_OBJ] << 6) | (group << 3) | permissions[ACL_OTHER]


def review_entries(entries, approved):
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
                acl = acl_entries(value)
                if name == "system.posix_acl_access" and access_acl_mode(acl) != (row["mode"] & 0o777):
                    raise ValueError("POSIX access ACL disagrees with the captured permission bits")
                named_users.update(principal for tag, _, principal in acl if tag == ACL_USER)
                named_groups.update(principal for tag, _, principal in acl if tag == ACL_GROUP)
            elif name.startswith(("security.", "system.", "trusted.")) or name.casefold() in (
                "user.ntacl", "user.samba_pai",
            ):
                other_attributes += 1
    missing_uids = sorted((owners | named_users) - approved["uids"])
    missing_gids = sorted((owning_groups | named_groups) - approved["gids"])
    return {
        "owner_uid_count": len(owners),
        "owning_gid_count": len(owning_groups),
        "named_acl_uid_count": len(named_users),
        "named_acl_gid_count": len(named_groups),
        "missing_uids": missing_uids,
        "missing_gids": missing_gids,
        "other_attributes_requiring_review": other_attributes,
        "verified": not (missing_uids or missing_gids or other_attributes),
    }


def review(source, roster, source_sha256, roster_sha256):
    if not DIGEST.fullmatch(source_sha256):
        raise ValueError("the source manifest requires a lowercase SHA-256 digest")
    with ExitStack() as retained:
        roster_document = retained.enter_context(verified_identity_document(roster, roster_sha256, ROSTER_FORMAT))
        approved = approved_roster(roster_document)
        entries = retained.enter_context(verified_entries(source, source_sha256))
        return {
            "format": "phantowd-share-identity-review-v1",
            "source_manifest_sha256": source_sha256,
            "identity_roster_sha256": roster_sha256,
            **review_entries(entries, approved),
        }


def remap_acl(encoded, users, groups):
    by_tag = {ACL_USER: users, ACL_GROUP: groups}
    entries = [(tag, permissions, by_tag[tag][principal] if tag in by_tag else principal)
               for tag, permissions, principal in acl_entries(encoded)]
    # Linux stores named principals in numeric order within each tag.
    entries.sort(key=lambda entry: (entry[0], entry[2]))
    return (ACL_VERSION + b"".join(ACL_ENTRY.pack(*entry) for entry in entries)).hex()


@contextmanager
def retained_remapped_entries(entries, roster, roster_sha256, mapping, mapping_sha256, *,
                              excluded_device=None, check_device=None):
    with (verified_identity_document(roster, roster_sha256, ROSTER_FORMAT,
                                     excluded_device=excluded_device, check_device=check_device) as roster_document,
          verified_identity_document(mapping, mapping_sha256, MAPPING_FORMAT,
                                     excluded_device=excluded_device, check_device=check_device) as mapping_document):
        maps = approved_mapping(mapping_document, approved_roster(roster_document))
        if not review_entries(entries, {kind: set(pairs) for kind, pairs in maps.items()})["verified"]:
            raise ValueError("source identities are unmapped or contain access metadata requiring review")
        users, groups = maps["uids"], maps["gids"]
        expected = {}
        for path, row in entries.items():
            attributes = {name: remap_acl(value, users, groups) if name in ACL_NAMES else value
                          for name, value in row["attributes"].items()}
            expected[path] = {**row, "uid": users[row["uid"]], "gid": groups[row["gid"]], "attributes": attributes}
        yield expected


def verify_remapped(source, roster, restored, mapping, source_sha256, roster_sha256, mapping_sha256, *,
                    backup_archive=None):
    if not DIGEST.fullmatch(source_sha256):
        raise ValueError("the source manifest requires a lowercase SHA-256 digest")
    with (verified_entries(source, source_sha256) as entries,
          retained_remapped_entries(entries, roster, roster_sha256, mapping, mapping_sha256) as expected,
          verified_backup_archive(backup_archive) as backup):
        return {
            "format": "phantowd-share-remapped-restore-verification-v1",
            "source_manifest_sha256": source_sha256,
            "identity_roster_sha256": roster_sha256,
            "identity_mapping_sha256": mapping_sha256,
            **backup,
            **compare_restored_entries(expected, collect_entries(restored)),
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source_manifest", help="complete version 2 manifest captured before migration")
    parser.add_argument("identity_roster", help="independently approved numeric destination IDs")
    parser.add_argument("--source-sha256", required=True, help="independently recorded manifest digest")
    parser.add_argument("--roster-sha256", required=True, help="independently recorded identity roster digest")
    parser.add_argument("--verify-remapped", metavar="RESTORED_ROOT", help="verify a quiesced restored share")
    parser.add_argument("--identity-map", help="approved source-to-destination UID and GID pairs")
    parser.add_argument("--identity-map-sha256", help="independently recorded identity map digest")
    add_backup_archive_arguments(parser)
    args = parser.parse_args()
    remap_options = [value is not None for value in (args.verify_remapped, args.identity_map, args.identity_map_sha256)]
    if any(remap_options) and not all(remap_options):
        parser.error("--verify-remapped requires --identity-map and --identity-map-sha256")
    backup_archive = backup_archive_argument(parser, args, enabled=args.verify_remapped is not None)
    try:
        if args.verify_remapped is None:
            report = review(args.source_manifest, args.identity_roster, args.source_sha256, args.roster_sha256)
        else:
            report = verify_remapped(args.source_manifest, args.identity_roster, args.verify_remapped,
                                     args.identity_map, args.source_sha256, args.roster_sha256, args.identity_map_sha256,
                                     backup_archive=backup_archive)
    except (OSError, ValueError, RuntimeError, OverflowError):
        print("Share identity review input is invalid, changed or unavailable", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0 if report["verified"] else 2


if __name__ == "__main__":
    sys.exit(main())
