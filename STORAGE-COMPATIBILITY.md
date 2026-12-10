<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# WD My Cloud EX4 storage compatibility

**No WD EX4 disk layout is currently qualified for automatic import or
migration by PhantoWD.** A parser recognizing a generic filesystem or RAID
superblock is not evidence that the complete WD layout is understood, healthy,
or safe to assemble. Do not attach valuable disks to an experimental build or
use this table as a recovery procedure.

This matrix separates static observations from synthetic parser coverage and
product support. Status applies to the listed combination; it must not be
generalized to another firmware, partition scheme, RAID mode, or device.

## Legacy layout evidence and current disposition

| Candidate | Evidence in WD 2.13.108 | PhantoWD recognition evidence | Migration status |
| --- | --- | --- | --- |
| One-disk `standard` data volume | Static installer logic selects `standard` for one healthy disk; REST documentation uses the different term `JBOD`. The discrepancy is unresolved. | Generic GPT, ext and MD metadata readers; no verified EX4 data-disk image or complete layout. | **Not qualified.** Do not infer that `standard` and JBOD are interchangeable. |
| Multi-disk `linear` / JBOD | The firmware contains mode mapping and user-interface references; the exact runtime mapping and on-disk member layout are not established by a real sample. | No WD-specific layout recognizer. | **Not qualified.** |
| Data RAID0, RAID1, RAID5 or RAID10 | These modes occur in the static firmware mode mapper. Installer paths indicate Linux MD metadata 1.0 for data-array creation. The live member list, partition scheme, offsets, array UUIDs, filesystem and per-mode recovery behavior are not established. | Generic MD 1.0 parser, checksummed component comparison, and an mdadm-authored ARMv5 QEMU fixture on synthetic GPT partitions. The parser is not connected to product discovery. | **Not qualified.** Synthetic MD agreement is not WD compatibility, array health, synchronization, or permission to assemble. |
| RAID6 | A static UUID/mode mapping exists, but the reviewed RAID initialization script has no complete RAID6 branch. | No WD RAID6 layout recognizer. | **Unsupported by current evidence.** |
| Legacy root mirror and swap | Static installation logic creates an MD 0.90 RAID1 root mirror using ext3 and a swap partition. These are system-installation artifacts, not evidence for the user-data array. | Generic offline MD 0.90 and filesystem metadata readers; no supported product importer. | **Not a data-volume migration target.** Never classify a root mirror as user data from its filesystem signature alone. |
| `/DataVolume` ext4 | Static installation scripts create an ext4 data filesystem at `/DataVolume`; example partition numbers and sector ranges are comments, not an observed live layout. | Generic ext-family metadata inspection. An unclean, errored, unknown-state, or journal/orphan-recovery-indicated ext candidate is held for review, independently of the raw clean bit; no repair is performed. | **Not qualified.** Filesystem recognition alone does not establish array membership, ownership, ACLs, or safe mounting. |
| GPT partition tables | No verified claim that every supported WD data layout uses GPT. | Strict generic GPT validation and private GPT/sysfs correlation are tested on generated images and QEMU disks. | **Not qualified as a WD layout.** |
| DOS/MBR partition tables | Exact use by each WD data layout is unknown. | Host-only tools inspect the primary entries and compare MD 1.0 RAID1 data within explicitly selected partitions on images with independently known 512-byte sectors. Extended, protective, hybrid and translated-overlay tables require a different inspector. The firmware identity observation stays GPT-only. | **Not qualified.** No stable identity is inferred from MBR in the firmware path. |
| Encrypted, LVM, NTFS/UFSD, or other optional layouts | Firmware flags and modules show some optional capabilities; a live encrypted/LVM data-volume sample and complete key/recovery contract are absent. UFSD is a commercial component in the stock image. | No product compatibility or migration path. | **Not qualified.** |
| iSCSI backing objects | The stock firmware includes iSCSI capability; no general supported backing-object format/import contract is established here. | No product target importer. | **Not qualified.** Existing LUNs must be treated as separate data that requires its own verified backup and migration plan. |

Static findings above come from analysis of WD My Cloud EX4 firmware
`2.13.108.0109.2022`. They describe code paths and configuration capabilities,
not a live NAS, a particular disk, or proof that those services were active.
The documented example partition geometry is not a device profile. The actual
runtime `DVC_MDS` member data, complete disk corpus, and bay-to-member mapping
remain unavailable.

## Bay, device-name and logical-volume mapping

Static inspection of the exact 2.13.108 tree shows two distinct naming layers.
The RAID helper reads configured SATA-connector/partition pairs and resolves a
connector to the current Linux `/dev/sdX` name through sysfs. The stock
`userDataRAIDMonitor.sh` has an active RAID1 reinsert path that can remove a
fault-marked member and add a configured expected partition absent from the
array; this may start a resync. It is recovery behavior, not passive discovery,
and should not be copied into PhantoWD's migration path.

Separately, the stock data-volume initializer mounts a configured device at the
logical `/DataVolume` root. Analysis of the `hdVerify` metadata path suggests
that `HD_a2` through `HD_d2` are selected by a stored logical volume number,
not simply by the physical bay. A healthy single-disk volume is therefore
expected to retain its logical data mountpoint after a bay move, but this is a
static-code inference, not a hardware-verified guarantee. For multi-disk RAID,
the live `DVC_MDS` connector/partition records and a verified data-disk sample
are unavailable, so bay-move and replacement behavior remains unqualified.

Accordingly, `/dev/sdX`, a SATA connector, and an `HD_*` path are not accepted
as persistent PhantoWD volume identity. PhantoWD must reconcile validated disk,
partition, MD and filesystem identities independently of enumeration order;
bay is a separately reported location. Do not silently assemble, re-add,
resync or rewrite metadata when an expected member is missing or appears in a
different slot.

## What parser results mean

- **Generic metadata observed**: bounded structures passed the specific
  parser's checks in the supplied synthetic or offline input.
- **WD layout recognized**: not currently implemented. It requires a
  versioned, sanitized corpus of real WD data-volume metadata with provenance
  and independently verified interpretation.
- **Migration qualified**: not currently achieved for any layout. It requires
  explicit compatibility policy, safe array/filesystem lifecycle, ownership
  and ACL mapping, interrupted-operation recovery, backups, and healthy
  expendable-media tests.

The host-only `phantowd-lab` image inspectors never open block devices. The
firmware exposes an explicit, manual GPT metadata observation. A separate
internal MD v1.0 coordinator composes complete trusted discovery, GPT
correlation and bounded metadata reads; it is currently exercised only by a
disposable QEMU fixture and is not connected to the broker or a product
observation endpoint. Both firmware paths are bounded and read-only. Neither
mounts, assembles, imports, repairs, or writes media. An observation is not a
health check. Unsupported or incomplete coverage must remain visible and fail
closed; the software must not silently fall back to an empty directory or
initialize a disk.

The host image-set report marks an MD 1.0, 1.2 or 0.90 array as ambiguous when
multiple assigned RAID members appear in one supplied whole-disk image. Role
coverage and partition locations remain visible for review. Separate input
files require independent evidence of their physical origin.

For offline MD 1.0 RAID1 components, the optional
[mirror comparison](tools/phantowd-lab/README.md#commands)
checks every byte in the declared array extent after the metadata agrees.
Use extracted component files or explicitly select one partition per
whole GPT image. The latter reads the selected partition ranges directly
and requires no temporary extracted copies.
For MD 1.2 RAID1, the selected-partition mode starts at each member's
declared data offset. A generic ARMv5 QEMU rehearsal compared a 16 MiB mirror
with different partition numbers and offsets. A host control changed a reserved
byte and kept the result identical. The host and ARMv5 runs both requested
review for a change to the last byte in the declared extent. The parser
preserved the input image checksums.
The MD 1.0 and 1.2 comparisons also record the SHA-256 of the matching
logical extent. To verify an offline replay against independently recorded
data evidence, pass `--expected-raid1-data-sha256` with that digest. The digest
covers the logical extent and excludes the partition table, member
superblocks and unused tails. A different digest requests review and
withholds the ext observation even when every supplied member agrees.
Keep the digest, extent length and source provenance together.

For either metadata version, `--inspect-ext` can also read the ext-family
superblock from the bytes that matched on every active member. Record the
filesystem's declared size, feature and recovery flags, and space counters
before planning a restore. The tool checks the filesystem size against the
declared mirror extent. Divergent mirrors withhold the filesystem observation.
The optional `--required-per-filesystem-bytes` check compares a planned
restore's byte requirement with the logical filesystem's recorded free bytes
outside its reservation. Mirror copies are counted once. A shortfall or an
unavailable counter requires review, alongside any existing filesystem or
mirror findings. Live allocation and migration suitability remain separate.
Record this independently from the metadata comparison and the filesystem
restore manifest. Use stable offline copies of every active member. For
the mapping used by this check, see the Linux descriptions of
[MD version 1 fields](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/raid/md_p.h)
and [RAID1 sizing](https://github.com/torvalds/linux/blob/v6.18/drivers/md/raid1.c).

## Evidence required to change a status

Before any row can become supported, add sanitized independent samples covering
the exact partition scheme, partition geometry, member metadata, filesystem and
relevant version/feature flags. Record whether the sample is a whole disk,
partition, or extracted component and how its integrity was verified. Keep
proprietary firmware, raw user metadata, serials, credentials, and private
identity values out of the public repository. Use synthetic fixtures for
negative, duplicate, incomplete, reordered, degraded, and interrupted cases.

An advertised import combination additionally requires healthy disposable
media on exact EX4 hardware, bay-move and replacement tests, a verifiable data
backup, content/ownership/ACL comparison, and a demonstrated return/recovery
path. Never qualify it using the two production disks or the damaged spare as a
healthy-media substitute.

## Backup and restore qualification

For each proposed layout, capture the source from a quiesced share or a
qualified snapshot. Record the exact layout and backup tool version. Keep
the archive, its checksum and the source manifest on independent storage.
The file manifest must cover relative paths, file lengths and content hashes,
numeric ownership, modes, timestamps, ACLs, relevant extended attributes,
symbolic links, hard-link relationships and sparse files.

Use the same version of `support/share_restore_evidence.py` on a Linux host
to capture both manifests. Inspect a quiesced read-only source snapshot and a
quiesced restored tree. Use an account that can read all files and relevant
extended attributes. Keep the output files outside both trees and on separate
storage.

```bash
python3 -B support/share_restore_evidence.py "$SOURCE_SNAPSHOT" > "$EVIDENCE_DIR/source.json" &&
python3 -B support/share_restore_evidence.py "$RESTORED_SHARE" > "$EVIDENCE_DIR/restored.json" &&
python3 -B support/share_restore_evidence.py --compare \
  "$EVIDENCE_DIR/source.json" "$EVIDENCE_DIR/restored.json" \
  > "$EVIDENCE_DIR/share-restore-comparison.json"
```

The command records numeric owners, modes, nanosecond modification times,
visible extended attributes including POSIX ACLs, SHA-256 file digests,
symlink targets, hard-link relationships between regular files or symbolic
links, and sparse ranges reported by the filesystem. Compare only complete
version 2 reports from successful runs. Recapture old version 1 evidence
with the current collector. Each hard-link group must contain as many paths
inside the tree as the inode's link count. If a group spans shares, use a
reviewed snapshot that includes the whole group on one filesystem.
Before writing the report, the collector walks the same pinned tree again
and rechecks each entry's inode and metadata against its first observation.
An incomplete hard-link group, an observed metadata change, a special file
or a nested mount stops collection. Keep both trees quiesced for the whole
check. The reports contain private filenames and permissions. Record the
source and destination filesystem types with them.

The comparison exits 0 when the two complete reports match. A valid mismatch
returns exit 2 with counts of missing, added and changed paths. The JSON
counts changes by category, including POSIX ACLs, other extended attributes,
ownership, permissions, hard-link groups, symbolic-link targets, content and
sparse ranges. One path can count in several categories. The summary contains
no private paths or values. Malformed, incomplete or unavailable manifest
inputs return exit 1 without a comparison report. Keep the two original
manifests and their independent checksums with the summary.

### Verify the recorded backup before restoring

Record independent SHA-256 digests for the archive and source manifest
when the backup is made. Before opening the archive with the backup tool,
verify both pins and the source manifest structure.

```bash
python3 -B support/share_restore_evidence.py \
  --verify-backup "$SOURCE_MANIFEST" --source-sha256 "$SOURCE_MANIFEST_SHA256" \
  --backup-archive "$BACKUP_ARCHIVE" --backup-sha256 "$BACKUP_ARCHIVE_SHA256" \
  > "$EVIDENCE_DIR/share-backup-verification.json"
```

The report contains the two verified digests and the archive byte count.
The verifier reads a pinned regular file without interpreting the archive
format. It retains both inputs through the check and refuses a mismatched
digest, path replacement or observed changes.
Keep the archive quiesced and use the recorded backup tool to restore onto
disposable media. Then verify the restored data and metadata against the
source manifest.

To verify a restored tree directly, supply the source manifest and the SHA-256
recorded when the backup was made. Keep that pin with the independently
verified archive. Run the check against the quiesced restored directory.

```bash
python3 -B support/share_restore_evidence.py \
  --verify-restored "$SOURCE_MANIFEST" "$RESTORED_SHARE" \
  --source-sha256 "$SOURCE_MANIFEST_SHA256" \
  > "$EVIDENCE_DIR/share-restore-verification.json"
```

The checker verifies the exact source file before walking the restored tree.
Before emitting the comparison, it checks that the original file and mount
still match the manifest path. A replacement with identical bytes also fails.
Its path-free report includes the source manifest digest, the digest of the
freshly collected restored manifest and the same mismatch counts. On a
quiesced tree, a separately saved restored manifest has that same digest.
Supply both `--backup-archive` and `--backup-sha256` to include archive evidence
in the same result. The checker verifies the archive before walking the tree
and rechecks its identity and metadata before emitting the report.

The collector reads the contents, attributes and sparse ranges of each regular
inode once and reuses them for its hard links. It still checks each link's
pathname, metadata and group membership. The content read stops at the
observed file length plus one byte to detect growth. A shorter or longer read
requires a new capture of the quiesced tree.

### Estimate space from a pinned share manifest

Use the independently recorded source manifest digest and the allocation
block size observed on the intended ext filesystem.

```bash
python3 -B support/share_restore_evidence.py \
  --estimate-restore-space "$SOURCE_MANIFEST" \
  --source-sha256 "$SOURCE_MANIFEST_SHA256" \
  --destination-block-bytes "$DESTINATION_BLOCK_BYTES" \
  --additional-bytes "$ADDITIONAL_BYTES" \
  --additional-inodes "$ADDITIONAL_INODES" > "$EVIDENCE_DIR/share-restore-space.json"
```

The report counts each regular-file inode once and rounds its data to the
destination block size. It shows a dense copy and a copy that preserves the
recorded sparse holes. A destination block touched by multiple data ranges
counts once. Both estimates assume the restore preserves hard links and the
destination allocates in ordinary ext filesystem blocks.

The `required_per_filesystem_bytes` field sums the dense estimate and the
explicit additional allowance, which defaults to zero. Set the allowance
using the destination's metadata, directory, symlink, attribute and
operating-space needs. Record other payloads that must share the same volume.

`--additional-inodes` includes inode budgeting in the saved estimate. Use
zero when the tree covers all expected additions and the restore root already
exists. The estimate counts each regular file and symbolic link inode once
across hard links, plus each subdirectory. Add any planned staging files or
new destination roots to the allowance. Existing byte-only reports still
support a byte comparison. Record the estimate's SHA-256 at generation and
retain it with the independently verified backup evidence. Pass the saved
estimate and recorded digest when inspecting the intended offline
filesystem. Select its GPT partition explicitly on a disk with a standalone
ext destination.

```bash
phantowd-lab inspect-ext-partition \
  --restore-space-estimate "$EVIDENCE_DIR/share-restore-space.json" \
  --restore-space-estimate-sha256 "$RESTORE_SPACE_ESTIMATE_SHA256" \
  "$DESTINATION_IMAGE" "$DESTINATION_PARTITION_NUMBER"
```

This comparison stays within the selected partition. A GPT RAID type or
recognized MD metadata withholds the standalone counters. The broader
`inspect-storage-image-set` inspection compares all observed partitions and
is useful when reviewing the full disk inventory.

For MD v1.0 and v1.2 RAID1, use the same options with `--compare-raid1-data`
and `--inspect-ext` on the copies of all active members. MD v1.0 also accepts
whole DOS/MBR images through `--dos-partitions`, with one explicitly selected
primary slot per image and independently confirmed 512-byte logical sectors.
The inspection
records the estimate and source manifest digests. With an independently
recorded digest supplied, the tool checks the exact estimate bytes before
opening disk images and reports `report_pin_verified: true`. It compares
available bytes when the observed ext block size matches the estimate and
the filesystem uses ordinary blocks. A different block size or bigalloc
requires review. When the estimate includes inode budgeting, the report
also compares recorded free inodes separately. A shortfall or unavailable
inode counter requires review even when the recorded byte count is sufficient.

Sufficient recorded counters still require the filesystem, recovery and
restore checks described here.
The report contains counts and the source digest. It omits paths and file
contents, and refuses an altered manifest or a byte count outside the
inspectors' supported range.

### Check a combined share and LUN restore budget

When a share and a LUN will be restored to the same ext filesystem, use
both saved estimates and their independently recorded SHA-256 digests in
one comparison. Generate each estimate for the destination block size and
include its inode budget. Each estimate must cover a distinct pinned source
manifest. Include each payload and its allowances once.

```bash
phantowd-lab inspect-ext-partition \
  --combined-restore-space-input "$SHARE_ESTIMATE_SHA256=$EVIDENCE_DIR/share-restore-space.json" \
  --combined-restore-space-input "$LUN_ESTIMATE_SHA256=$EVIDENCE_DIR/lun-restore-space.json" \
  "$DESTINATION_IMAGE" "$DESTINATION_PARTITION_NUMBER"
```

The tool verifies each estimate digest before opening the disk image, then
compares the sum of required bytes and inodes with the recorded counters
of the selected filesystem. The report lists each input's digests and
requirements. For an ext filesystem inside a qualified RAID1 extent, pass
the same input options to the MD inspector with `--compare-raid1-data`
and `--inspect-ext`. Run a separate comparison for each destination and
complete the filesystem and restore checks before approving a restore.

### Verify a restored share and LUNs on the same volume

For an exact share restore with its original numeric ownership, place the
restored share and the LUN backing files in two distinct direct child
directories of the destination root. Quiesce both sets together. Keep the
share archive, both source manifests, and the raw LUN backups on independent
storage. Verify the destination capacity before restoring the data. Record its
filesystem UUID from the approved restore plan, then check the finished copies
with that UUID and the recorded backup pins.

```bash
python3 -B support/volume_restore_evidence.py "$RESTORED_VOLUME" \
  --destination-filesystem-uuid "$DESTINATION_FILESYSTEM_UUID" \
  --share-directory "$SHARE_DIRECTORY_NAME" \
  --share-manifest "$SHARE_MANIFEST" --share-manifest-sha256 "$SHARE_MANIFEST_SHA256" \
  --share-backup-archive "$SHARE_ARCHIVE" --share-backup-sha256 "$SHARE_ARCHIVE_SHA256" \
  --lun-directory "$LUN_DIRECTORY_NAME" \
  --lun-manifest "$LUN_MANIFEST" --lun-manifest-sha256 "$LUN_MANIFEST_SHA256" \
  --raw-lun-backup-directory "$RAW_LUN_BACKUP_DIRECTORY" \
  --require-separate-backup-devices \
  --rc0-api "$HOST_PHANTOWD_API" > "$EVIDENCE_DIR/volume-restore.json"
```

The verifier checks both children on the exact Linux mount of the given root.
It holds the backup and restored objects through the final filesystem UUID
and backing-device checks. Before emitting evidence without paths, it rechecks
the share tree, LUN files and current destination root path.
With `--destination-filesystem-uuid`, the trusted native `--rc0-api` checks the
pinned ext-family mount root before and after the restore verification. It uses
the kernel's read-only filesystem UUID query and the same retained executable
as the LUN allocation check. The report stores the SHA-256 of the approved UUID
in lowercase canonical text, with no trailing newline. Use an account that can
open the mounted root without updating access times. Cloned UUIDs require
independent media identification.
Both LUN directories must contain only the names in the pinned manifest.
With `--require-separate-backup-devices`, the archive, manifests and raw LUN
backups must be on other filesystems backed by a disjoint set of disks in the
Linux block topology. The check follows partitions to their whole disks and
stacked devices to their backing disks. Missing, unresolved, shared or changed
topology causes refusal. Keep the device topology quiesced during verification.
The report records `backup_block_device_separation` without device identifiers.
Qualify the underlying media independently for virtualized or remote storage,
where the host topology may hide shared hardware. For a check limited to
different filesystems, use `--require-separate-backup-filesystems`.
It returns exit 0 only when both restored sets verify. Exit 2 reports a
share mismatch or a LUN refusal. Invalid or changed inputs can return exit 1
with a diagnostic on stderr. Omitting `--rc0-api` selects `SEEK_HOLE` for the
allocation check. Application readback, client access, configuration and
physical migration still require their own checks.

A disposable x86-64 QEMU guest ran the combined verifier with the RC0 ext4
allocation check. Linux mounted the destination and an independent backup as
ext4 filesystems on separate virtual disks. A backup on another partition of
the destination disk failed the backing check even when only one archive,
manifest, identity document or LUN backup directory came from that partition.
The guest repeated the successful and shared-disk cases through read-only
device-mapper linear volumes and refused tmpfs as unresolved backing. The
checks used disposable media with successful unmounts and apply to the Linux
restore verifier. EX4 SATA, stock layouts and physical fault domains remain
covered by the [hardware qualification matrix](board/wd/ex4/HARDWARE-QUALIFICATION.md#physical-capability-matrix).

For a share with migrated numeric IDs, add these options to the same
combined command. Use the approved destination roster and explicit UID/GID
map described under [remapped share verification](#verify-a-restored-share-with-remapped-identities).

```bash
--identity-roster "$DESTINATION_ROSTER" --roster-sha256 "$DESTINATION_ROSTER_SHA256" \
--identity-map "$IDENTITY_MAP" --identity-map-sha256 "$IDENTITY_MAP_SHA256"
```

Supply all four options together. The report binds both additional digests
in the share result and verifies the mapped owners and named POSIX ACLs
along with the LUN set in the same quiesced volume check. The roster and
map remain open and are rechecked through both comparisons. The selected
backup separation check also applies to both identity documents.

### Review ownership and ACL identities

Prepare a private JSON roster of numeric destination IDs that have been
independently confirmed to represent the same users and groups as at the
source. Use the same numeric namespace as the backup manifest. Record the
roster's SHA-256 separately from the roster and the source manifest. Use
a regular roster file of at most 1 MiB.

```json
{"format":"phantowd-share-identity-roster-v1","uids":[1000,12345],"gids":[1000,23456]}
```

```bash
python3 -B support/share_identity_review.py "$SOURCE_MANIFEST" "$DESTINATION_ROSTER" \
  --source-sha256 "$SOURCE_MANIFEST_SHA256" --roster-sha256 "$DESTINATION_ROSTER_SHA256" \
  > "$EVIDENCE_DIR/share-identity-review.json"
```

The check compares file owners, owning groups and named users and groups
in Linux POSIX access and default ACLs. The report binds both input digests
and lists missing numeric IDs without share paths or account names. Exit 0
means the roster covers those identities and the check found no additional
system, security, trusted or Samba ACL attributes requiring review. The
report counts these attributes by manifest entry. Exit 2
means that an ID or one of those attributes needs review. Invalid or
changed inputs return exit 1 without a report. An access ACL must agree with
the recorded owner, group and other permission bits. For the group bits,
use the ACL mask when present and the owning-group entry otherwise.
A directory's default ACL governs inheritance. Keep the roster and report
private. Effective SMB and NFS access and storage admission require their
own checks.
[Linux POSIX ACL format](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/posix_acl_xattr.h)
and [Linux ACL validation](https://raw.githubusercontent.com/torvalds/linux/v6.18/fs/posix_acl.c)

### Verify a restored share with remapped identities

When numeric IDs differ, approve an explicit one-to-one mapping between
the source accounts and their confirmed destination accounts. Each pair is
`[source, destination]`. Include unchanged IDs and IDs that appear only in
named access or default ACLs. The destination roster lists the approved
target IDs for this check.

```json
{"format":"phantowd-share-identity-mapping-v1","uids":[[1000,2200],[12345,2230]],"gids":[[1000,2200],[23456,2240]]}
```

```bash
python3 -B support/share_identity_review.py "$SOURCE_MANIFEST" "$DESTINATION_ROSTER" \
  --source-sha256 "$SOURCE_MANIFEST_SHA256" --roster-sha256 "$DESTINATION_ROSTER_SHA256" \
  --verify-remapped "$RESTORED_ROOT" --identity-map "$IDENTITY_MAP" \
  --identity-map-sha256 "$IDENTITY_MAP_SHA256" > "$EVIDENCE_DIR/share-remap-verification.json"
```

The verifier changes the expected numeric metadata in memory and observes
the restored tree read-only. It requires the mapped owner, owning group,
and named ACL principals while preserving ACL permissions and masks, file
contents, timestamps, links, sparse ranges and other comparable metadata.
Invalid pins, missing mappings, colliding IDs and opaque access metadata
refuse before collection. Exit 2 reports a valid comparison with
differences. The report binds the three approved inputs and the restored
manifest hash. The verifier retains and rechecks the approved source
manifest, roster and identity map through the comparison. The report
contains aggregate counts. Establish identity equivalence
independently and check effective access using the intended SMB or NFS
accounts before accepting a restore.
The same `--backup-archive` and `--backup-sha256` options include the approved
archive digest and byte count in the remapped restore report.

### Verify LUN data and configuration

Record share definitions, export policy and account mappings separately.
Identify which credentials require re-enrollment and keep any confidential
configuration material private. For every iSCSI LUN, record its logical
size and identity, and take a separate verified backup from an initiator or
snapshot whose writes have been quiesced. Include the filesystem or
application recovery test appropriate to the contents of the LUN.

For a restored, quiesced regular-file image, compare it with the independently
recorded source capacity and SHA-256 on a Linux host. Keep the report outside
the restored image's storage tree.

```bash
python3 -B support/lun_restore_evidence.py "$RESTORED_LUN_IMAGE" \
  --capacity-bytes "$SOURCE_CAPACITY_BYTES" --sha256 "$SOURCE_SHA256" \
  > "$EVIDENCE_DIR/lun-restore.json"
```

A successful check confirms the file length and SHA-256 and records that the
filesystem reported no holes. The verifier checks the file identity and
metadata again before emitting a result. An unsupported hole query, a changed
file or a mismatch produces a refusal. Filesystem or application recovery and
free-space guarantees on the destination require separate evidence.

For a quiesced ext4 filesystem that starts at byte zero of the LUN, add
`--ext4-uuid "$SOURCE_EXT4_UUID"` using the UUID recorded with the source
backup. Use the host's `blkid` and `e2fsck` from `PATH`. After the length,
digest and allocation checks pass, the tool checks the filesystem on the
same pinned read-only file and runs a forced read-only consistency check.
The report records `filesystem_check: ext4-read-only` and omits the UUID.
A different filesystem or UUID, an external journal, pending filesystem
recovery or a failed consistency check refuses verification. Application
recovery still requires reading the restored data with the intended client.

For a preallocated file intended for RC0, add `--rc0-api "$HOST_PHANTOWD_API"`
to the command. Use a trusted native Linux build from the same source as
the candidate RC0 image. The verifier applies the same ext4 extent check
as RC0 to the already pinned read-only file and reports
`allocation_check: rc0-ext4-extents` with `allocation_verifier_sha256` for
the exact executable used. The check accepts reserved, unwritten
ext4 blocks and refuses holes and unsupported mappings. Host extents can
change when a file is copied to another filesystem, so check the final
restored copy. RC0 still performs its own storage admission at startup.
The ARMv5 iSCSI restore fixture runs the extent check before offering the
restored LUNs to the initiator.

For several LUNs, record a private JSON manifest at backup time and keep its
SHA-256 with the independent backup evidence. Set `format` to
`phantowd-lun-restore-manifest-v1` and give `luns` one entry per backing file,
with `file`, `capacity_bytes` and `sha256`. Include `ext4_uuid` for any LUN
whose ext4 filesystem starts at byte zero and has an independently recorded
UUID. Use the exact restored filenames as distinct single path components.
Verify up to 64 backing files together in one quiesced Linux directory.

When the backups contain the raw logical bytes, keep them on separate
storage using the same filenames recorded in the manifest. Verify the
backup set before starting the restore.

```bash
python3 -B support/lun_restore_evidence.py \
  --verify-backup-set "$SOURCE_LUN_MANIFEST" "$RAW_LUN_BACKUP_DIRECTORY" \
  --manifest-sha256 "$SOURCE_LUN_MANIFEST_SHA256" \
  > "$EVIDENCE_DIR/lun-set-backup.json"
```

This checks the exact length and SHA-256 of every raw backup. Sparse raw
backups can pass when their logical bytes match. The backup report records
the manifest digest and the number of verified files. Restored files still
need allocation and filesystem checks before they can be offered as LUNs.

```bash
python3 -B support/lun_restore_evidence.py \
  --verify-set "$SOURCE_LUN_MANIFEST" "$RESTORED_LUN_DIRECTORY" \
  --manifest-sha256 "$SOURCE_LUN_MANIFEST_SHA256" \
  --backup-directory "$RAW_LUN_BACKUP_DIRECTORY" \
  --rc0-api "$HOST_PHANTOWD_API" \
  > "$EVIDENCE_DIR/lun-set-restore.json"
```

Supply `--backup-directory` to bind the raw backups and restored set to
one report. The verifier checks the backups before opening the restored
directory. It refuses to use the same directory or backing inode for both
roles, and rechecks the backup paths before emitting a successful report.
The result includes `backup_luns_verified`. An input-specific refusal
identifies the `backup` or `restore` role without disclosing paths. Omit
this option to check the restored set alone when using another backup
format or retaining backup evidence separately.

The set check pins the approved manifest, the directory and all backing
inodes during verification. It checks logical bytes and allocation for every
file and runs the requested read-only ext4 checks before rechecking every
pathname, including the manifest. Replacing the manifest with a different
file invalidates the run even when the bytes match. A symbolic-link directory,
hard link, nested mount, replacement or mismatched file prevents verification
of the set. Without `--rc0-api`, allocation is checked with `SEEK_HOLE`. The
verifier keeps one opened RC0 executable for the entire set when `--rc0-api`
is supplied. Replacing that file invalidates the run. The report records
the manifest digest and counts on success. A file-specific
refusal identifies the entry by its one-based manifest position. Keep the
private manifest with the report. Application recovery and physical admission
remain separate checks.

### Estimate space for a LUN restore

For all LUNs planned on one destination filesystem, use their pinned
manifest and the destination's ext block size. The estimate rounds each
fully allocated backing file up to a whole block and counts one inode per
LUN. Include allowances for filesystem metadata, directories, staging and
other payloads that share that filesystem.

```bash
python3 -B support/lun_restore_evidence.py \
  --estimate-restore-space "$SOURCE_LUN_MANIFEST" \
  --manifest-sha256 "$SOURCE_LUN_MANIFEST_SHA256" \
  --destination-block-bytes "$DESTINATION_BLOCK_BYTES" \
  --additional-bytes "$ADDITIONAL_BYTES" --additional-inodes "$ADDITIONAL_INODES" \
  > "$EVIDENCE_DIR/lun-restore-space.json"
```

Record the estimate's SHA-256 and compare it with the destination's offline
filesystem counters. Use `inspect-ext-partition` for a standalone GPT
partition or the appropriate storage-image or RAID1 inspector for the
other supported offline layouts.

```bash
phantowd-lab inspect-ext-partition \
  --restore-space-estimate "$EVIDENCE_DIR/lun-restore-space.json" \
  --restore-space-estimate-sha256 "$LUN_RESTORE_SPACE_SHA256" \
  "$DESTINATION_IMAGE" "$DESTINATION_PARTITION_NUMBER"
```

For each destination the comparison reports insufficient recorded bytes
and inodes separately. A block-size mismatch or an unsupported allocation
profile requires review. When splitting LUNs across filesystems, create and
pin a manifest for the intended files on each filesystem. Sparse backup
files still require fully allocated restore files, whose allocation and
contents must pass the restore verification.

Restore to empty, healthy disposable media and compare the recovered data
and metadata with the source manifest. Verify the intended identities and
permissions with clients over the supported protocols. Log interrupted or
incomplete restores and require a fresh comparison before marking them
verified. Preserve the original disks during qualification. Returning to WD
firmware requires separate evidence for boot recovery and for whether stock
can still read the exact disk layout. Where stock readability has not been
established, plan a restore from the independent backup to a qualified
destination.

The Linux test `python3 -B support/tests/test-migration-restore.py`
creates its own scratch share, backs it up with GNU tar and restores it to a
new directory. An independent comparison checks the restored files and
metadata, including named access and default POSIX ACLs, a user xattr, sparse
allocation, and numeric ownership under the host account. A second restore
omits ACL and xattr handling to demonstrate that a successful archive
extraction can still lose metadata. Changes to bytes, permissions, links
and the path set also cause mismatches. Identical symlink targets fail
comparison if their original hard-link relationship was lost. An external
regular-file or symlink alias blocks either source or restored-tree evidence.
The comparison detects a fully allocated copy with the original sparse file's
bytes, length and timestamp.
The identity review independently detects named ACL users and groups missing
from the destination roster even when every owning UID and GID is approved.
The remap check also compares a restored Linux tree against a synthetic
manifest with different owners, groups and ACL principals. It catches
collisions, a missing ACL-only ID and a permission swap between named users.

The RC0 QEMU SMB test restores a small synthetic GNU tar archive, compares
its source and restored manifests, and places the restored tree on a
disposable ext4 volume. In each current SMB and NFS fixture, the host
verifies an explicit named ACL remap to the expected guest reader before
populating the disposable volume. The test requires an authenticated SMB client to
read exact bytes through one restored named ACL and receive an access denial
for a second file with the same owner and mode. Both independent clean ARMv5
builds of `ba79adf` passed those checks with ACL support enabled. The current
fixture also creates two files after restoring directories with default
ACLs. Both new files have the same owner and mode. The authenticated client
must read exact bytes from the file that inherited permission and be denied
access to the other. Repeat effective permission checks on the exact model
and each qualified source layout.
[Clean build pair](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46239076232)

The RC0 QEMU NFSv3 test also uses an archive restored to a disposable ext4
volume. Both comparison files retain the same numeric owner, group and mode.
The allowed peer uses the configured all-squash identity. It reads the exact
bytes from the file granted a named ACL and receives a permission denial for
the other file. This exercises the restored ACL through the running NFS
server before the existing write, drain and unmount checks. Two additional
files created after the restore inherit their permissions from restored
default ACLs. The same client must read the expected bytes from the allowed
file, receive a denial on the other file, and be denied writable access
to the readable file. Both controls have identical numeric owners and modes.

The same Linux migration test backs up a separate 16 MiB synthetic LUN containing ext4,
restores into a newly allocated regular file and verifies its logical size,
SHA-256 and continuous allocation. It checks the restored filesystem
read-only, matches its UUID and reads a synthetic application checkpoint.
The test detects truncation, changed bytes and a sparse copy with the correct
size and digest. It uses regular files on the Linux host. Exact WD backing
formats, initiator access, configuration restore and physical recovery still
require qualification on the dedicated EX4.
