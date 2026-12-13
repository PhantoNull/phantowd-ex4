<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# EX4 installation layout review

**Status: review record; no production layout or writer is approved.**
[G8 option B](../../../ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4)
defers physical qualification until a sacrificial exact-model EX4 exists.
The only unit must be preserved. Host verification and logical previews can
continue; this record neither authorizes device operations nor closes M10.1.
Research artifacts remain compile-only/non-flashable and are not update images.

## Evidence boundary

| Evidence | What it supports | What it does not support |
| --- | --- | --- |
| [Stock NAND/recovery source analysis](NAND-RECOVERY-RESEARCH.md) | Specific reader, header, ECC-source and partition-parser observations | A physical image, exact bootloader parity, safe write path or demonstrated rescue |
| [EX4 board research](README.md) | Narrow historical diskless RAM observations and current disabled NAND | Persistent boot, installed storage/services or repeatable recovery |
| [Host release verifier](../../../tools/phantowd-lab/releaseverify/README.md) | Signed bytes, declared model/revision/channel/version and payload checks | Attested device identity, retained staging, payload-format compatibility or write authority |
| [Storage compatibility](../../../STORAGE-COMPATIBILITY.md) | Generic metadata observations and explicit unsupported/unknown cases | Qualified WD migration or permission to assemble/mount user disks |

The [hardware qualification matrix](HARDWARE-QUALIFICATION.md) records the
physical revision and capability evidence that a future installation release
must match.

### Evaluate installation through the stock dashboard

Western Digital documents **Update from File** for official firmware on the
My Cloud EX4 in the 2.13.108 release notes. The dashboard is the first route
to evaluate for a PhantoWD installation with the enclosure closed. Admission
of a PhantoWD image through the stock updater is unverified.
[WD firmware release notes](https://support.wdc.com/download/notes/WD_My_Cloud_EX4_Release_Notes_FW_2.13.108.pdf#page=14)

Qualification must record the exact starting stock version, board revision,
normal updater admission and a successful cold boot of the approved PhantoWD
image. A procedure advertised for use with the enclosure closed also requires
an independently demonstrated stock recovery path under that same constraint,
including after an interrupted update. Record the observed results on the
dedicated unit under [G8](../../../ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4)
and the [physical recovery worksheet](#physical-recovery-evidence-worksheet).

### Reconcile the observed layout

The supplied GPL kernel's board table is fallback data, not an EX4 installation map.
Its driver invokes default partition parsers before that fallback. The selected
GPL configuration enables command-line partition parsing; its successful result
can supersede the C table. See the [source trace](NAND-RECOVERY-RESEARCH.md#board-defaults-are-not-a-qualified-partition-map).
This establishes source precedence, not the parameters actually supplied to a
distributed kernel. A missing or malformed declaration must not be interpreted
as permission to use whichever partition table happens to appear.

Future layout review must reconcile physical ranges, labels, enumeration,
boot parameters and both bootloader/kernel consumers. Partition number/order
alone is insufficient. Unknown, overlapping or conflicting ranges refuse a
plan; they do not trigger repartitioning or a fallback writer.

### Compare observed physical ranges offline

On the dedicated unit, retain the observed bootloader and Linux partition
evidence, the NAND geometry and both original enumerations privately. Make
two separate text files from the independently reviewed observations. Use
one `role offset_bytes length_bytes` row per physical range. Use decimal chip
data bytes, with offsets measured from the start of the same NAND. Use
consistent role names and retain the original consumers' labels and indices
in the review record. Resolve aliases and implicit offsets from the original
evidence before doing the comparison. Record any unassigned gaps separately.

```sh
python3 -B support/compare-ex4-partition-maps.py \
  "$BOOTLOADER_MAP" "$LINUX_MAP" \
  --chip-bytes "$CHIP_DATA_BYTES" --erase-bytes "$ERASE_BLOCK_BYTES" \
  --bootloader-map-sha256 "$BOOTLOADER_MAP_SHA256" \
  --linux-map-sha256 "$LINUX_MAP_SHA256"
```

Exit 0 reports matching ranges. Exit 1 reports a difference or an invalid
source file. Exit 2 reports invalid arguments or geometry. Both maps must
be regular files of up to 16 KiB with distinct file identities. Each role
is unique within its map and must be aligned, non-overlapping and inside
the chip.
The optional digest arguments are a pair. Use the SHA-256 values retained in
the independent review records to bind the comparison to those exact files.
The report gives the file digests and names the differing roles. Retain the
input files and the original source records. Agreement is evidence of the
reported ranges. Per-unit identity, enumeration, bad-block reserves and
boot recovery still require the independent checks below.

The capture checker can also verify the complete window for one named role
in the two maps. Supply both reviewed files and the role alongside the normal
size and digest arguments. A disagreement, aliased map input or mismatched
digest or range stops the check before it opens the capture. The checker holds
both inputs through capture validation and refuses replacement before reporting
the result, including replacement with identical bytes.
[Check an existing capture on the host](NAND-RECOVERY-RESEARCH.md#check-an-existing-capture-on-the-host)

## Candidate layouts — no default selected

| Candidate | Potential benefit | Unresolved evidence before selection |
| --- | --- | --- |
| Retain stock boundaries | Limits the initial layout change | Kernel/ramdisk/rootfs updates are separate; atomic publication, old/new compatibility and an independently recoverable interrupted update are unproven. |
| Internal A/B system slots | Could preserve a previous system while preparing another | Fit after bad-block/reserve overhead, bootloader-readable slot selection, bounded attempts, rollback state and per-unit identity preservation must all be proven. Repartitioning is not assumed acceptable. |
| Dedicated external system medium | Could separate system writes from internal NAND | Exact persistent boot/recovery support, missing-media behavior, storage endurance and ownership require qualification. It must not silently take space or mandatory system state from user-data disks. |

RAM/TFTP research is a development route, not an installed product or an
implicit fourth production choice. Spare nominal capacity, an unused-looking
region or a successful QEMU boot does not select any candidate above.
Do not replace the bootloader or reuse a rescue/configuration region to make
a candidate fit. A bootloader change requires its own approved recovery design.

## Capacity admission to design, before implementation

Capacity is a per-profile and per-unit question, not just a host file length.
For each candidate, record and independently review:

1. Exact physical device/profile and consumer-compatible geometry, alignment,
   ECC/OOB and bad-block policy; distinguish nominal area from usable space.
2. Immutable kernel/ramdisk/rootfs bytes and their container/slot metadata.
   Determine whether the boot consumer expects a packed logical stream, UBI
   volume or another representation. These are not interchangeable raw images.
3. Initial and future bad-block reserves, boot metadata, recovery and previous
   system retention. A sample unit's good-block count is not a fleet minimum.
4. Persistent state, transaction/journal overhead, minimum free-space reserve
   and any old/new state copies required for rollback.
5. Peak temporary space and RAM: download, signature/hash verification,
   decompression, retained old/new payloads, active root filesystem, processes
   and kernel/page-cache use. An archive's compressed size is not peak RSS.

The required upper bound plus explicit recovery/metadata reserves must fit
the qualified usable capacity. Unknown values refuse admission; equality
without operating headroom is not a proposed budget. Round raw logical streams
to qualified erase geometry; UBI instead needs its actual logical-eraseblock
capacity and metadata/reserve accounting. Do not reuse one calculation for both.

The [paired host rehearsal](HOST-REHEARSAL.md#rehearse-a-candidate-and-its-signed-fallback-together)
can compare the authenticated candidate and fallback byte totals with a
scratch budget before copying either payload set. A physical capacity budget
requires the deployed representation, filesystem costs and measured headroom.

For a proposed packed data stream, the
[offline capture check](NAND-RECOVERY-RESEARCH.md#compare-a-stream-with-the-observed-packed-capacity)
can use checked stream bytes, a matching partition window, repeat raw reads
and a checked packed view to calculate a block margin. The reserve is supplied
by the layout reviewer. This arithmetic applies to the captured window and
its recorded omissions.

The Stage B3 research wrapper from PR #337 measured **3,558,636 bytes**,
including its 64-byte legacy header. Its eight file digests, both legacy CRCs,
kernel/DTB concatenation and Stage B3 configuration passed offline checks.
The wrapper exceeds the GPL board-table's 2 MiB fallback `uImage` range by
**1,461,484 bytes**, before applying any erase-block or reserve overhead.
The [Stage B3 build at `2d1d34f5`](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48433848627)
produced a **3,586,596-byte** wrapper, **1,489,444 bytes** over the same
fallback range. The offline package verifier records the byte count and SHA-256
of the checked wrapper along with the source and artifact verification.
The WD GPL archive's own `uImage` exceeds that same fallback range by
**1,362,080 bytes**. Admission of a product layout requires the dedicated
unit's active map and measured usable capacity.
[Published stock component measurements](NAND-RECOVERY-RESEARCH.md#published-kernel-and-ramdisk-boundaries) and
[Stage B3 CI artifact](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46648892781).

The [integrated Stage B3 build at `8bcd80e5`](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48959346858)
matched all eight payload hashes from PR #365. Its wrapper is **3,587,452
bytes**, **1,490,300 bytes** over the GPL fallback `uImage` range before
any alignment or reserve overhead. Usable capacity still requires the
active map and measurements from the dedicated EX4.

### RC0 root filesystem size experiment

Both clean builds of the RC0 PR test merge
`d386c2c5f81f1bcc1ebc76f98c7409c3fb6752fc` matched the full comparison
receipt. The following measurements use that run's second lane and an
offline derivative of its ext2 root filesystem.
[Independent builds and original image](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267)

| Measured field | Original ext2 image | Resized test copy |
| --- | ---: | ---: |
| Image bytes | 134,217,728 | 117,440,512 |
| Block size in bytes | 1,024 | 1,024 |
| Allocated blocks including filesystem metadata | 100,614 | 99,586 |
| Free blocks recorded on disk | 30,458 | 15,102 |
| Reserved blocks recorded on disk | 6,553 | 5,733 |
| Free bytes after subtracting the recorded reservation | 24,478,720 | 9,593,856 |

The copy saves 16 MiB. e2fsprogs 1.47.2 reported a clean read-only check on
both images. Both extracted trees matched on all 1,138 paths, regular file
bytes and symbolic-link destinations. The copy used the original kernel and
DTB. The normal QEMU profile, isolated Samba reboot and two-guest mixed
SMB/NFS/iSCSI workload passed on QEMU 10.0.13. Both mixed rounds exercised
authenticated management, writes, readback and verified service drain.
The resized file's SHA-256 was
`0921906444f51acb721323f55cd0e834b150637153f82a700eae1efe3141265a`.
The original image hashes were verified again after the experiment.

The RC0 research profile now requests 112 MiB directly in its Buildroot
configuration. A local check applied the pinned Buildroot ext2 options with
host e2fsprogs 1.47.2 to the file tree extracted from the verified image.
Two generations from that tree matched byte for byte. A read-only filesystem
check, the normal QEMU boot profile and an isolated Samba reboot passed.
The local check reused the compiled files, kernel and DTB from the original
build. The independent clean-build workflow exercises the complete source
build with the new size.

The first hosted build pair at `0d68339` produced identical pre-boot kernel,
DTB and 112 MiB root image hashes. The archived serial logs from both lanes
record two mixed SMB, NFS and iSCSI rounds, authenticated management and
service drain. The jobs later failed before the full artifact comparison, so
the retained receipt records agreement between the pre-boot manifests. Its shared
`rootfs.ext2` SHA-256 is
`1df63f92e811b5406c1fd0f318e60cdbb87c6f78af995896e7474da2e741a706`.
[First hosted 112 MiB build pair](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46672724175)

Both corrected clean builds at `82fb07c` passed the full comparison. A local
replay of the 12 allowlisted paths produced the same receipt as CI with
SHA-256 `d50750b7f681a49825ea724b121818be320ac9f5bf72d06b30f9b69fe2bfef0b`.
Each root filesystem measured 117,440,512 bytes and retained the digest
above. The replay matched the mixed-workload report and checked the retained
license metadata from each lane independently.
[Verified clean 112 MiB build pair](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46675423255)

EX4 admission still needs the candidate production filesystem, actual boot
and staging constraints, measured physical capacity and headroom for recovery.

The host verifier's parser/read limits (1 GiB per payload, 2 GiB per set) are
input bounds, **not EX4 RAM, flash or staging budgets**. QEMU image dimensions,
test timeouts and host build memory are likewise not physical release budgets.
M11 must supply measured EX4 resource limits before product qualification;
this record invents no capacity, performance or wear targets.

### Read-only root filesystem candidates

The same verified `d386c2c` lane-two ext2 image supplied a read-only file tree
for three SquashFS 4.0 builds using `mksquashfs` 4.6.1. All used
`-noappend -b 131072 -mkfs-time 1796133308 -processors 2` with their
respective `-comp` setting and retained the original modification times.
Each was packed twice from that tree and matched its second file byte for byte.

| Compression | Stored image bytes including padding | SHA-256 |
| --- | ---: | --- |
| gzip | 25,116,672 | `9f7fb07b42a8421a49d35d0b6c9771cbf4ecdfce7b87cba15de5519685677c23` |
| xz | 19,038,208 | `ecff0215e0578bfc47011435a380a5024867786fc65f3f3f87c40b00aea8a552` |
| zstd | 22,388,736 | `711b5ffcd273c1806cdda610816c0065dbea6a572d9f750215d5c84ed9d66d78` |

Read-only comparison against the source checked 1,138 paths, regular file
hashes, symlink destinations, modes and modification times. The source and
candidate mounts exposed no extended attributes. The two non-root directory
owners were read from the original ext2 inodes, passed explicitly to the
packer and confirmed in each SquashFS inode listing. The original build
checksums still match after the experiment.

The archived RC0 kernel has SquashFS disabled. A separate ARMv5 evaluation
kernel used the authenticated Linux 6.18.55 sources, the archived kernel
configuration and Debian GCC 14.2.0. It enabled the three built-in SquashFS
decoders. In QEMU 10.0.13 on Versatile PB, all three original packed images
mounted as read-only and reached the normal BusyBox login with management
waiting for admitted state. The profile fixtures verified dormant NFS, Samba
and iSCSI and loaded the isolated Samba executable. The two-boot Samba
fixture verified retained accounts and authenticated share I/O using an
independent writable ext4 state disk for each codec. The two-guest workload
also passed for all three variants. Both guests mounted the root read-only.
Each run exercised simultaneous SMB, NFS and iSCSI sessions across two rounds,
with authenticated HTTPS management, write readback and verified release.

An offline repeat with independently compared RC0 commit `ea68402` used the
112 MiB ext2 from lane two of run `46943566111`, with SHA-256
`76037f0c53bf7612ac25ab4f69ee00b721e30d679ced187cfb6c9718e00446fc`.
The two packs per codec matched byte for byte with `mksquashfs` 4.6.1 and the
same 128 KiB block size, using the new source commit time `1796236946`.

| Compression | Stored image bytes including padding | SHA-256 |
| --- | ---: | --- |
| gzip | 25,145,344 | `e47d8efaf77682f3f86daf1f8c10b4a86ec5dd63ed1268a54d33ec4efd186e82` |
| xz | 19,062,784 | `102d8316cafbdcc4342de6f9cc80ee920312652f2b24d8813919a5bbb9ce120d` |
| zstd | 22,421,504 | `932f77beeeda36e5856e54e1c95573cc7cbe9bc30505a871fa106c014e477431` |

Readback matched all 1,138 paths, regular-file hashes, symlink destinations,
modes, numeric owners and second-precision modification times. The source
and the three packed files had no extended attributes. Readback used the
original ext2 inodes and the SquashFS listings and extraction. These are
host size measurements. The kernel from this RC0 run has SquashFS disabled.
[Verified RC0 build pair](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46943566111)

#### Rebuild a compressed evaluation image

Use a retained RC0 lane, its full comparison receipt and the exact Git
checkout recorded in that receipt. The host command needs Linux, Python 3.11
or later, `debugfs` and both SquashFS tools on `PATH`. The following example
uses the `xz` codec. Supply a new output file on a filesystem that supports
hard links and keep the JSON report outside the source archive.

```sh
python3 -B support/build-rc0-squashfs.py \
  "$RC0_CHECKOUT" "$RC0_LANE" "$RC0_RECEIPT" "$SQUASHFS_IMAGE" \
  --run "$RUN_ID" --attempt "$RUN_ATTEMPT" --lane "$BUILD_LANE" --codec xz \
  > "$PACKING_REPORT"
```

The host command checks the full build receipt before reading a private copy
of the root image. It uses the Git commit time for the SquashFS superblock
and preserves the source's whole-second inode modification times. It reads
back the complete path inventory, modes, numeric owners, symlinks, hard-link
groups and regular file hashes before publishing the output file. Special
files and extended attributes require a different packing path. The report
ties the original and compressed filesystem hashes to the compared source.
Run the disposable metadata checks with
`python3 -B support/tests/test-build-rc0-squashfs.py`.

With `debugfs` 1.47.2 and SquashFS tools 4.6.1, the 112 MiB archived RC0 root
from commit `395a399` produced two identical packs per codec and passed
readback of all 1,138 paths. The `xz` image from the other independent build
lane also matched byte for byte.

| Compression | Stored image bytes including padding | SHA-256 |
| --- | ---: | --- |
| gzip | 25,153,536 | `186344f8294e9767456abdee400d7c467f1e7dea8c45b116f751c2914e70033b` |
| xz | 19,070,976 | `e69599961209893563b3b3b8f8ffce9f40d69564c79e5fb01f1db3e4b6f5bacf` |
| zstd | 22,425,600 | `a39dc38cd96e79e159976a0fd7a97a77d4ae408285816ba07188fa79f4e7ff4d` |

These are host size and readback results. A boot requires an evaluation
kernel with the chosen decoder. The JSON retains `flashable=false` and
`installable=false`.
[Verified RC0 build pair](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47003848802)

#### Check a normal read-only QEMU boot

The RC0 ARMv5 Buildroot profile includes the built-in SquashFS XZ decoder.
Each clean build produces ext2 and XZ from the same staged root. It compares
the XZ tree with ext2, checks their file data and metadata, then boots the XZ
image with the kernel and DTB from that build. The comparison allows the empty
`lost+found` directory created by mke2fs in ext2. The XZ archive remains a
separate QEMU research artifact.

A local replay used the pinned Buildroot SquashFS arguments on two separate
staging trees reconstructed from the verified `ad8c2db` ext2 archive. Both
images were 19,070,976 bytes and identical byte for byte. The verifier
matched 1,137 paths against ext2 and both QEMU boots reached normal login.
The replay used the locally rebuilt XZ-capable kernel.
[RC0 source comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47014389161)

For an older archive, build an ARMv5 evaluation kernel from the pinned Linux
source and the archived `linux.config`. Apply the checkout's tracked
`support/fixtures/patches/linux-lio-idle-disable.patch`. Enable built-in
`CONFIG_SQUASHFS` and `CONFIG_SQUASHFS_XZ` for XZ. Resolve the configuration
with `olddefconfig`, then build `zImage` with an ARMv5 soft-float toolchain.
Keep the resolved configuration and its diff from the archived configuration.
Use the archived Versatile PB DTB and a new path for the serial log.

```sh
python3 -B support/qemu-rc0-compressed-boot.py \
  "$PACKING_REPORT" "$SQUASHFS_IMAGE" "$EVALUATION_ZIMAGE" "$RC0_DTB" \
  "$SERIAL_LOG" > "$BOOT_REPORT"
```

The checker matches the packed image's digest, codec and block size to the
report and starts an ARM926 Versatile PB guest with a read-only root disk.
It requires the kernel's
read-only SquashFS mount, the normal RC0 login and management waiting for
admitted state. It records the image, kernel, DTB and serial log hashes.
Networking is disabled and the guest has no state or data disk.

The verified XZ and gzip packs from `395a399` both reached this login with
Linux 6.18.55, Debian GCC 14.2.0 and QEMU 10.0.13. Both mounted SquashFS
read-only and waited for admitted state. The original archived kernel lacked
SquashFS and the negative control reached a root-mount failure without a boot
report. The archived inputs retained their original hashes.
[RC0 source comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47003848802)

With the RC0 decoder fragment applied to the verified `ad8c2db` kernel
configuration, a local Linux 6.18.55 rebuild reached normal login in QEMU
with both the XZ root and the original ext2 root mounted read-only. The
test used Debian GCC 14.2.0 and the archive's DTB. It records a local kernel
rebuild and filesystem compatibility on the Versatile PB profile.
A disposable derivative of the archive with the current management binary
also passed the three XZ management boots on the same rebuilt kernel.
HTTPS, writable state, certificate rotation and the seed checks all passed.
[RC0 source comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47014389161)

#### Rehearse mixed services with the XZ root

Use the verified archive's `rc0-armv5` directory, the XZ evaluation kernel,
the pinned host Go SDK and the ARMv5 iSCSI fixture client. Use a private
scratch directory and a fresh log prefix. Both SquashFS tools and e2fsprogs
must be on `PATH`.

```sh
TMPDIR="$FIXTURE_SCRATCH" \
  PHANTOWD_RC0_MIXED_SQUASHFS_KERNEL="$EVALUATION_ZIMAGE" \
  PHANTOWD_RC0_ISCSI_CLIENT="$FIXTURE_INITIATOR" \
  sh support/qemu-rc0-management.sh "$RC0_IMAGES" "$HOST_GO" "$LOG_PREFIX" mixed
```

The runner adds the existing test fixtures to a private copy of the archived
root, packs that copy with XZ and checks its contents and metadata. Both guests
must confirm a read-only SquashFS mount. The server uses separate disposable
state and data disks. The peers check authenticated HTTPS, two rounds of
concurrent SMB, NFS and iSCSI transfers with readback, and service drain and
unmount. Their network stays inside the QEMU socketpair. The runner removes
the packed fixture after the trial. Keep the two guest logs and
`$LOG_PREFIX.mixed-squashfs.json` with the archived input and evaluation kernel
receipts.
[iSCSI fixture setup](HOST-REHEARSAL.md#rehearse-iscsi-across-a-return-to-the-previous-image)

Both guests completed this rehearsal with the verified `395a399` archive,
Linux 6.18.55 and QEMU 10.0.13. Both logs confirmed read-only SquashFS root
mounts. The server mounted state and data on separate writable virtual disks,
authenticated HTTPS requests, checked both transfer rounds and unmounted its
writable filesystems after draining the clients. The archived root, kernel
and DTB retained their original hashes.
[RC0 source comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47003848802)

#### Rehearse management persistence with the XZ root

Use the verified archive's `rc0-armv5` directory, the XZ evaluation kernel,
the pinned host Go SDK, a private scratch directory and a fresh log prefix.

```sh
TMPDIR="$FIXTURE_SCRATCH" \
  PHANTOWD_RC0_PERSISTENCE_SQUASHFS_KERNEL="$EVALUATION_ZIMAGE" \
  sh support/qemu-rc0-management.sh "$RC0_IMAGES" "$HOST_GO" "$LOG_PREFIX" squashfs-persistence
```

The three boots share the same read-only XZ image and disposable writable
state disk. The guest verifies authenticated HTTPS after reopening the
original state, handles certificate rotation and verifies the replacement
certificate on the following boot. The existing checks also cover state
media exhaustion and recovery, boot resumption and clean unmounts. QEMU has
no network interface. Keep the three serial logs and the runner output,
which records the packed root digest and checks the archived input hashes
again. The private root and writable disks are removed after the rehearsal.

All three boots passed with the verified `ad8c2db` archive in QEMU 10.0.13.
Each mounted the XZ root read-only and unmounted the writable state before
rebooting. The guest retained the original certificate through state
exhaustion and verified the replacement after reboot. The archived ext2
receipt verifier rejected these SquashFS logs, while the two original ext2
lanes still passed it.
[RC0 source comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47014389161)

Packing both `ad8c2db` archives independently produced the same
19,070,976-byte XZ image, with 1,138 filesystem paths verified per lane. The
unmodified guest init reached the login prompt from that packed root. It also
logged that `S01seedrng` could not create `/var/lib/seedrng` on the read-only
image.

RC0 now requires an initialized kernel RNG before provisioning initial
administrator state or starting management with an admitted boot grant. The
supervisor then runs the BusyBox seed helper with entropy credit disabled
under a private directory on the locked state filesystem. Missing free space
or a read-only state filesystem defers the refresh. A malformed seed role
requires review and the initialized kernel continues to provide randomness.
Before selecting the production layout, qualify the EX4 entropy sources and
cold-start behavior across first boot, reboot and unavailable state.

For the seed change, a disposable derivative of the verified `ad8c2db`
archive reached the normal login with no state disk and no seed write. The
three-boot management rehearsal verified a private root-owned seed, a changed
seed after restart and HTTPS operation when a redirected seed was left
untouched.
Each clean RC0 build now requires those seed checks during its three
management boots. Set `PHANTOWD_RC0_SEED_FIXTURE=1` for the optional XZ
rehearsal with an archive built after the read-only seed change.

Physical admission still depends on the boot path, image container overhead,
usable storage and separately qualified state and recovery. Measure working
memory, startup and sustained I/O on the dedicated EX4 before choosing the
compressor and setting release budgets.

## Boot and trust contract to qualify

Stock XOR/CRC detects some corruption; it does not authenticate an update.
Adding signatures to the updater does not turn the legacy bootloader into
verified boot or protect against every privileged/physical replacement.

Before any target transaction, the design must identify:

- Bootstrap trust roots and their provisioning, authorized rotation/recovery,
  exact hardware compatibility and rollback/version policy.
- The exact bytes retained after verification, their physical representation
  and all boot consumers. A point-in-time pathname/hash check is not staging.
- A coherent kernel, initramfs/rootfs and state-version set; partial updates
  must not leave an arbitrary old/new combination eligible for normal boot.
- Boot-selection storage, durability ordering, bounded trial attempts and an
  independent recovery path when selection/state is torn or unreadable.
- Readiness criteria and who commits them. A running web page alone is not
  proof of correct storage identity, state recovery or enabled sharing policy.

The host rehearsal checks an independently confirmed public-key fingerprint,
replacement key acceptance and prior signature refusal. It also records how an
operator verifies an approved recovery bundle. The dedicated-unit campaign must
qualify provisioning and replacement for the trust roots used by the device.
[Host trust rehearsal](HOST-REHEARSAL.md#rehearse-replacing-the-trusted-signing-key)

The [logical update trial](../../../src/phantowd-api/internal/updatetrial/README.md)
defines how matching boot and fresh health evidence can confirm a local
record, with terminal review for interruption or mismatch. The physical
selection and fallback paths still require the evidence above.
During a recovery rehearsal an owner can inspect retained journal evidence
with the local read-only diagnostic. Save its report with the observed boot
and storage evidence for that trial.
[Journal diagnostic](../../../src/phantowd-api/internal/updatetrial/README.md#inspect-evidence-before-recovery)

Selection/fallback must not depend on writable state stored only in the new
system being trialed. Power loss at every publication boundary must retain a
known outcome or an independently demonstrated recovery route. No such physical
protocol has yet been qualified; the host preview therefore always refuses.

## State, data and identity separation

| Class | Required treatment |
| --- | --- |
| Immutable system | Versioned/coherent payload set; previous qualified system retained when the selected recovery design requires it |
| Product state | Explicit versioned store for configuration, account/volume identity, transaction evidence and update policy; bounded growth and compatibility review |
| Volatile runtime | Bounded logs, probe output, caches and temporary files; no uncontrolled repeated NAND writes |
| User data | Separate from installation/staging; no automatic format, partition change, MD assembly, filesystem repair or permission rewrite |
| Per-unit identity | Preserve privately, validate representation and retain association to the original unit; never publish or clone another unit's identity |

State location must allow defined boot/recovery with user disks absent or
replaced. User disks must not become an undocumented requirement for the
management/recovery system. Large application data and iSCSI backing files are
not firmware-state payloads. Bay and transient kernel paths are not volume IDs.

Before selection, define write frequency, flash wear assumptions, bounded log/
history retention, atomic state publication, free-space failure and uncertain
transaction handling. A filesystem's journal or successful fsync in QEMU is
not proof of power-loss durability on the EX4's physical medium.

System rollback does not undo user-data writes or a state-schema migration.
The old/new state compatibility policy must be explicit before committing a
trial; do not reset configuration, recreate LUNs or loosen access policy to
make an older system start. Recovery of an uncertain intent requires separately
qualified behavior, not silent replay.
The [data backup and restore record](../../../STORAGE-COMPATIBILITY.md#backup-and-restore-qualification)
defines the separate file, configuration and LUN evidence needed before a
stock-return path can be qualified.

The stock rescue header contains per-unit fields; the slot labelled "key"
does not establish cryptographic semantics. Its encoding/body association is
unqualified. Preserve opaque identity material privately rather than normalizing
it into an invented schema. U-Boot environment, both NIC identities, device
identity and product-owned enrollment/update state need separate review; this
is not a claim that all of them reside in the same region.

## Recovery and qualification record still required

M7.6b must reconcile the rescue producer, both distinct readers, body boundaries
and boot selection. The bit28 source finding is not a recovery trigger to use;
`mtd_check` is not diagnostic. A backup without a demonstrated restore does not
establish an unbrick route. No current operation may test these on the only EX4.

| Decision/evidence | Present disposition |
| --- | --- |
| Qualification route | Owner selected G8 B; physical qualification deferred |
| Production layout | Unselected; candidate comparison above is design input only |
| Exact partition/boot-consumer agreement | Static source evidence only; complete profile not qualified |
| Slot/staging/state/wear budget | Required; no physical admission or invented target |
| Trust provisioning and rollback/state policy | Requires explicit design and review; host signature tests are insufficient |
| Rescue body and restoration | Unresolved; M7.6b remains open |
| Power-loss and per-unit identity preservation | Requires sacrificial exact-model drills after G8 prerequisites |
| Installer execution | Absent; host verify-only preview remains refused |

### Dedicated EX4 recovery acceptance

Use the [G8 decision](../../../ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4)
and the [NAND qualification sequence](NAND-RECOVERY-RESEARCH.md#qualification-sequence-still-required)
to determine when a physical drill can start. The written test plan must
identify the independently reviewed recovery route, exact board and stock
baseline, allowed test media, successful restore criteria and stop
conditions. Use the dedicated EX4 with valuable disks disconnected. Use
disposable media for any data, permissions or service checks.

Demonstrate independent stock recovery before attempting a persistent PhantoWD
installation. Each later drill starts from its recorded baseline and changes
one condition at a time. Tie each interruption case to a stage of the reviewed
transaction and retain evidence of the state reached before power loss. A
cut around the expected time of a write leaves that boundary unverified.

| Drill | Required observation |
| --- | --- |
| Enter stock recovery | With normal boot unavailable under the reviewed test conditions, reach the independently selected recovery environment. Record the observed boot route and confirm that it remains usable with the normal system and its writable state unavailable. |
| Restore the stock baseline | Demonstrate a complete restore and a cold boot of the approved stock baseline. Check the restored image and stock management, both factory NIC identities, and applicable per-unit values against the private pre-test record. |
| First installation and normal upgrade | From each supported starting version and layout, verify the approved manifest and exact hardware match. Cold-boot the intended image and verify the declared management, state, volume and service readiness criteria. Check retention of data, identities and permissions with the disposable fixtures. |
| Interrupt installation or upgrade | Repeat at every durable boundary identified by the reviewed layout, including staging, activation, first-boot observation and confirmation where applicable. Record which image and state version actually boot. The observed outcome must match the declared previous image, bounded trial or independent recovery route for that boundary. |
| Roll back after a failed trial | Record the failed or missing health evidence, the resulting boot selection and the cold boot of the approved fallback. Verify state compatibility, the expected identities and permissions, and the last confirmed data on the disposable media. |
| Recover after an interrupted rollback or restore | Exercise each durable boundary declared by that procedure. Demonstrate that independent recovery remains available and that the approved target can be restored and cold-booted. Compare the resulting state and private identity evidence with the applicable baseline. |

For each trial retain the source commit and tree, manifest and payload
digests, board and bootloader revisions, layout and procedure revision,
starting image and state versions, interruption point, observed boot path,
and results of the post-boot checks. Keep raw captures and per-unit identifiers
private. Record the outcome for each case as passed, failed, incomplete or
pending. A missing boundary observation or a boot prompt without the required
restore checks leaves that case incomplete. Use the
[hardware qualification matrix](HARDWARE-QUALIFICATION.md#record-a-qualification-result)
to record the evidence for each physical configuration claimed by the release.

### Physical recovery evidence worksheet

Copy this worksheet into the private record for one dedicated unit and one
proposed release configuration. Retain the SHA-256 of every referenced
evidence file alongside its private location. Record the stock restoration
result before opening an installation or upgrade trial.

| Record | Evidence to enter |
| --- | --- |
| Trial and reviewers | Date, trial reference, operator, independent reviewer and the Git revision of the test plan and procedures. |
| Unit and layout | Exact EX4 model and board revision, private unit reference, bootloader and controller revisions, reviewed layout identifier and matching bootloader and Linux partition evidence. |
| Stock baseline and rescue | Approved stock package digest, observed stock boot and management checks, independent stock recovery entry and restore records, and the private inventory used to compare both factory network identities and other per-unit values. |
| Candidate and fallback | For each image, source commit and tree, release version, signed manifest SHA-256, verification report and boot payload digests. Record the measured identity of the booted image separately. |
| Starting state and checks | Starting firmware and state versions, disposable media layout, pre-trial data and permission inventory, and the expected management, storage, service and cooling results from the reviewed plan. |

Use a separate row for each applicable drill, starting configuration and
durable boundary in the reviewed plan. Record the observed boot route and
image identity after a cold boot where the drill requires one. For interrupted
transitions, retain the evidence that the planned boundary was reached, the
last confirmed state and the actual restart outcome. Compare data, permissions
and device identity against the relevant pre-trial inventory before recording a
pass.

| Drill and starting configuration | Expected image and state | Boundary evidence | Observed boot and post-boot checks | Outcome |
| --- | --- | --- | --- | --- |
| Independent stock recovery entry | | | | Pending |
| Restore and cold-boot the stock baseline | | | | Pending |
| First installation from stock | | | | Pending |
| Normal upgrade from a supported version | | | | Pending |
| Interrupted first installation | | | | Pending |
| Interrupted upgrade | | | | Pending |
| Rollback after a failed trial | | | | Pending |
| Interrupted rollback | | | | Pending |
| Interrupted stock restoration | | | | Pending |

Use pending for an unattempted trial, incomplete when an observation or
required check is missing, failed for an observed mismatch, and passed only
when the reviewed criteria have evidence. Carry the exact tested combination
and redacted references into the [hardware matrix](HARDWARE-QUALIFICATION.md#record-a-qualification-result).

Next offline work may refine these contracts and test signed-input/refusal or
synthetic state transitions. A writer must wait for a separately approved
written design and the required recovery evidence. This document is neither
that approval nor an operational installation/recovery procedure.
