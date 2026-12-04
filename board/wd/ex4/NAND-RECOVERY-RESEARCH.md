<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# NAND and recovery research

This is a static research record, **not an installation or restore procedure**.
NAND remains disabled in the EX4 research device trees. No writer, recovery
image, production layout or rollback mechanism is qualified.

## Stock Linux ECC path

The supplied WD GPL 2.12.127 kernel archive contains the following evidence.
Its bundled kernel uImage and the final 2.13.108 kernel uImage both hash to
`7201bcfee26c251fec0dfe51c5e6de2945aeaf2f9cf0c7b3ef588f93bb5c194d`.
This strengthens the source comparison; it does not independently reproduce
that kernel or prove the included `.config` produced it.

| Source inside `linux-3.2.40/` | Observation |
| --- | --- |
| `.config`, lines 888–904 | Orion NAND enabled; RS ECC, BCH and SMC byte ordering disabled |
| `drivers/mtd/nand/orion_nand.c`, lines 24–60, 545, 636–652 | Default is `NAND_ECC_SOFT`; the `nandEcc=` parser and Reed–Solomon override are inside the disabled RS configuration |
| `drivers/mtd/nand/nand_base.c`, lines 3374–3387 | Software ECC uses `nand_calculate_ecc` / `nand_correct_data`, a default 256-byte step and three ECC bytes per step |
| Same file, lines 76–85, 3286–3300 | The default 64-byte OOB layout places 24 ECC bytes at offsets 40–63 and declares offsets 2–39 free |
| Same file, lines 3462–3467 | Steps are page size divided by step size; total ECC bytes are steps times bytes per step |
| `drivers/mtd/nand/nand_ecc.c`, lines 356–405 | The SMC configuration changes the ECC byte order; it must not be silently substituted |

With the observed 2,048-byte pages and 64-byte OOB, this source/configuration
path implies eight 256-byte Hamming steps and 24 ECC bytes per page. These
are **source-derived parameters**, not an observed raw-page decode or proof
of U-Boot compatibility. They describe normal ECC-managed transfers, not raw
MTD operations that bypass that path. OOB bytes declared free are not permission
to discard them from an archive. Bad-block markers, scan-page policy and any existing
factory data require separate preservation.

The observed stock environment contains `nandEcc=1bit`. An environment value
is not automatically a Linux command-line argument. Even if passed to Linux,
this particular Orion parser is excluded by the supplied configuration.
Its meaning inside the bootloader is a separate unresolved implementation.
Do not enable RS/BCH or select a Linux 6.18 ECC profile from the presence of
supporting code alone.

### Reproducible input identities

The [WD GPL source distribution](https://downloads.wdc.com/gpl/WDMyCloud_EX4_GPL_v2.12.127_20181219.tar.gz)
is 1,088,585,585 bytes, SHA-256
`59bdd9f5fd901247e2d282bc43a68df122c53e7df628a48ec04f0b91a0818f41`.
The nested `kernel/linux-3.2.40.tar.gz` is 108,758,174 bytes, SHA-256
`bdd034a67b011a850ad4d4a2eb76e3c171f1e0a9442496318ad80bf127e93f9e`.
Member hashes below are over raw archive-member bytes, not line-normalized
terminal text. Inspection needs only archive reads; do not execute vendor
programs or extract a complete new tree for this check.

| Member under `linux-3.2.40/` | SHA-256 |
| --- | --- |
| `.config` | `f6a70192d44319e20b6efd5217316c1a277145268dab346e3fc761cccd678131` |
| `drivers/mtd/nand/orion_nand.c` | `78a69c66617b1e1aab38fcb47dd6d913e2b000338d0c22be1415e092e49a4173` |
| `drivers/mtd/nand/nand_base.c` | `563c1a7c407ba90627845d5470a4c954f61561d72bf3d6881ec8d13eecf38eef` |
| `drivers/mtd/nand/nand_ecc.c` | `8f04e40be8512ca6b3db8ef61f6e27354a17dd7eeddc4993008f2aff9907e252` |
| `arch/arm/plat-orion/mv_hal/gpp/mvGppRegs.h` | `ce5cf0bb2c4391a950ebbfae90b8b199499c7490039115f51ce5014e3c0ba3ec` |

## Board defaults are not a qualified partition map

The same hash-identified GPL kernel archive distinguishes board fallback data
from parser-selected partitions. All paths below are under `linux-3.2.40/`:

| Source | Static observation | SHA-256 |
| --- | --- | --- |
| `arch/arm/mach-kirkwood/rd88f6282-a-setup.c`, lines23-37,79 | Three fallback entries: `u-boot` 1 MiB, `uImage` 2 MiB, `root` remainder; passed to NAND initialization | `a9ab2c682e78eacce2690c83cb6f7c7d58896fd97a6785608996b2379dd7c450` |
| `drivers/mtd/nand/orion_nand.c`, lines670-672 | Names the master `orion_nand`; passes a null parser list and the board fallback to registration | `78a69c66617b1e1aab38fcb47dd6d913e2b000338d0c22be1415e092e49a4173` |
| `drivers/mtd/mtdpart.c`, lines734-737,767-781 | Default order is `cmdlinepart`, then `ofpart`; the first positive parser result wins | `5e5357c15f648ae548d0d9244a683a315799ffcf4dad8516182a8554dfae7c28` |
| `drivers/mtd/mtdcore.c`, lines459-477 | Uses fallback entries when parsing returns a nonpositive result, including an error | `619bc7d36a315a8d6f486c33878b1c27e126084765ee66f1a6be6f0129ed977d` |
| `drivers/mtd/cmdlinepart.c`, lines323-331,370-381 | Matches the master name and registers the `mtdparts=` boot-parameter parser | `f22f675fef3be9dce4fa9478c20f60331c053a8cb68c26b3cc55139a82888458` |

The supplied `.config`, line825, enables `CONFIG_MTD_CMDLINE_PARTS`; its hash is
listed above. Thus the C table alone is not proof of the stock EX4 partition
map. Source precedence is established, not the actual boot parameters or
selection of the final kernel. Build/source parity remains unproven. No binary
was executed and no device, register or MTD operation was performed.

A future installer must reconcile the profile and boot consumers explicitly,
not treat a parser fallback as a validated physical layout. See the
[installation layout review](INSTALLATION-DESIGN.md); no layout is selected.

## Supplied rescue kernel configuration

The published kernel TAR contains a separate `linux-3.2.40/config_rescue_fw`,
SHA-256 `f1550cbabdd55566c8681feaac7165f1b0b094d943c25a23df8156dedbcc9552`.
Both profiles select `CONFIG_MACH_RD88F6282_A=y`, enable the external initrd
and gzip decompression, and leave the built-in `CONFIG_INITRAMFS_SOURCE` empty.
Both enable Orion NAND and command-line MTD partitions with RS ECC and SMC ECC
byte ordering disabled. The standard configuration enables `CONFIG_MD`, MD RAID
and device mapper. The rescue configuration disables `CONFIG_MD` and contains
no MD RAID or device-mapper selections. See lines 100–102, 284, 676, 739–755
and 981 of the rescue member and lines 103–105, 288, 825, 888–904 and
1130–1143 of the standard member.

The outer TAR lists 22,007 entries. A case-insensitive name scan of all 167
directly nested TARs enumerated 221,062 more paths. The patterns
`u[-_]?boot`, `bootloader`, `kwboot` and `resc(?:ue|ure)` matched names only
in the nested Linux, GRUB and Samba TARs. The outer paths also include the
`rescue_fw` userspace program. This scan covered path names one TAR level deep
and excluded the Python test ZIP and other member contents. The exact shipped
EX4 bootloader, a built rescue image tied to this configuration and the
factory rescue-selection path remain unresolved.

## Published kernel and ramdisk boundaries

Both members below are under `firmware/merge/` in the same outer GPL TAR.
The legacy header CRC was computed with its own field cleared. The data CRC
was computed over exactly the header-declared data range.

| Member | Stored bytes | CRC-covered data bytes | SHA-256 of stored bytes |
| --- | ---: | ---: | --- |
| `uImage` | 3,459,232 | 3,459,168 | `7201bcfee26c251fec0dfe51c5e6de2945aeaf2f9cf0c7b3ef588f93bb5c194d` |
| `uRamdisk` | 2,003,252 | 2,003,187 | `87b5dbdb547209f7257ab26bb0b9dc2fd4b0900ba7a29aad96f7aa94fa48511d` |

Both 64-byte headers and both declared data ranges pass CRC verification.
The uncompressed ARM Linux kernel declares load and entry address `0x8000`.
It exceeds the 2 MiB board fallback `uImage` range by 1,362,080 bytes before
reserve or erase-block overhead. The ARM Linux ramdisk declares gzip
compression, and the member has one trailing `0xff` byte beyond the
header-declared data range. These boundaries apply to the two published
members. Their placement and the shipped bootloader's treatment of trailing
bytes still require independent evidence.

## GPL dump lengths do not identify a rescue body

The outer GPL archive member `Open_Source_packages/mtd-utils-20080508.tar.gz`
is 378,738 bytes, SHA-256
`4b227e9beb69c45bb1c8105687dffffef08095ebe91a0b253906f02f845b725e`.
Member `mtd-utils-20080508/nanddump.c` has SHA-256
`65a1fea3b4eec1966a942ab8a2e9d2befa4ef55ea22b6478644846f9900fed46`.
Lines257-272 set a physical end address from the requested length and iterate
within it. Lines283-285 omit bad pages without extending that end address;
lines334-335 skip OOB output when requested. Thus this source's length option
does not guarantee that many retained output bytes. A requested 10 MiB window
cannot establish a 10 MiB file or the size of an inner rescue component.

This is static GPL-source evidence, not an independently reproduced final
`nanddump` binary. No utility was run and no flash data was read. The fixed
reader offset below, this source behavior and a normal update archive still do
not assign the rescue body's components or qualify recovery.

## Rescue readers are not one format

The final `chk_image` is 9,923 bytes, SHA-256
`c8ef7fb5c21d9f51844f3a35e7ddd80d1873b204e805a865c5fc761b0804f600`.
Static ARM code and file-backed ELF literals distinguish these paths:

- Normal rootfs reconstruction removes its 2 KiB logical mtd3 header and
  verifies the payload XOR.
- If `/image.cfs` exists, the main routine follows that earlier branch before
  the register test described below. Otherwise it reads the word at
  `0xf1010108` and tests bit 28 (`0x10000000`): `0x91b4–0x91c0`, reader
  `0x9084–0x9114`. A set bit selects the mtd4 helper at `0x8eb0` through
  `0x9268–0x9278`. This is a **Linux userspace branch**, not an observed
  U-Boot rescue selector. `mvGppRegs.h`, line 106, calls offset `0x10108`
  the bank-zero blink-enable register; its use as a boot signal and its
  writer/lifetime remain unqualified. It is not an ordinary button read.
- That helper requests a 10 MiB bad-block/OOB-omitting mtd4 dump, then seeks
  to `0x501000` in the temporary file: `0x8ee4`, `0x8f24–0x8f30`, literal
  `0x8fcc`. It copies 1,024-byte reads, including a final short read, to
  `/usr/local/tmp/image.cfs`. The inspected path does not check the command,
  seek or write results and has no independent copy-length counter.

`0x501000` is **5 MiB + 4 KiB**, not 5 MiB + the known 2 KiB rescue header.
Only assuming a successful, exactly 10 MiB dump and successful seek would the
remaining file length be `0x4ff000`. This is not a guaranteed output size or
an assignment of the intervening components. Do not derive a rescue extractor
or writer by combining these offsets with a guessed payload layout.

The separate `rescue_fw` logical-header reader checks identity, length and XOR.
It must not be conflated with this fixed-offset `chk_image` fallback. Neither
reader proves the actual rescue boot flow or a working unbrick procedure.

## The header merger does not construct the rescue body

The final `upload_firmware`, SHA-256
`d616668b4544835d14d2105906851201d89c5c077dce7402a2684cfcb27ca3aa`,
contains a routine labelled "Merge rescue fw" at `0xd544`. Its static flow
reads 2 KiB from the supplied pathname, closes it, updates header fields, then
reopens that pathname and requests one 2 KiB write at offset zero. It does not
retain the original file object between those opens. Read/seek/write counts
and the final write-open result are not checked in this path.

| Header range | Statically observed update |
| --- | --- |
| `0x00–0x13`, `0x1c–0x2f` | Two fixed 20-byte MAC fields, not six-byte binary addresses (`0xd7e8–0xd818`) |
| `0x30` | Normalized model/color selector; only decimal 1 becomes 1 (`0xd71c–0xd734`, `0xd844–0xd84c`) |
| `0x31` | Normalized `hidden_encryption` flag, with a separate file-existence fallback (`0xd73c–0xd758`, `0xd884–0xd894`, `0xd9f4–0xda08`) |
| `0x100–0x13f` | A 64-byte per-unit field labelled "key", populated from an `SN` token or serial fallback (`0xd65c–0xd688`, `0xd874–0xd880`, `0xd950–0xd9f0`) |

That label does **not** establish a cryptographic key, encryption algorithm or
encrypted rescue body. The routine also regenerates an identity-bearing text
file and requests its copy to persistent configuration (`0xd8a4–0xd914`). It
is neither read-only nor a body-layout generator. No relationship between
these header updates and the fallback's `0x501000` offset is demonstrated.

The host inspector leaves that per-unit slot opaque. Synthetic tests cover
its absence from JSON, formatted reports and parser errors on valid and
rejected inputs, unchanged source bytes, and identical public reports for
four different slot contents. They do not qualify real-device encoding or
prove arbitrary data cannot be placed in otherwise public fields.

## Linux board initialization preserves an existing selector

The same GPL kernel archive contains a source-level writer in
`arch/arm/mach-kirkwood/kw_family/boardEnv/mvBoardEnvLib.c`, lines106-157
(SHA-256 `68513642bf16df0a42db4266388f182a83cf037b7c3a82e533219b2236114d54`).
After its board-ID guard and GPIO/NAND setup, `mvBoardEnvInit` reads offset
`0x10108` and branches on bit28:

| Bit28 at that read | Source writes |
| --- | --- |
| Set | `0x10020000` to offset `0x10100`, then `0x10000000` to `0x10108` |
| Clear | `0x20000000` to offset `0x10108` |

Both branches preserve whether bit28 was set; they do not explain its initial
clear-to-set transition. These are whole-register writes, not masked updates:
other blink bits are not preserved. The adjacent comment names MPP26/bit26,
but the actual constants select bit28/bit29. It is not a reliable pin/LED map.

`rd88f6282-a-setup.c`, lines65-79 and101-108, calls this function from its
machine initializer before controller initialization. The supplied `.config`
selects that machine, and the Kirkwood Makefile includes the board-environment
object. `mvOs.h` routes register accesses through the virtual register base;
`kirkwood.h` and `common.c` map offset `0x10108` to physical `0xf1010108` in
the default, non-warm-reset mapping. The alternate mapping must not be ignored.

This is static GPL-source evidence, not confirmation that the final distributed
kernel executes this exact path. Identical bundled kernel-image hashes do not
independently reproduce its source/configuration. The originating setter,
intervening/later writes, stock U-Boot handoff and rescue behavior still require
separate evidence. Do not copy this initialization or write the register to
experiment with recovery. NAND stays disabled and all physical recovery gates
remain open.

## `mtd_check` is not a diagnostic command

The final helper is 14,175 bytes, SHA-256
`bd82a129fdde832b14afd4958a31f9e60ebc6cac4a011a760c6cf80bf17c61b3`.
Its main routine selects UBIFS (`0x9108–0x9110`). A missing `/etc/mtab` match
for the configuration path, or return -1 from its repair/check helper, reaches
the formatter at `0x922c` (`0x9120–0x9158`). That mount-table lookup does not
attempt a mount or verify filesystem type. The repair/check helper is not a
complete structural XML validator.

The selected formatter requests unmount, UBI detach, config-partition erase,
optional formatting, reattach, volume creation and UBIFS mount. It ignores
the external-command results and returns zero after sync without verifying
the new mount (`0x92c4–0x9354`, `0x926c–0x9274`). That return is not a
verified success receipt. These are dangerous static paths, not commands to
run. Do not reuse this helper for migration, recovery or inspection.

The final ramdisk `etc/rc.sh`, SHA-256
`9017255849a372139f0262c8671714c2b3cc4b4be599c10c59d700278e13e48f`,
calls it in the USB-controller-detection failure branch when its retry marker
is absent (lines 60–66), **not unconditionally on every normal boot**. No
direct writer of the rescue-selection register was established in the traced
helper; indirect effects of its external programs remain unexamined. The
originating selector setter and complete rescue boot selection are still unknown.

## Check an existing capture on the host

Keep the acquisition record with the exact chip geometry, physical window,
representation, acquisition tool/options, ECC mode and independently recorded
file SHA-256. For a packed stream also retain the bad-block map and which
blocks the acquisition omitted. Keep the file and capture record private.

On a Linux host use the acquisition record to supply the inputs below.
The host checker expects a complete erase-block-aligned physical window.
`raw-page-oob` includes the spare bytes for each page and retains every block.
`packed-data` contains data bytes and can omit the declared whole blocks.
Use decimal byte values and set the omitted count to zero for a raw capture.

```bash
python3 -B support/verify-ex4-nand-capture.py "$CAPTURE" \
  --representation "$CAPTURE_FORMAT" --sha256 "$CAPTURE_SHA256" \
  --chip-bytes "$CHIP_DATA_BYTES" --offset-bytes "$WINDOW_OFFSET_BYTES" \
  --window-bytes "$WINDOW_DATA_BYTES" --page-bytes "$PAGE_BYTES" \
  --oob-bytes "$OOB_BYTES" --erase-bytes "$ERASE_BLOCK_BYTES" \
  --omitted-blocks "$OMITTED_BLOCKS"
```

Exit 0 confirms the regular file's expected length and SHA-256. Exit 1
reports a file refusal and exit 2 reports invalid inputs. The checker uses the
declared format and counts. Recovery acceptance still requires the separate
ECC, layout, exact-unit identity and bootloader tests below.

For two independent raw reads of the same physical window, add
`--repeat-raw "$SECOND_CAPTURE" --repeat-raw-sha256 "$SECOND_CAPTURE_SHA256"`.
Keep the separate acquisition records and use each record's own SHA-256.
The checker verifies both regular files against their declared length and
digest, refuses a shared file inode, and compares the complete raw hashes,
including the spare bytes. A match records `repeat_raw: matched` and the
repeat digest. Two valid but different reads report `repeat-raw-disagreement`.
After checking both retained digests, the checker rereads the same files in
page order. Its `repeat_raw_differences` entry binds the two digests to counts
of matching pages, pages that differ in data, spare bytes or both, and
affected erase blocks. The report still returns exit 1. Use the independent
acquisition records to investigate the differences before selecting a backup.
Those records establish which unit and read each file came from.

To compare with an independently acquired, uncorrected packed view of the same
window, run the raw mode above with `--packed-projection "$PACKED_CAPTURE"` and
`--packed-sha256 "$PACKED_CAPTURE_SHA256"`. Add one `--skip-block-offset BYTES`
for each recorded omission in ascending order. These are absolute physical
erase-block starts, and the original raw file still retains every block.
Keep the omission list with the acquisition record.

The comparison hashes both regular files and checks whether the packed bytes
match the raw data bytes in order after removing every OOB area and the
specified whole blocks. Successful output records the packed checksum and the
SHA-256 of the omission list encoded as decimal offsets, one per line.
A packed stream produced with ECC correction can differ and needs its own
assessment. Equality establishes byte agreement for the supplied omission
list. Actual bad-block identification, ECC correctness and restoration still
need their independent evidence.

To check the omission list against two independent surveys recorded for the
same physical window, add their files and independently recorded digests to
the raw and packed projection check.

```text
--bad-block-scan "$FIRST_SCAN" --bad-block-scan-sha256 "$FIRST_SCAN_SHA256"
--repeat-bad-block-scan "$SECOND_SCAN" --repeat-bad-block-scan-sha256 "$SECOND_SCAN_SHA256"
```

Normalize each complete survey as ASCII in the following field order. The
example uses a synthetic window and one observed bad block.

```text
format=phantowd-ex4-nand-bad-block-scan-v1
chip_bytes=655360
offset_bytes=131072
window_bytes=393216
page_bytes=2048
oob_bytes=64
erase_bytes=131072
bad_block_offsets=
262144
```

Use the capture geometry, a final newline, and one sorted absolute decimal
erase-block offset per line. Leave the list empty after the header when the
complete survey records no bad blocks. Both distinct files must match their
own digests and name the same geometry and set of offsets. That set must
match the omissions supplied to the projection. The report includes both
digests and block counts and refuses changes during verification. Keep the
independent acquisition methods, unit identity and scan inputs with the
private record. The result establishes agreement of the recorded offsets.
Qualification of bad-block identification requires evidence from the
acquisition itself.

To compare raw pages with the configuration described in
[Stock Linux ECC path](#stock-linux-ecc-path), add
`--reference-ecc linux-hamming-256` to the raw capture check. This mode requires
2,048 data bytes and 64 spare bytes per page. It compares all eight 256-byte
codewords against spare offsets 40–63. Entirely `0xff` pages have a separate
count. Every retained raw page is considered, even if a separate packed view
omitted its block.

Once the input checks pass, the JSON report counts matching pages, differing
pages and all-`0xff` pages. A difference returns exit 1 with
`reference-ecc-mismatch`. The counters describe agreement with the reference
encoding. The host tool neither corrects nor rewrites the capture. A differing
page may use another encoding or have changed; the comparison alone cannot
identify the cause or establish bootloader parity. An all-`0xff` capture
supplies no programmed-page evidence.

The host parity calculation was compared with the standalone routine from
Linux 3.2.40. Its source file is byte-identical to the hash identified in the
WD GPL archive above. All 2,048 single-bit positions and 10,000 seeded data
steps matched, in the non-SmartMedia byte order.
[Linux reference routine](https://raw.githubusercontent.com/gregkh/linux/v3.2.40/drivers/mtd/nand/nand_ecc.c)

For a capture of one complete named partition, add
`--bootloader-map "$BOOTLOADER_MAP" --linux-map "$LINUX_MAP"` and
`--partition-role "$ROLE"` to the check. The independently reviewed maps
must agree for every role. The selected role's physical offset and length
must match the capture window exactly, including for a packed view.
Add `--bootloader-map-sha256` and `--linux-map-sha256` together to compare
the two files against their independently recorded digests. The JSON records
the map digests and the matched role on success. A map that changes or is
replaced during capture verification invalidates the combined result.
Keep the maps and capture evidence together. The check still relies on
the original unit identity and acquisition procedure.
[Normalized map format](INSTALLATION-DESIGN.md#compare-observed-physical-ranges-offline)

### Compare a stream with the observed packed capacity

For a complete named partition, use both reviewed maps, the second raw read
and the packed projection options shown above. Add the independently measured
stream length, digest and proposed reserve.

```text
--stream-file "$STREAM" --stream-bytes "$STREAM_BYTES" --stream-sha256 "$STREAM_SHA256"
--reserve-erase-blocks "$RESERVE_BLOCKS"
```

The checker verifies the exact stream bytes as a distinct regular input.
After the capture, map and projection checks succeed, the capacity report
rounds the stream length up to whole erase blocks. It subtracts that count
and the positive reserve from the number of blocks represented in the
verified packed view. A negative margin returns exit 1 with the capture
inputs still marked as verified. Retain the report, its exact stream input
and the basis for the reserve.

The calculation applies to this captured window, the supplied omission list
and a packed data stream with all of its required container bytes included.
UBI overhead, persistent state and other layout or recovery costs require
their own measurements. `recovery_qualified` remains false.

## Qualification sequence still required

| Gate | Required evidence before advancing |
| --- | --- |
| Offline layout | Reconcile rescue producers and both readers, identify the originating selector setter and precedence, assign remaining header fields; test synthetic truncated/ambiguous inputs without executing vendor code |
| Capture design | Compare independent raw data+OOB reads. Record exact chip geometry, ECC implementation and ordering, correction status, bad-block locations, scan policy, acquisition tool and options, and hashes. Preserve per-unit identity privately. |
| Independent review | Review source-derived parameters against the exact stock bootloader and a proposed Linux profile; do not infer parity from Linux readback alone |
| Dedicated EX4 drill | On sacrificial exact-model hardware only, demonstrate bootloader-readable restoration, stock rescue selection, identity preservation and interruption recovery; no important-data disks |
| Installation design | Only after those proofs select capacity/wear/state/rollback layout and signed transaction; a spare partition or valid SquashFS is insufficient |

QEMU VersatilePB does not emulate the EX4 NAND controller, bootloader ECC or
rescue selection. Parser/unit tests can reduce software uncertainty, but cannot
close these physical gates. See [board status](README.md),
[M7.6](../../../ROADMAP.md#m7-ex4-board-controller-and-thermal-qualification)
and [M10](../../../ROADMAP.md#m10-signed-installer-upgrades-and-recovery).
