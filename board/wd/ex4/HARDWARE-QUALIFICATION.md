<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# WD My Cloud EX4 hardware qualification

The product target is the **WD My Cloud EX4**. The current list of
release-qualified physical board revisions is **empty**. The physical
observations below describe individual research trials. The unit in service
remains protected by [G8](../../../ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4).
The remaining physical boot, NAND and recovery work requires a second,
dedicated EX4 and the reviewed test conditions for that unit.
The [host rehearsal](HOST-REHEARSAL.md) gives the current signed release,
upgrade refusal and synthetic restore checks.

The host verifier reserves `phantowd-ex4-research` for the single
`qemu-armv5-only` revision on `nightly`. Adding a physical board revision or
changing that channel is refused before payload checks. A product release
must name the physical model and revisions qualified by this matrix.

## Identify the product and stock package

Western Digital publishes separate final My Cloud OS 3 packages for EX4 and
EX2. Both report the same release string internally. The vendor also lists
EX4100 as a separate product. [WD release announcement](https://community.wd.com/t/new-release-my-cloud-os-3-support-has-ended-firmware-2-13-108-and-04-06-00-111-4-15-2022/277042) · [WD model lifecycle](https://www.westerndigital.com/en-ca/support/software/product-life-cycle-policy)

The following observations were reproduced from WD's download server on
2026-12-01. The SHA-256 values identify the complete files tested. The five
selector bytes are listed in product, custom, model, hardware and sub order.
[WD EX4 release notes](https://support.wdc.com/download/notes/WD_My_Cloud_EX4_Release_Notes_FW_2.13.108.pdf)

| Vendor product | Package and size in bytes | SHA-256 | Outer tag and selector |
| --- | --- | --- | --- |
| My Cloud EX4 | `My_Cloud_LT4A_2.13.108.bin`, 114450460 | `db1ee3e733d2cbb945e593b99a4c3972e816d3b8d80a9bdfa908ddc774401aa0` | `Lightni`, `00 14 00 01 01` |
| My Cloud EX4 | `My_Cloud_LT4A_2.12.144.bin`, 114630596 | `e47b8c6985d15b1d91e3e0c1067191ef524092ca8d03ef9d5aee09e63e3405c7` | `Lightni`, `00 14 00 01 01` |
| My Cloud EX4 | `My_Cloud_LT4A_2.12.127.bin`, 114600248 | `a5c578b967963c12661b1b7abc5a053716a250d5f73217ccf955c5ce744428cf` | `Lightni`, `00 14 00 01 01` |
| My Cloud EX2 | `My_Cloud_KC2A_2.13.108.bin`, 105473692 | `9661f6ed198fab5861b2254d1705a01e5a142e51e30250589a57f72bbb54fabf` | `KingsCa`, `00 14 01 01 01` |

The EX4 inspector requires the observed EX4 tag and selector along with the
existing structural checks. A different selector remains unqualified. The
selector's hardware byte identifies a package field. For the dedicated unit,
record the product label, PCB revision and the observed bootloader and
controller revisions independently. The matching package hash and a valid
inspection provide offline evidence for review. Physical recovery still
requires the dedicated-unit proof below.

## Artifact and hardware scope

| Target or artifact | Current evidence | Hardware support |
| --- | --- | --- |
| Signed [`v0.1.0-research.1`](https://github.com/PhantoNull/phantowd-ex4/releases/tag/v0.1.0-research.1) | Research manifest binds commit `1cbe30932f900dc0731f2dca03e8b4d62b355db8` to model `phantowd-ex4-research`, revision `qemu-armv5-only` and channel `nightly`. The bundle includes a compile-only EX4 DTB. | Emulator and offline research scope. Installation preview is refused. |
| RC0 ARMv5 | The Versatile PB guest exercises the software runtime. See the [RC0 build and comparison workflow](../../../.github/workflows/rc0-reproducibility.yml). | Emulator scope. The guest evidence applies to the exact compared source and image. |
| EX4 Stage B3 compile-only | The [integration build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46240094187) and the [PR #337 build at `597bb595`](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46703826250) passed the resolved kernel configuration audit. The Linux 6.18.55 PR artifact also passed an offline recheck of all eight hashes, both legacy image CRCs and the appended EX4 DTB. That DTB enables both Ethernet controllers and the SoC sensor and disables NAND and SATA. | Compile-only. The image provides link and SoC temperature observations for reviewed diskless research. |
| Physical WD My Cloud EX4 | Historical diskless Stage A, B, B2 and B3 RAM observations and static board research. | The product revision roster is pending exact-board qualification. |
| Other My Cloud models | Separate hardware targets. | Outside the EX4 support scope. |

### Recheck a retained Stage B3 archive

New CI archives include `source.txt`. It records the exact checkout commit,
tree, workflow run and attempt, and the digest of the eight-path payload
inventory. It retains the compile-only scope. From the exact recorded
checkout, recheck the extracted archive and the existing B3 profile audits.

```sh
python3 -B support/verify-ex4-stage-b3-artifact.py "$STAGE_B3_ARCHIVE" \
  --verify-initramfs --verify-kernel-config --require-source "$RUN_ID" "$RUN_ATTEMPT"
sh support/container/audit-ex4-stage-b-kernel-config.sh b3 "$STAGE_B3_ARCHIVE/linux.config"
python3 -B support/container/audit-ex4-stage-b-device-tree.py b3 "$FDTGET" \
  "$STAGE_B3_ARCHIVE/kirkwood-wd-mycloud-ex4-stage-b3.dtb"
```

The package check verifies the inventory, both legacy header and payload CRCs,
the appended device tree, and the compile-only manifest. The kernel configuration
check requires the exported `linux.config` to match the copy embedded at build
time. Stage B3 keeps that copy available for offline inspection. The initramfs check
inflates the ARM kernel and matches its embedded gzip archive byte for byte
against the exported `rootfs.cpio`. It checks the stored mode, root ownership
and exact Git bytes of `init`, `etc/phantowd-release` and the MAC policy script.
For archives built before `CONFIG_IKCONFIG=y`, omit `--verify-kernel-config`
and use the kernel configuration audit on the exported file. For archives
without `source.txt`, omit `--require-source` and use the original job's
checkout log to establish the build revision.

The December 1, 2026 archive at `e7cd0629b987d8fc2e7f1463e4272b76af2fb941`
passed the package, kernel configuration, and device-tree checks. Its eight
file hashes matched the previously checked archive at `597bb595`. A later
local replay also matched its 1,793,536-byte root filesystem to the copy
embedded in its kernel and checked the three tracked overlay files.
[Stage B3 CI run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46738266630)

The December 2 archive at `c7d22ed78e8309819a7d7dbe0e0ac27362963370`
verified against its included source receipt and exact Git checkout. Its
eight payload hashes matched the December 1 archive. The offline recheck
also passed the device-tree, exported kernel configuration and embedded
initramfs audits. This build predates the embedded kernel configuration check.
[Stage B3 CI run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46891165272)

The Stage B3 archive at `62b7826c25f792dd47e357cb8c00add037528dd0`
passed all eight payload checks and matched the initramfs and configuration
embedded in its kernel. The upstream Linux extractor independently produced
the same `linux.config` bytes. Compared with `c7d22ed`, the device tree
and initramfs were byte-identical. The only resolved configuration change
was embedding the configuration with `CONFIG_IKCONFIG=y`, with the procfs
interface disabled. The archive retains compile-only status.
[Stage B3 CI run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46906518696) ·
[Linux extractor](https://github.com/gregkh/linux/blob/v6.18.55/scripts/extract-ikconfig)

The Stage B3 archive at `a7befd4` matched all eight payload hashes from
`0bb9e2f`. The source receipt, embedded initramfs and kernel configuration,
and compiled device tree passed the offline recheck. The archive remains
compile-only. [Stage B3 CI run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46932362663)

The Stage B3 archive at `ea684022c425470ae1a2daf24d717200f88f710c`
matched all eight payload hashes from `a7befd4`. Its source receipt
identified the new checkout and workflow attempt. The offline recheck
verified the two legacy image CRCs, appended device tree, embedded kernel
configuration and initramfs, and the three tracked overlay files. This is
a compile-only result for the EX4 Stage B3 profile.
[Stage B3 CI run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46943566175)

The PR build for head 9f3c1cd used merge commit
fef50b695eaedcd4d53b2a912bcbf271b8b10032. An offline check verified the exact
receipt, kernel configuration, initramfs and compiled device tree. All eight
payload hashes matched the earlier Stage B3 archive. This is compile-only
evidence for the same EX4 board profile.
[Stage B3 PR run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46952456285)

The PR build for head `72af3563c15834925e4e1f4e220efb3860390ed7` used merge
commit `936067bf9b8d78a7367b9a1f176199852a6a677b`. Both resolve to tree
`a1d1482b29d7263b0b0fb739b2e1297b528d1ad4`. An offline recheck verified the
source receipt, embedded kernel configuration and initramfs, and compiled
device tree. All eight payload hashes match the `ea68402` archive. The
artifact retains compile-only status.
[Stage B3 PR run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46961931549)

The PR build for head `040592956aea1362b53c086e3a2faa7acb536f5c` used merge
commit `263381221a81f5005f8b55b811ccf0e1b8eab0dd` and tree
`8572d372646a8003744e53cd2a3a20de0674bb94`. The offline check verified the
exact source receipt, embedded kernel configuration and initramfs, and
EX4 device-tree packaging. All eight payload hashes match run
`46961931549`. The scope is compile-only.
[Stage B3 PR run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46979878655)

The PR build for head `b91b0f7` used merge commit
`1522519017f32dcbc0c5fe054738e2b0159a99b5`. The downloaded archive matched
GitHub's archive digest and its exact source receipt. Its eight payload hashes
matched run `46979878655`, and the embedded configuration, initramfs and
EX4 device-tree packaging passed the offline recheck. The scope is compile-only.
[Stage B3 PR run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46992297120)

## Physical capability matrix

| Capability | Evidence available | Acceptance evidence still needed |
| --- | --- | --- |
| Machine identity, RAM boot and serial | [Board baseline and Stage A](README.md#stage-a-compile-only-safety-target) record one diskless RAM boot, serial marker and controlled halt. | Identify the exact board revision, SoC, usable RAM map and bootloader on the dedicated unit. Record exact-image repeated boot, restart and stop outcomes. |
| Both Ethernet ports | [Stage B2](README.md#stage-b2-dual-ethernet-link-observation-research-target) and [Stage B3](README.md#stage-b3-combined-network-and-sensor-observation) provide bounded link observations. On the 6.18.53 B3 trial eth0 received its factory MAC and eth1 kept its placeholder. The redacted device-tree comparison is verified with synthetic inputs. | Demonstrate both factory identities, per-port and simultaneous link and traffic behavior, link loss and reconnection, and recoverable network changes. |
| SATA bays, USB and storage identity | [Legacy hardware reconstruction](LEGACY-HARDWARE-COMPATIBILITY.md#storage-identity-and-mount-selection) and generic ARMv5 storage tests inform the design. | Bind all advertised ports and bays to the discovered devices. Exercise absent, swapped and replaced media, hotplug if advertised, and storage loss with disposable disks. |
| RAID, filesystems, and WD migration | [Storage compatibility](../../../STORAGE-COMPATIBILITY.md) tracks static vendor evidence and generic offline observations by layout. | Attribute the exact WD layouts to the tested revisions and show independent restore, permissions, disruption recovery and data integrity for each supported combination. |
| Persistent management state and NAS services | [Software capability evidence](../../../ROADMAP.md#current-baseline) includes isolated ARMv5 state and service checks. | Confirm eligible state placement and durability on the EX4, storage-backed SMB/NFS/iSCSI behavior, and recovery from service and power interruption. |
| Sensor, fan, tachometer and thermal protection | [Stage B3](README.md#stage-b3-combined-network-and-sensor-observation) recorded five readings from the SoC thermal zone. The [legacy map](LEGACY-HARDWARE-COMPATIBILITY.md#mcu-display-and-fan-semantics) records static controller observations. | Complete the [cooling qualification](THERMAL-QUALIFICATION.md) with independent temperature and fan speed measurements. Establish safe startup and protection when readings go stale, the controller or fan fails, or the system overheats. Verify the safe shutdown outcome. |
| Display, LEDs, buttons, RTC, watchdog and power | [Legacy comparison](LEGACY-HARDWARE-COMPATIBILITY.md#functional-comparison) and [M7](../../../ROADMAP.md#m7-ex4-board-controller-and-thermal-qualification) provide partial protocol and configuration evidence. | Confirm the behavior, failure modes and recovery of each advertised peripheral on the exact revision. Confirm that alarms take priority and that shutdown completes. |
| NAND, boot selection and rescue | [NAND research](NAND-RECOVERY-RESEARCH.md) identifies stock source paths and gaps. Research targets leave NAND disabled. | Verify geometry, ECC/OOB, bad-block handling and the bootloader’s behavior. Demonstrate independent rescue and interrupted recovery on the dedicated unit under G8. |
| Signed installation, upgrade and rollback | [Installation design](INSTALLATION-DESIGN.md) records candidate layouts and trust, state and recovery decisions. The host verifier checks signed research metadata and artifacts. | Demonstrate the selected installation and rollback paths, power-interruption outcomes, and preservation of device identity and user data. Bind the result to the exact signed image and published instructions. |
| Performance and mixed load | [M11](../../../ROADMAP.md#m11-performance-security-and-public-release) specifies measurement and release acceptance. | Measure memory, startup, concurrent client throughput, responsiveness, disk health and temperature under the workloads claimed for release. |

The Stage B3 build tests the patched Kirkwood driver with synthetic register
values. This verifies signed millidegree conversion for all register codes
and rejection when the validity bit is clear. The observation script accepts
negative readings. Sensor accuracy, calibration and fan behavior require a
dedicated physical trial.

## First release evidence snapshot

On 2026-12-13, the RC0 research candidate at `f94747f0` passed two hosted
builds and a separate rebuild with only loopback networking. The rebuild
matched the kernel, device tree, ext2 and native SquashFS images byte for byte.
Both root filesystems booted in ARMv5 QEMU. The build configuration, package
graph, SBOM and 407-entry source and license inventory matched. The hosted
replay authenticated 42 archives and verified 32 guest reports.
[Source export and hosted comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49135936242)

The host staged all 14 payloads using the research signature. The paired test
signatures for `f94747f0` and fallback `a93e774c` passed verification. All
eight rollback cases passed in QEMU, and a separate replay of the retained
logs produced the same receipt. The installer check authorized zero writes.
The separate Stage B3 build at `18aeaa44` is compile-only. Physical boot, NAND,
cooling and recovery remain pending on a second dedicated EX4 under G8.
[Fallback source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49085470037) ·
[Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49140715248) ·
[Physical recovery worksheet](INSTALLATION-DESIGN.md#physical-recovery-evidence-worksheet)

On 2026-12-13, all five post-merge workflows passed for `99a790be`, the
integration commit for PR #372. The RC0 replay verified 38 archives, 32
guest reports and both SBOMs. Its ten compared files and seven native XZ
fields match the tested merge. The separate independent builds matched all
eleven files. The ARMv5 baseline verified degraded writes, recovery of the
reinserted RAID1 member and the original filesystem UUID. The EX4 archive
remains Stage B3 compile-only. [RC0](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49106535289) ·
[Independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49106535266) ·
[ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49106535258) ·
[Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49106535334) ·
[Host toolkit](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49106535254)

The separately signed research candidate was built from `fe037e5a`. Its
source-inclusive replay verified 42 archives, 32 guest reports, both SBOMs
and 407 source and license inventory entries. The host verified both
test signatures and staged all 14 payloads from each of `fe037e5a` and
fallback `a93e774c`. The pair passed all eight native-image rollback
scenarios in ARMv5 QEMU. Installation remained refused throughout. Physical
acceptance on a second dedicated EX4 remains open under G8.
[Candidate source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49095890491) ·
[Fallback source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49085470037) ·
[Host rollback rehearsal](HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images) ·
[Physical recovery worksheet](INSTALLATION-DESIGN.md#physical-recovery-evidence-worksheet)

On `f94747f0`, the managed ARMv5 guest reconnected an open file and retained
its current position in the Samba `file-position` test after a TCP disconnect.
It refused the durable reopen in all four cases with an exclusive byte-range
lock, covering both durable-open versions and the oplock and lease paths.
[RC0 image build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/49127607032)

In a separate standalone QEMU test with the same packaged Samba 4.25.3,
the four lock cases were repeated three times on each of two disposable
ext4 shares. All twelve failed with POSIX lock mapping enabled and all
twelve passed with it disabled. The position check passed twice in three
rounds with mapping enabled and failed in all three with mapping disabled.
The local comparison result has SHA-256
`73feda964323644a2ead2035378f2fdff7b45c966ceb7c134a46fcc25562e774`.

RC0 retains POSIX lock mapping for coordination between SMB, NFS and local
processes. Transparent recovery of locked files after a network interruption,
recovery after a server restart and behavior on physical EX4 storage still
require qualification. [Samba share settings](https://www.samba.org/samba/docs/4.25/man-html/smb.conf.5.html)

The first snapshot was recorded on 2026-12-02. Both independent
builds of PR #337 used checkout `c7d22ed78e8309819a7d7dbe0e0ac27362963370`,
tree `62156875b3350ed123645a9d2068425b4ac401f3`. All 12 compared paths
matched and a local reconstruction produced the hosted receipt's SHA-256
`02548cac07020718e60a7c4bc7cb84a0e03bcb0b7e18f1a9e04f81fbd95ac591`.
The local recheck bound the mixed load, network trial, post-reboot update
trial and cooling startup hold records from both lanes to that receipt. The
host checks, generic ARMv5 boot and Stage B3 compile-only build also passed
for that checkout.
[Independent RC0 builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46891165866) ·
[Host checks](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46891165460) ·
[Generic ARMv5 boot](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46891165439) ·
[Stage B3 compile](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46891165272)

Subsequent checks retain their own build and harness revisions. Match the
source tree, workflow attempt and artifact digests before reusing a result.

A local ARMv5 QEMU replay used the lane-two images from `6ccfa97b`. The
unmodified XZ image booted read-only and reached login with management waiting
for admitted state. Three further read-only boots reused a disposable state
disk, authenticated over HTTPS, recovered the staged administrator change and
verified TLS certificate rotation. The ext2, XZ, kernel and device-tree hashes
matched before and after the replay. [Integrated RC0 lane two](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615179/job/150400713830)

A separate local QEMU replay booted `5c6ffa42`, then `6ccfa97b`, then
`5c6ffa42` again from verified native SquashFS images. The candidate guest
was stopped after authenticating the replacement TLS certificate and
syncing the state disk. The previous image mounted the same ext4 state
and authenticated HTTPS with the replacement certificate. The independent
log check rejected a stale certificate, a different state disk and a
missing interruption record. This replay covers the raw QEMU images.
[Candidate build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615179) · [Fallback source build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889969147)

| Checkpoint | Scope of the verified evidence |
| --- | --- |
| RC0 promotion for PR #365 | Tested checkout `8f2b9de4` and integrated commit `8bcd80e5` have the same tree and ordered parents. The replay verified 38 archives, 32 guest reports and both packaged SBOMs. The independently compiled management binary matched both filesystems and the authenticated guest measurement from each lane. Both lanes verified stopped Samba journal review, masked local password reset, explicit re-enable and access to the original file. The generic baseline also passed the degraded RAID1 rebuild. [RC0 build and comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48950187953) · [Generic ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48950188263) |
| RC0 Samba time limits for PR #365 | The first clean-build attempt reproduced the same kernel, device tree and ext2 bytes in both lanes. The first lane stopped at the initial Samba census and the second stopped during the root logoff. In ARMv5 QEMU, the throttled census reported the expected counts of one and zero without a confirmed control reply. A four-second census budget, including up to 2.5 seconds for the control probe, confirmed the same counts and process. With a six-second root logoff budget, a separate throttled replay sent the command once and timed out during the second confirming census. With a twelve-second budget, both confirming censuses finished after 8.84 seconds, and the complete local replay passed. A separate uninstrumented guest reached the five-minute fixture deadline after entering stopped account recovery. The guest and parent harness budgets now include time for this final boot and drain. A separate scoped-load run reached the 24-second deadline during managed disable. The revised 36-second operation limit includes the journal and original-daemon handoff, with longer deadlines for the wire, HTTP reply, and dashboard. These are QEMU observations. [First clean-build attempt](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48940398918/attempts/1) |
| EX4 Stage B3 on PR #365 | The offline ARMv5 build replay bound the archive to prospective merge `8f2b9de4` and verified the image wrapper, embedded kernel configuration, initramfs and compiled EX4 device tree. Its payload inventory matched the Stage B3 evidence from PR #364 and integrated `6ccfa97b`. The archive records `compile-only`, `flashable=no` and `hardware_validated=no`. [Stage B3 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48950188024) |
| Integrated RC0 build at `8bcd80e5` | The replay checked 38 hosted archives, 32 guest reports and both packaged SBOMs. The two clean build lanes matched all ten compared payloads and seven native XZ fields from the tested PR #365 merge. Kernel, DTB, ext2 and SquashFS/XZ also matched the independent loopback-only rebuild of the same tree. [Integrated RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48959346868) |
| Integrated EX4 Stage B3 at `8bcd80e5` | The replay verified the archive digest, exact source receipt, legacy image CRCs, appended EX4 device tree, initramfs and embedded kernel configuration. All eight payload hashes matched the tested PR #365 archive. The wrapper measured 3,587,452 bytes. The archive records `compile-only`, `flashable=no` and `hardware_validated=no`. [Integrated Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48959346858) |
| Integrated ARMv5 baseline at `8bcd80e5` | The replay verified all four archives, five guest logs and the packaged API’s Go SBOM. The ARMv5 image and EX4 research device-tree inventories matched the tested PR #365 result. The disposable RAID1 guest verified the degraded write, re-add and checkpoint readback with the original filesystem UUID. [Integrated ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48959346836) |
| Firefox dashboard verification on PR #365 | The local host API from checkout `8f2b9de4` served the embedded dashboard over verified loopback HTTPS. Firefox verified keyboard operation at 390, 768 and 1280 pixels, cross-tab sign-out and authenticated recovery after the test certificate changed. Synthetic Samba replies exercised the inactive-service display, keyboard cancellation with zero requests, a single CSRF-protected submission held for 34.5 seconds, and focus and reload guidance after a revision conflict. The UI forwarded both revisions as exact decimal strings. The receipt SHA-256 is `a75ca353d53a2b6d3b84303e89bb4acefd79acefd2af150b79639d7d04453ad9`. [PR #365](https://github.com/PhantoNull/phantowd-ex4/pull/365) |
| RC0 promotion for PR #364 | The tested checkout `0d9091ce` and the integrated commit `0c1197fa` have the same tree and ordered parents. The replay verified 38 RC0 archives, 32 guest reports, the two packaged SBOMs and the independently rebuilt management executable. Both lanes retained separate Samba and mixed-service tests. The Samba test closed the selected account’s sessions and preserved the other account’s original session. In the mixed-service test, the original NFS mount and iSCSI socket stayed active. The client synced a new NFS file and wrote, flushed and read both LUNs. The server independently checked the original backing files before a verified drain. The generic QEMU and Stage B3 compile-only archives also passed independent checks. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48933186220) · [Generic ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48933186238) · [Stage B3 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48933186224) · [Matching post-merge Stage B3 archive](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48940327618) |
| RC0 promotion for PR #363 | Prospective merge `9e46b3dc` and integrated commit `639a06ac` have the same tree and ordered parents. The replay verified 36 RC0 archives, 30 guest reports, the two packaged SBOMs and the independently rebuilt API. The second generic ARMv5 attempt checked four archives and five guest logs for the same tree. In the first attempt, informational AMBA deferred-probe messages appeared inside the strict dynamic-loader transcript. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48922323151) · [Baseline attempt 1](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48922323106/attempts/1) · [Baseline attempt 2](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48922323106/attempts/2) |
| Integrated ARMv5 baseline at `639a06ac` | The replay verified four archives, five guest logs, the packaged API's Go SBOM and the disposable degraded RAID1 rebuild. The generic QEMU and research EX4 device-tree inventories match the qualified PR #363 attempt. [Exact develop baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48932768064) |
| RC0 promotion for PR #360 | The tested merge `525ecc31` and integrated `6ccfa97b` have the same tree and ordered parents. Both clean RC0 builds reproduced ext2 and native SquashFS/XZ. The local replay verified 36 build archives, 30 guest reports, both packaged SBOMs and two archives with authenticated management session logs. The independently built Go 1.26.12 executable matched both packaged images and the measurements from both guests. Four generic QEMU archives cover the ARMv5 boot, RAID1 rebuild and research device tree. The Stage B3 archive passed its compile-only checks. [PR RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48892708042) · [Generic QEMU baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48892707981) · [Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48892708195) |
| Integrated RC0 lane two at `6ccfa97b` | The single-lane replay verified 18 archives and the inventories of 15 guest reports. All ten build payloads and seven XZ packing and image fields matched the tested PR #360 result. The replay checked all 1,146 filesystem paths, the read-only boot, the persisted HTTPS identity, the mixed-service guest logs and the packaged SBOM and license inventory. Both image formats and the authenticated guest supplied the independently built management executable hash. [Integrated RC0 lane two](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615179/job/150400713830) |
| Integrated RC0 comparison and corresponding source at `6ccfa97b` | Both clean lanes passed the hosted image comparison. The push build and the separate source-inclusive build matched all ten compared image and build payloads and seven stable XZ fields from the tested PR #360 result. The source replay verified 40 hosted archives, 30 guest reports, both packaged SBOMs and all 14 native bundle payloads. [Integrated RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615179) · [Integrated source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785) |
| Test-signed native rollback at `6ccfa97b` | All eight ARMv5 QEMU scenarios passed with the `5c6ffa42` fallback, covering trial boot, TLS and administrator recovery, SMB/NFS/iSCSI, and pending and partial TLS publication. The offline replay reproduced the campaign receipt and independently verified both detached test signatures. [Signed native rehearsal method](HOST-REHEARSAL.md#review-the-signed-native-xz-campaign) · [Candidate source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785) |
| Integrated generic ARMv5 baseline at `6ccfa97b` | The replay verified all four hosted archives and five guest logs. The generic QEMU and research EX4 DTB inventories matched the tested PR #360 outputs. The API extracted from ext2 matched its exported executable and Go SBOM. The disposable guest degraded the original RAID1, checkpointed a write and rebuilt the original member with tagged SCSI commands disabled. It verified the stored data and retained filesystem UUID after rebuild. [Integrated ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615113) |
| Integrated independent ARMv5 builds at `6ccfa97b` | Both hosted build archives identify the promoted checkout. The offline replay verified both archives and reproduced the byte-for-byte match over all 11 allowlisted paths. The QEMU and research EX4 DTB inventory hashes also match the integrated generic baseline. [Independent ARMv5 builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615047) |
| Integrated EX4 Stage B3 at `6ccfa97b` | The exact-commit build matched all eight payload hashes from the PR #360 archive. The offline replay verified the source receipt, archive digest, legacy image CRCs, appended EX4 device tree, embedded kernel configuration and initramfs. The manifest retains `compile-only`, `flashable=no` and `hardware_validated=no`. [Integrated Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615123) |
| RC0 promotion for PR #359 | Both independent ARMv5 builds and the comparison passed at `3973f072`. The offline replay verified 36 hosted archives, 30 guest reports and both packaged SBOMs. A cold ARMv5 build reproduced the management executable in ext2 and native SquashFS and matched the measurement from both authenticated guests. The integrated `5c6ffa42` commit has the tested tree and ordered parents. Its exact-commit build matched all ten compared RC0 build payloads and seven stable XZ comparison fields. The generic QEMU and research DTB inventories also matched, as did the eight Stage B3 compile-only payloads. [PR build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48876967911) · [Integrated RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889964959) · [Integrated QEMU baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889965003) · [Integrated EX4 Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889964925) |
| Independent builds and corresponding source at `5c6ffa42` | A local replay verified both hosted generic ARMv5 archives and reproduced the byte-for-byte comparison across all eleven paths. A separate RC0 source-inclusive build matched the same RC0 payloads as the integrated build. Its local replay checked 40 hosted archives, 30 guest reports, both packaged SBOMs and the 14-file native research bundle, including the corresponding source archive. [Independent generic builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889965066) · [RC0 source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889969147) |
| RC0 promotion for PR #354 | Both clean ARMv5 lanes matched the ext2 and native SquashFS/XZ outputs. The independent replay pinned 34 hosted archives and 28 guest reports to prospective merge `e35d07e7` and verified both packaged SBOMs and legal inventories. All 11 image and build payloads match the corresponding-source build at `6eaa6b2c` byte for byte. Its source archive and signatures retain their original scope. The promoted `b357990e` commit has the checked merge's tree and parents. [RC0 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48449206018) · [Promoted commit](https://github.com/PhantoNull/phantowd-ex4/commit/b357990e1014c3da1379c4ccb84d344ad763d2d7) |
| Independent ARMv5 builds at the updated PR #354 head `b6785097` | Both clean builds used the same tree as prospective merge `e35d07e7`. The offline replay verified both hosted archives and reproduced the byte-for-byte match over all 11 allowlisted paths. The verified QEMU and compile-only EX4 device-tree inventories match the prospective merge baseline. [Independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48449528724) |
| Generic ARMv5 baseline at prospective PR #354 merge `e35d07e7` | The replay pinned four hosted archives to the exact checkout, verified five guest logs and matched the API extracted from ext2 to the exported executable and its Go SBOM. The smoke guest verified RAID1 rebuild with tagged SCSI commands disabled. The compile-only EX4 device-tree inventory matches the verified PR #355 baseline. [ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48449205841) |
| Test-signed native rollback for `6eaa6b2c` with fallback `2d1d34f5` | All eight ARMv5 QEMU scenarios passed. They covered trial boot and management interruption, NFS, SMB, iSCSI, administrator password recovery, and both TLS publication interruptions. Staging verified 14 candidate and 12 fallback payloads. An independent replay after cleanup reproduced the campaign receipt with SHA-256 `2436c469c324ad9ed0f6a530c528db70dd0e8a380bafed457fc0fae3eef4622e`. OpenSSL verified both detached test signatures and refused a signature from the other manifest. [Signed native rehearsal method](HOST-REHEARSAL.md#review-the-signed-native-xz-campaign) |
| Corresponding source and test-signed native export for PR #354 | The replay used exact source commit `6eaa6b2c`, verified 38 hosted archives, 28 guest reports, both packaged SBOMs and 404 collected legal files. It checked the source archive SHA-256 `22957e13fe39918579d2dc7f3bf544fd651f4da73b511c45d463b36afe5f973c`. The ten base payloads and native SquashFS matched the independent comparison at the original PR checkout `f859f870`. Test signing and host staging verified all 14 native candidate payloads for the ARMv5 rehearsal. [Source export and clean builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48436883102) · [Original PR comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48434885369) |
| Generic ARMv5 baseline before and after PR #355 promotion | The prospective merge `b3034c61` and promoted `d6144f9f` have the same tree and parents. Each offline replay verified four hosted archives and five guest logs. Both builds matched the full QEMU payload inventory, the extracted API and SBOM, and the compile-only EX4 research device-tree inventory. Both smoke guests verified RAID1 rebuild with tagged SCSI commands disabled. [PR baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48441408255) · [Exact develop baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48449001291) |
| RC0 comparison at prospective PR #354 merge `f859f870` | Both clean ARMv5 lanes matched the ext2 and native SquashFS/XZ outputs. The independent replay verified 34 hosted archives, 28 guest reports and both lanes' packaged SBOM and legal evidence. The NAS restore fixture validates that extraction from the verified backup returns the same saved policy bytes after revision confirmation. The compared checkout still has pre-merge status. [RC0 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48434885369) |
| RC0 comparison and fallback on exact `develop` commit `2d1d34f5` | Both clean ARMv5 builds and the hosted comparison passed. The local replay verified 34 hosted archives, 28 ext2 guest reports, the native SquashFS/XZ comparison, and both lanes' packaged SBOM and legal evidence. The verified source and hashes identify the fallback used for the next QEMU rehearsal. [RC0 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48433848545) |
| ARMv5 baseline and Stage B3 on exact `develop` commit `2d1d34f5` | The baseline replay verified four hosted archives and five guest logs. The API extracted from ext2 matched the exported executable, and its two Go modules and dependency graph matched the CycloneDX SBOM. The EX4 device-tree inventory matched the baseline at `473cf596`. The Stage B3 replay checked the embedded kernel configuration, initramfs and EX4 device tree. All eight payload hashes matched the previously verified `0280e1db` build. Stage B3 remains compile-only. [ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48433848551) · [Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48433848627) |
| RC0 promotion for PR #352 | The replay pinned 34 hosted archives and 28 guest reports at `f6776397` and verified both packaged SBOMs and legal inventories. The generic ARMv5 baseline replay verified four archives. Stage B3 matched all eight payload hashes from the exact `d2381510` build and retains compile-only scope. The promoted `473cf596` commit has the checked merge's tree and parents. [RC0 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47367736733) · [ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47367736672) · [Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47367736906) |
| Corresponding source for PR #351 | Run `47366144574` built PR head `46cd5133` with the same tree as promoted `d2381510`. The offline replay verified 38 archives, 28 guest reports, both packaged SBOMs, 404 tracked legal files, and the 14-payload native research export. The verified source archive SHA-256 is `2ddde716d6455adfd579a03f297f6063bb8634c1dcd7db80b6c6f73c98ecb36f`. [Source export and clean builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47366144574) |
| RC0 comparison and promotion for PR #351 | The replay at `0280e1db` pinned 34 hosted archives and 28 ext2 guest reports and verified the native SquashFS comparison and both packaged SBOMs and legal inventories. Both lanes verified the stopped IPv4 and NAS reviews, refusal before staging with no free inodes, and recovery after two full-media saves. The kernel, device tree and SBOM match PR #350. The promoted `develop` commit `d2381510` has the same tree and parents as the checked merge. [RC0 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47353124539) · [Promoted commit](https://github.com/PhantoNull/phantowd-ex4/commit/d238151086b4b286b67296af58838af6cbb2bbf8) |
| ARMv5 baseline on PR #351's prospective merge `0280e1db` | The replay verified all four hosted archives and five guest log digests. The API inside ext2 matches the exported executable and its Go module versions and dependency graph match the CycloneDX SBOM. The EX4 device-tree payload inventory matches `85a959d9`. [ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47353124568) |
| Test-signed ext2 recovery on PR #351's prospective merge `0280e1db` | The paired preview verified 20 payloads against the two signed manifests and tied the candidate digest to the approved bytes. ARMv5 QEMU recovered the update journal, authenticated HTTPS and NFS data using fallback `9be648d9`. [Recovery procedure](HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images) |
| ARMv5 baseline on exact `develop` commit `85a959d9` | The replay verified all four hosted archives, reproduced the build receipt and checked the five guest log digests. The QEMU and EX4 device-tree payload inventories match the verified PR #350 build at `9be648d9`. The API inside ext2 matches the exported executable and its Go module versions and dependency graph match the CycloneDX SBOM. [Exact develop baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47353072922) · [PR #350 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339166637) |
| Stage B3 on exact `develop` commit `85a959d9` | The replay pinned the hosted archive and exact source tree, verified the compiled device tree, embedded kernel configuration and initramfs, and matched all eight payload hashes to the PR #350 build. The PR #351 build at `0280e1db` independently matches the same inventory. Scope is compile-only. [Exact develop build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47353072866) · [PR #350 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339166627) · [PR #351 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47353124613) |
| Dashboard on PR #351's prospective merge `0280e1db` | The DOM suite and local Chromium HTTPS fixture passed against the embedded dashboard and native API. Checks cover sign-in, keyboard focus and the accessibility tree, three viewport widths, sanitized download, offline recovery and session retirement across tabs. The volume and policy responses are controlled browser fixtures. [Browser fixture](../../../support/test-dashboard-browser.mjs) · [PR #351](https://github.com/PhantoNull/phantowd-ex4/pull/351) |
| RC0 fallback on exact `develop` commit `aec31d0f` | The replay verified 34 hosted archives, 28 guest reports, the native SquashFS comparison and both packaged SBOMs and legal inventories. The ten image payloads match the test-signed `a7da3e3a` fallback byte for byte. Scope covers ARMv5 QEMU. [Exact develop fallback](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339091249) · [Test-signed recovery](HOST-REHEARSAL.md#review-the-signed-native-xz-campaign) |
| ARMv5 baseline and Stage B3 on exact `develop` commit `aec31d0f` | The baseline replay verified four hosted archives and five guest logs. The Stage B3 replay verified the source receipt, appended EX4 device tree, embedded kernel configuration and initramfs. All eight Stage B3 payload hashes match the earlier verified build. The EX4 scope remains compile-only. [ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339091136) · [Stage B3 on develop](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47339091234) |
| RC0 comparison and promotion for PR #349 | The replay at prospective merge `a7da3e3a` checked 34 hosted archives and 28 ext2 guest reports. It reproduced the native SquashFS comparison and verified the packaged SBOM and legal evidence for both build lanes. The promoted `aec31d0f` merge has the same Git tree and parents. These are ARMv5 QEMU results. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47325443686) · [Promoted commit](https://github.com/PhantoNull/phantowd-ex4/commit/aec31d0f695303fe427eb77a695e15a38cc5b55d) |
| Stage B3 on exact `develop` commit `0726845e` | Hosted replay confirmed the exact checkout, compiled device tree, embedded kernel configuration and initramfs. The compiled payload inventory matches the verified PR #348 build. Scope is compile-only. [Stage B3 on develop](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47325326272) · [Stage B3 on PR #348](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47307326102) |
| RC0 comparison and promotion for PR #348 | At prospective merge `08cbf236`, replay verified 34 archives, 28 ext2 guest reports, the native SquashFS comparison and both packaged SBOMs and legal inventories. The promoted `0726845e` merge has the same Git tree and parents. Scope covers ARMv5 QEMU. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47307326096) · [Promoted commit](https://github.com/PhantoNull/phantowd-ex4/commit/0726845e52cd2429512f46be0826e1d8c2a9a036) |
| Stage B3 on exact `develop` commit `3b98b431` | Hosted replay confirmed the exact checkout, compiled device tree, embedded kernel configuration and initramfs. All eight compiled payload hashes match the PR #347 merge tree. This establishes compile-only evidence. [Stage B3 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47305919037) |
| ARMv5 baseline on PR #345's merge commit `6e89a9e` | The offline replay matched all four hosted archive digests and reproduced the receipt byte for byte with SHA-256 `6df9e0c5e758c675b327685c73f72bf78f25c22e539627da6d63f7bb5c78cc3d`. It verified the generic boot payload, five guest logs and the separately compiled EX4 device tree. [ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47208774521) |
| ARMv5 baseline on exact `develop` commit `bd83f7a` | The replay checked all four archives, five guest logs and the packaged API's SBOM. The generic QEMU and EX4 device-tree payload inventories match the audited PR checkout. [Exact develop baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225435128) |
| Stage B3 on PR #345's merge commit `6e89a9e` | The offline replay matched the hosted archive digest and checkout tree `762e748d8edbaeb7b5dec877d44a3d8a400beacf`. It verified the package inventory, wrapped and appended images, embedded initramfs and kernel configuration. The independent kernel configuration and compiled device-tree audits also passed. Scope is compile-only. [Stage B3 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47208774455) |
| Stage B3 on the promoted `develop` commit `bd83f7a` | The offline replay verified the hosted archive digest and its exact source record. All eight payload hashes match the PR's Stage B3 build. The embedded initramfs, kernel configuration and compiled device-tree audits passed. Scope is compile-only. [Stage B3 on develop](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225435104) |
| Stage B3 on PR #346's merge commit `bfdbf29` | The offline replay verified the exact merge tree and hosted archive digest. All eight payload hashes match both the PR head build and the promoted `bd83f7a` build. The embedded initramfs, kernel configuration and compiled device-tree checks passed. Scope is compile-only. [Stage B3 on PR #346](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47241886205) |
| Baseline and independent builds for PR #346 | The baseline archives bind to proposed merge `bfdbf29` and reproduce the hosted receipt, including five boot logs and the packaged API's verified SBOM. The two clean generic builds at PR head `d3b5f4d` matched all 11 allowlisted paths. Both payload inventories match the audited proposed merge build. [Baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47241886191) · [Independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47240504209) |
| RC0 comparison and promotion for PR #346 | Both clean ARMv5 builds and the comparison passed at proposed merge `bfdbf29`. The offline replay verified 33 archives, 24 ext2 guest reports, the native SquashFS comparison and the packaged Go SBOM and legal coverage for both builds. Both sets of payloads match the audited head. The promoted `develop` commit `88b093f` has the same Git tree and parents as the tested merge. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47241886155) · [Promoted commit](https://github.com/PhantoNull/phantowd-ex4/commit/88b093f8c8badd71790af024a6de30d27f390254) |
| Source-inclusive RC0 and test-signed recovery for PR #346 | The independent replay at `d3b5f4d` verified 37 archives, both composed build receipts, 24 ext2 guest reports, the packaged SBOMs and the retained source and legal evidence. Test signatures bound 14 candidate payloads and 10 ext2 fallback payloads from `bd83f7a`. All nine standard QEMU recovery modes passed against those approved manifests. [Candidate source and image build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47240593370) · [Fallback build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225569535) · [Rehearsal procedure](HOST-REHEARSAL.md#review-the-signed-native-xz-campaign) |
| Test-signed native SquashFS/XZ recovery on promoted `develop` | Exact `bd83f7a` and `e906d397` archives passed test-signed staging of 24 payloads and all nine ARMv5 QEMU rehearsals. The independent replay matched the signed image, source receipt, fallback and nine guest evidence inventories. [Recovery rehearsal](HOST-REHEARSAL.md#review-the-signed-native-xz-campaign) |
| Test-signed ext2 recovery on promoted `develop` | Exact `bd83f7a` and `e906d397` archives passed test-signed staging and all eight ARMv5 QEMU rehearsals. They cover the update journal, four HTTPS and TLS recovery modes, and interruptions with SMB, NFS and iSCSI clients. The independent replay matched both signatures and all eight evidence inventories. [Recovery rehearsal](HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images) |
| Exact `develop` RC0 replay on `bd83f7a` | Both clean ARMv5 builds passed. Offline replay verified 29 archive digests, reproduced the ext2 and native SquashFS/XZ receipts, and verified 20 ext2 guest reports, both packaged SBOMs and both license inventories. Both image sets match the audited PR payloads. Scope covers QEMU. [Exact develop comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47225435396) |
| Independent RC0 replay for PR #345, promoted as `bd83f7a` | Two independent builds at PR checkout `6e89a9e` matched the promoted tree. Offline verification checked 29 archives, reproduced both image comparisons, and checked 20 ext2 reports, both packaged SBOMs and license inventories, the native guest logs and both Samba credential rotation pairs. The separate phased generic build on the exact PR head matched all 11 outputs. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47208774571) · [Generic comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47208876850) |
| Independent RC0 replay on `develop` at `a9b4071` | Both clean ARMv5 builds matched byte for byte. The offline replay checked all 27 hosted archive digests, reproduced the image and native XZ comparisons, and verified 18 ext2 guest reports. It also checked both packaged API SBOMs and collected license inventories. Stage B3 passed its separate compile and packaging audit at the same commit, including the embedded initramfs and kernel configuration. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47148479375) · [Stage B3 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47148479198) |
| Independent RC0 replay for PR #344 at `01091c4` | Both clean builds used tree `688c898830622f10f3270a3fac2803146b82a124`. A local replay checked all 29 hosted archive SHA-256 digests, matched both clean builds and the native XZ comparison, and verified both SBOMs, both license inventories and 20 ext2 guest reports. The reports include complete offline state recovery. The reproduced comparison receipt has SHA-256 `1270fd763107d904310b98fdc4107512ac096187f6328bc1fde019eb47da29e9`. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47152435072) |
| Signed native recovery for the tree promoted at `e906d39` | The candidate from the PR #344 archive and the previous `a9b4071` ext2 fallback passed the nine ARMv5 QEMU rehearsals. Staging verified all 24 test-signed payloads, and offline replay checked both manifests and recovery inventories. Physical boot and recovery still require the dedicated EX4. [Signed recovery campaign](HOST-REHEARSAL.md#review-the-signed-native-xz-campaign) |
| Independent RC0 replay at `ce786e6` | Both clean builds matched byte for byte. The replay checked 18 ext2 guest reports, the native XZ filesystem, the two packaged API SBOMs and both collected license inventories. Both guests retained authenticated HTTPS and the previous IPv4 policy when startup found interrupted publication. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47120013359) · [Local replay procedure](../../../support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build) |
| Native SquashFS/XZ build at `bd793fe` | Both clean ARMv5 lanes produced the same 19,070,976-byte native root. The local replay compared its contents with the companion ext2 image and checked all fourteen ext2 guest reports and the retained XZ boot, management and mixed-service logs. Both packaged APIs matched their Go SBOM records. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47037145621) · [Local replay procedure](../../../support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build) |
| Source-inclusive SquashFS/XZ replay at `7dc6c1a` | Both independent ARMv5 builds produced the same 19,075,072-byte native root. The local replay verified both SBOMs, all fourteen ext2 guest reports, the XZ filesystem, the source bundle and its hosted receipts. The QEMU network trial retained the previous IPv4 policy after interruption in both lanes. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47042750656) · [Local replay procedure](../../../support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build) |
| Console provisioning at `6fc9885` | Both independent ARMv5 lanes restored terminal echo after provisioning, resumed interrupted state, and preserved the original administrator during authenticated HTTPS recovery. The local replay matched fourteen guest records to the official comparison and both packaged APIs to their SBOMs. It also compared 1,137 filesystem paths in the native SquashFS/XZ root and reproduced the native release receipt. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47050695917) |
| Full data volume in mixed ARMv5 QEMU | The verified ext2 and native SquashFS/XZ boot sets from `7dc6c1a` each ran the current mixed fixture. At ext4 data volume exhaustion, NFS returned `ENOSPC`, SMB and NFS read the first-round files, and authenticated HTTPS and the verified LUN blocks were retained. All three original sessions wrote after space was reclaimed. [Mixed-load procedure](../../../support/REPRODUCIBILITY.md#keep-the-mixed-load-measurements) |
| Signed native recovery at `bd793fe` and `ad8c2db` | The campaign checked both test-signed boot sets across the update journal, two TLS rehearsals, the three SMB/NFS/iSCSI interruptions and the administrator password interruption. It independently rechecked all seven log inventories, the signed manifests and the fallback's retained state, administrator access and writes. The receipt covers the exact ARMv5 QEMU pair. [Native recovery campaign](HOST-REHEARSAL.md#review-the-signed-native-xz-campaign) |
| Independent RC0 build for PR head `72af356` | Both lanes used merge commit `936067bf9b8d78a7367b9a1f176199852a6a677b`, tree `a1d1482b29d7263b0b0fb739b2e1297b528d1ad4`. A local recheck matched all 12 compared paths and both lanes’ seven guest records. Both packaged APIs matched their Go SBOM records. The reproduced receipt matched the hosted bytes with SHA-256 `f79bef19757e22bd13e1a6dcb7cf84d26dc813ebcabb529187279fa7bc7e1522`. [RC0 run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46961931595) |
| Signed source and image replay at `ea68402` and `e69be8a` | Independent comparisons and source checks provide the two 12-file research bundles. The host preview verified both signatures with a disposable key and reread 2,138,507,859 staged bytes. In ARMv5 QEMU, the archived fallback replayed the ext4 journal after interruption and accepted the original administrator with the replacement TLS certificate. [Build and source evidence](../../../support/REPRODUCIBILITY.md#check-the-retained-source-bundle-with-the-build-receipt) · [Recovery rehearsal](HOST-REHEARSAL.md#rehearse-management-access-after-a-return-to-the-previous-image) |
| Journal and diagnostic rehearsals at `66a2938` and `f9ce1c3` | A disposable ARMv5 QEMU test reset the candidate before its boot observation and confirmed the expected fallback from a distinct kernel boot. A separate ARMv5 userspace overlay of the normal API and init script confirmed that authenticated HTTPS reported the missing observation and preserved the on-disk journal. These tests cover the logical journal and its read-only management path. [Trial scope](../../../src/phantowd-api/internal/updatetrial/README.md#reproduce-the-tests) · [Management path](../../../ROADMAP.md#m10-signed-installer-upgrades-and-recovery) |

| Milestone | Evidence available | Evidence needed for the first release |
| --- | --- | --- |
| M0 Engineering baseline | Host, Stage B3 and independent builds passed at `5eb1374`. The [ARMv5 rerun](https://github.com/PhantoNull/phantowd-ex4/actions/runs/43211735264/attempts/2) passed at that same commit. The [first attempt](https://github.com/PhantoNull/phantowd-ex4/actions/runs/43211735264/attempts/1) stopped at an APT transport error while downloading the SDK packages, before firmware compilation. The earlier NFS reapply issue is [closed](https://github.com/PhantoNull/phantowd-ex4/issues/287) and the [provider-loss regression](https://github.com/PhantoNull/phantowd-ex4/pull/286) and [NFS rebind fix](https://github.com/PhantoNull/phantowd-ex4/pull/289) are merged. The [integrated ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615113) at `6ccfa97b` also passed the archive, guest and RAID1 replay. The two [independent builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615047) at the same commit matched all 11 compared paths. The exact push run at `639a06ac` matched both tested PR #363 image inventories. [Integrated RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48932768048) | Verify host, QEMU, board configuration and independent-build checks on the final candidate tree. |
| M1 Persistent state | ARMv5 QEMU retained incomplete first provisioning across interruption and reopened HTTPS with the original administrator. Both `e025188` lanes retained the original NAS policy over authenticated HTTPS on read-only state and accepted an explicit retry when it became writable. [State procedure](../../../src/phantowd-api/README.md) · [Read-only state verification](../../../support/REPRODUCIBILITY.md#check-the-state-recovery-records) | Select and verify persistent state placement and interruption behavior on the EX4. |
| M2 Identities | The signed rehearsal preserved Samba accounts and ownership across image rollback. Both PR #365 lanes verified live disable and closure of the selected account’s sessions while an unrelated account kept its original session. The withdrawn-grant console preserved the passdb during review, reset a disabled account and required explicit re-enable. The client refused the old password and read the original file with the replacement. [Rollback procedure](HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images) · [RC0 build and comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48950187953) | Verify permissions, revocation and legacy ownership on the supported hardware and client configurations. |
| M3 Storage lifecycle | The generic ARMv5 guest tested disposable GPT/MD media. Both clean PR #358 lanes exercised storage-loss quarantine for SMB, NFS and iSCSI. The prospective merge and integrated `2d7393a3` have the same tree and ordered parents. [Generic storage test](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46703826086) · [RC0 storage tests](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48474283674) | Qualify all advertised bays, replacement and reappearance rules, and the ownership of persistent mounts. |
| M4 SMB and NFS | Both PR #364 lanes preserved the original NFS mount while withdrawing access from the selected Samba account. A separate Samba test preserved the unrelated account’s session. The NFS client synced another write before the verified drain. Separate interrupted archive runs retained SMB accounts and files and NFS policy, ACLs and files. [RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48933186220) · [Host rehearsal](HOST-REHEARSAL.md) | Repeat service and failure tests with dedicated EX4 storage and the supported client configurations. Qualify lock recovery after reconnect alongside mixed SMB and NFS locking. |
| M5 Web management | RC0 authenticates over HTTPS after reboot, preserves TLS and the administrator, and provides a reviewed policy restore. A separate offline PR #358 build reproduced the ARMv5 management executable packaged in ext2 and native SquashFS. Both hosted guests reported the same executable through authenticated diagnostics. [API and dashboard](../../../src/phantowd-api/README.md) · [Packaged executable verification](../../../support/REPRODUCIBILITY.md#rebuild-the-packaged-rc0-management-executable) · [RC0 builds](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48474283674) | Qualify first-use trust, reset and recovery, the operator workflows and accessibility on the release configuration. |
| M6 Networking and system services | Both `e025188` ARMv5 lanes retained the previous IPv4 policy and refused to replay interrupted confirmation across two boots. A local replay matched both network records to the same hosted comparison receipt. Stage B3 links were observed in diskless research. [Network trial verification](../../../support/REPRODUCIBILITY.md#check-the-rc0-network-trial-across-two-boots) · [Board evidence](README.md#stage-b3-combined-network-and-sensor-observation) | Verify both factory port identities, sustained and interrupted traffic, recoverable configuration changes and time behavior. |
| M7 Board and cooling | Stage B3 passed compile and packaging checks. Both `c7d22ed` QEMU lanes withheld storage and data services at startup when cooling evidence was unavailable. A local ARMv5 pair also verifies a runtime loss with SMB, NFS and iSCSI active. The original ingress remains closed after the model observation returns, HTTPS stays available, and the saved data remains readable from its backing storage. The SoC sensor has historical diskless observations. | Qualify the exact board and controller, cooling and shutdown behavior, NAND and an independent restore route. [Cooling procedure](THERMAL-QUALIFICATION.md) |
| M8 RAID, health and migration | At the prospective `e35d07e7` merge, the host restore rehearsal verified a generated share against its independently pinned manifest, including remapped identities, ACLs and hard links. The ext4 LUN checks verified UUID, filesystem consistency and allocated extents. A separate clean native API build and replay produced identical results. The five Python verifier files also match the earlier Linux guest rehearsal of backup disk separation. [Restore validation](../../../STORAGE-COMPATIBILITY.md#backup-and-restore-qualification) | Verify exact WD layouts, permissions, actual array behavior and restoration on disposable EX4 media. |
| M9 iSCSI | The signed archive fallback preserved CHAP and the last confirmed blocks on both LUNs, then flushed a third pattern. Both PR #364 lanes retained the original iSCSI socket and verified writes, flushes and reads on both LUNs while SMB access changed. [iSCSI rehearsal](HOST-REHEARSAL.md#rehearse-iscsi-across-a-return-to-the-previous-image) · [RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48933186220) | Qualify supported devices and backing storage, session teardown, persistent identity and migration. |
| M10 Installation and recovery | The test-signed `6ccfa97b` candidate and `5c6ffa42` fallback passed eight native SquashFS/XZ rollback scenarios in ARMv5 QEMU. Staging verified all 14 payloads per image. The final replay reproduced the campaign receipt and verified both detached signatures against the approved manifests. [Recovery rehearsal](HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images) · [Candidate source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785) · [Fallback source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48889969147) The two-executable Samba replay verified the previous startup refusal and candidate HTTPS continuity with a shared unresolved journal. After explicit recovery, the previous executable resumed authenticated HTTPS and SMB against the retained state. [Samba fallback observation](HOST-REHEARSAL.md#check-an-unresolved-samba-journal-across-image-versions) | Demonstrate independent stock rescue on a dedicated EX4. Review the installation layout, then demonstrate interrupted installation, upgrade and rollback on the same board revision with the intended images. [Physical recovery worksheet](INSTALLATION-DESIGN.md#physical-recovery-evidence-worksheet) |
| M11 Release | Both clean lanes for PR #365 reproduced ext2 and native SquashFS/XZ. The replay verified both SBOMs and matched each packaged management executable to an independently compiled binary. The separate source-inclusive replay at `6ccfa97b` checked 40 hosted archives, 30 guest reports and the corresponding-source digest. [RC0 build and comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48950187953) · [Source export at 6ccfa97b](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785) | Set measured EX4 budgets, complete the release dependency and distribution review, and verify the corresponding source and final release bundle for the candidate after physical qualification. |

A separate ARMv5 system guest exercised 21 identity and policy tests from
`6ccfa97b` on the verified Linux 6.18.66 kernel from `5c6ffa42`. The guest
used synthetic local identity files and disposable ext4 storage with
networking disabled. It retained review after interrupted group or user
provisioning. The NAS policy preview preserved the current state and exact
iSCSI capacity. Saving required an explicit operation. Reopening retained the
independent confirmation. These results cover account and policy state
for M1, M2 and M8. Migration of files and LUNs on supported EX4 media is still
part of bench qualification.

Both independent build lanes ran the simultaneous SMB, NFS and iSCSI
fixture on `6ccfa97b`. The push build and the source export produced
byte-identical images. The replay reconstructed each measurement from
both guest logs and matched it to the verified image checksums.
[Integrated RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615179) · [Source export](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903619785)

| Observation | Push one | Push two | Source export one | Source export two |
| --- | ---: | ---: | ---: | ---: |
| Normal init hook | 41.84 s | 27.19 s | 36.93 s | 41.12 s |
| Two-round transfer window | 2.569 s | 1.487 s | 2.229 s | 2.394 s |
| Slower authenticated system request | 38.15 ms | 17.53 ms | 53.25 ms | 16.00 ms |
| Available memory during the pressured round | 88,956,928 bytes | 90,390,528 bytes | 89,608,192 bytes | 89,972,736 bytes |
| Available memory recovered after the allocation was released | 103.13 MiB | 103.14 MiB | 103.14 MiB | 103.14 MiB |
| OOM kills in the server and client guests | 0 and 0 | 0 and 0 | 0 and 0 | 0 and 0 |

The compared native SquashFS/XZ root filesystem is 19,374,080 bytes. The
earlier `2d7393a3` sample measured 20.32 to 21.04 seconds for the init hook.
The four `6ccfa97b` samples show the timing variation with the same image
on different hosted QEMU jobs. [Earlier RC0 build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48484033536) · [Measurement replay](../../../support/REPRODUCIBILITY.md#keep-the-mixed-load-measurements)
Define EX4 throughput, latency, memory and temperature budgets from the
dedicated-unit campaign [described below](#measure-performance-on-the-dedicated-ex4).
Qualify independent physical recovery before testing
persistent installation. Record the approved image, board revision and recovery
procedure together before advertising support.

## Measure performance on the dedicated EX4

Run this campaign after the [G8 hardware gate](../../../ROADMAP.md#g8-qualifying-m10-while-preserving-the-only-ex4),
independent physical recovery, and baseline storage and cooling checks for the
intended board and firmware. Use disposable disks and an isolated client
network. Complete the matrix for every release configuration claimed, including
the advertised disk population, filesystem, RAID mode, and port topology.
Baseline characterization supplies the measurements for the budgets. Freeze
those budgets with the test definitions before running release acceptance.

Record the signed manifest and image digests, board, fan and controller
revisions, storage layout, client versions and configuration, link speed and
topology, and ambient temperature before the run. Keep transport versions,
concurrency, transfer sizes, cache conditions and initial free space fixed
between repetitions. Use a seed to generate disposable data and record its
SHA-256 inventory before testing. Give SMB and NFS separate test directories
and iSCSI its own dedicated LUN. Size the sustained dataset beyond reported
NAS RAM while leaving room for the declared workload and storage reserve.
Use a separate disposable test volume for the full-volume case.

| Trial | Procedure and evidence |
| --- | --- |
| Cold boot, warm restart and idle | Record three cold boots and three clean restarts for the same configuration. Time power or restart, link, authenticated HTTPS, eligible storage, and the first verified operation for each claimed service. After each eligible boot, record ten minutes of idle CPU, memory, process and cooling samples. |
| Individual services | Run sequential reads and writes and small-file or small-block operations for each service. Record each workload's mix, operation size, outstanding requests, client count, successfully committed bytes and errors. Repeat on each claimed port. |
| Mixed sustained load | Use one independent client for each SMB, NFS and iSCSI workload, plus an authenticated management client. Start with one active stream per data client, then repeat at the concurrency the release claims. Run at least two hours after warm-up for each claimed topology. If using both ports, record the client-to-port placement and counters for both ports. Record the start and end of normal health sampling and compare its timing with I/O and HTTPS observations. |
| Storage pressure and recovery | Fill the disposable share filesystem under measured load. Check the expected out-of-space response and data already committed on SMB, NFS and the LUN. Reclaim space, verify fresh writes, then flush and reread the expected contents. Record every unexpected client error or reconnect. |
| Resource headroom and final restart | Raise client concurrency within the reviewed test envelope while tracking memory, CPU and open files. Record any limit, OOM, I/O failure or missed sampling interval. Stop the workload through the normal drain path, restart, and verify authenticated management, all committed file and LUN hashes, identity and permissions. |

Use monotonic elapsed time for durations and align each client and instrument
timeline to the beginning and end of the run. Sample host resource and link
counters every five seconds. Sample authenticated system management every five
seconds on a separate client and retain response status with monotonic latency.
Sample temperatures and fan RPM at the intervals approved in the
[cooling profile](THERMAL-QUALIFICATION.md#exercise-and-review). Record gaps,
actual sampling intervals and alignment uncertainty. Record per-stream
successful bytes, elapsed time, and operation latencies. Report p50, p95 and
p99 with their sample counts and timeouts separately. Keep the per-run raw
observations behind each summary.

For acceptance, record numeric limits and the supporting baseline measurements
for boot readiness, committed transfer rate, management latency, memory, open
files and CPU. Include sampling work and observed peaks when reserving headroom.
Record the image, maximum state allocation, and log retention against the
reviewed storage budget. Use the approved cooling limits and stop conditions
throughout. Data or identity mismatch, unexpected service loss, an OOM, or
failure to drain and restart fails the affected trial. Record an interrupted
run or a missing measurement as incomplete. Keep repeated results individually
and require every claimed configuration to meet all its approved limits.

## Record a qualification result

For each physical trial, retain the exact model and board revision, the relevant
bootloader and controller revisions, and a private reference to the tested unit.
Record the date, test plan, source commit and tree, the tested artifact's SHA-256,
the firmware and storage layout, and the applicable procedure revision. Include
the expected and observed outcomes of fault and restart cases and the evidence
for data and identity preservation. Record missing,
failed and interrupted cases as such. Use redacted evidence references in this
public matrix and keep unit identifiers and raw captures private.

Update support only for the revision, configuration and capabilities covered by
those records. Release metadata and installation, upgrade and rollback
instructions must identify that same qualified combination. For installation,
upgrade and rollback, use the
[dedicated EX4 recovery acceptance cases](INSTALLATION-DESIGN.md#dedicated-ex4-recovery-acceptance)
when recording pass, failure or incomplete evidence for each physical drill.
