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
  --require-source "$RUN_ID" "$RUN_ATTEMPT"
sh support/container/audit-ex4-stage-b-kernel-config.sh b3 "$STAGE_B3_ARCHIVE/linux.config"
python3 -B support/container/audit-ex4-stage-b-device-tree.py b3 "$FDTGET" \
  "$STAGE_B3_ARCHIVE/kirkwood-wd-mycloud-ex4-stage-b3.dtb"
```

The package check verifies the inventory, both legacy header and payload CRCs,
the appended device tree, and the compile-only manifest. For an older archive
without `source.txt`, run the package check without `--require-source` and use
the original job's checkout log to establish the build revision.

The December 1, 2026 archive at `e7cd0629b987d8fc2e7f1463e4272b76af2fb941`
passed the package, kernel configuration, and device-tree checks. Its eight
file hashes matched the previously checked archive at `597bb595`.
[Stage B3 CI run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46738266630)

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

This audit records the evidence available on 2026-12-01. The software review
covers work through `313b509`. The two clean PR builds compared
`597bb595`. The independently verified source export came from `7c8dc8d`.
Use the recorded commit and artifact hashes when reusing any result.

| Milestone | Evidence available | Evidence needed for the first release |
| --- | --- | --- |
| M0 Engineering baseline | Host, Stage B3 and independent builds passed at `5eb1374`. The [ARMv5 rerun](https://github.com/PhantoNull/phantowd-ex4/actions/runs/43211735264/attempts/2) passed at that same commit. The [first attempt](https://github.com/PhantoNull/phantowd-ex4/actions/runs/43211735264/attempts/1) stopped at an APT transport error while downloading the SDK packages, before firmware compilation. The earlier NFS reapply issue is [closed](https://github.com/PhantoNull/phantowd-ex4/issues/287) and the [provider-loss regression](https://github.com/PhantoNull/phantowd-ex4/pull/286) and [NFS rebind fix](https://github.com/PhantoNull/phantowd-ex4/pull/289) are merged. | Verify host, QEMU, board configuration and independent-build checks on the final candidate tree. |
| M1 Persistent state | ARMv5 QEMU at `313b509` retained incomplete first provisioning across guest interruption, admitted separately confirmed initial state and reopened HTTPS with the original administrator. [State procedure](../../../src/phantowd-api/README.md) | Select and verify persistent state placement and interruption behavior on the EX4. |
| M2 Identities | The signed archive rehearsal preserved the Samba account database and ownership across image rollback. [Rollback procedure](HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images) | Complete operator-facing identity management and verify permissions, revocation and legacy ownership on the supported configuration. |
| M3 Storage lifecycle | The [baseline guest](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46703826086) tested disposable GPT/MD media. RC0 rehearsals retain mounted-volume identity and stop services on storage loss. | Qualify all advertised bays, replacement and reappearance rules, and the ownership of persistent mounts. |
| M4 SMB and NFS | Both [clean RC0 lanes](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46703826034) tested concurrent authenticated sharing and controlled drain. Separate interrupted archive runs retained SMB accounts and files and NFS policy, ACLs and files. [Host rehearsal](HOST-REHEARSAL.md) | Repeat service and failure tests with dedicated EX4 storage and the supported client configurations. |
| M5 Web management | RC0 authenticates over HTTPS after reboot, preserves TLS and the administrator, and provides a reviewed policy restore. [API and dashboard](../../../src/phantowd-api/README.md) | Qualify first-use trust, reset and recovery, the operator workflows and accessibility on the release configuration. |
| M6 Networking and system services | RC0 exposes authenticated kernel observations and exercises isolated network rules in QEMU. Stage B3 links were observed in diskless research. [Board evidence](README.md#stage-b3-combined-network-and-sensor-observation) | Verify both factory port identities, sustained and interrupted traffic, recoverable configuration changes and time behavior. |
| M7 Board and cooling | [Stage B3](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46703826250) passed compile and packaging checks. The SoC sensor has historical diskless observations, and timing and protection decisions pass synthetic tests. | Qualify the exact board and controller, cooling and shutdown behavior, NAND and an independent restore route. [Cooling procedure](THERMAL-QUALIFICATION.md) |
| M8 RAID, health and migration | The synthetic restore rehearsal compares a generated share and an ext4 LUN, including ACLs, hard links and allocated extents. The offline comparison reports the kinds of difference without exposing filenames or attribute values. [Restore validation](../../../STORAGE-COMPATIBILITY.md#backup-and-restore-qualification) | Verify exact WD layouts, permissions, actual array behavior and restoration on disposable EX4 media. |
| M9 iSCSI | After an interrupted QEMU boot, the signed archive fallback preserved CHAP and the last confirmed blocks on both LUNs and flushed a third pattern. [iSCSI rehearsal](HOST-REHEARSAL.md#rehearse-iscsi-across-a-return-to-the-previous-image) | Qualify supported devices and backing storage, session teardown, persistent identity and migration. |
| M10 Installation and recovery | The host rehearsal verified signatures and all 12 payloads of a research bundle. The installation preview for that research bundle withheld write authority. Both clean PR lanes also verify the post-reboot update-trial audit. [Installation design](INSTALLATION-DESIGN.md) | Select an install layout with a proven independent rescue route on the dedicated EX4, then demonstrate interrupted installation, upgrade and rollback on that same board revision and image. |
| M11 Release | The [full source-export run](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46698480870) independently compared images and SBOM records, verified the source bundle, and produced the research receipt used by the signing rehearsal. | Set measured EX4 budgets, complete dependency and source distribution review, and reproduce the product procedures with the exact release assets. |

Both PR `597bb595` lanes used the same compared images. They recorded the
following bounded samples for the simultaneous SMB, NFS and iSCSI fixture.

| Observation | Lane one | Lane two |
| --- | ---: | ---: |
| Normal init hook | 29.23 s | 19.84 s |
| Two-round transfer window | 573.17 ms | 517.75 ms |
| Slower authenticated system request | 59.82 ms | 26.67 ms |
| Lowest available memory among the three samples | 206266368 bytes | 206430208 bytes |

The sample reports can be [reconstructed from both guest logs](../../../support/REPRODUCIBILITY.md#keep-the-mixed-load-measurements).
Define EX4 throughput, latency, memory and temperature budgets from the
dedicated-unit campaign. Qualify independent physical recovery before testing
persistent installation. Record the approved image, board revision and recovery
procedure together before advertising support.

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
instructions must identify that same qualified combination.
