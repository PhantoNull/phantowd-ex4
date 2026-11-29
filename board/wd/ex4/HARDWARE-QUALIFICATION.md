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

## Artifact and hardware scope

| Target or artifact | Current evidence | Hardware support |
| --- | --- | --- |
| Signed [`v0.1.0-research.1`](https://github.com/PhantoNull/phantowd-ex4/releases/tag/v0.1.0-research.1) | Research manifest binds commit `1cbe30932f900dc0731f2dca03e8b4d62b355db8` to model `phantowd-ex4-research`, revision `qemu-armv5-only` and channel `nightly`. The bundle includes a compile-only EX4 DTB. | Emulator and offline research scope. Installation preview is refused. |
| RC0 ARMv5 | The Versatile PB guest exercises the software runtime. See the [RC0 build and comparison workflow](../../../.github/workflows/rc0-reproducibility.yml). | Emulator scope. The guest evidence applies to the exact compared source and image. |
| EX4 Stage B3 compile-only | The [integration build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46240094187) passed the resolved kernel configuration audit. An offline recheck confirmed the appended EX4 DTB, legacy image checksums and all eight artifact hashes. | Compile-only. Storage and NAND are disabled. The image provides link and SoC temperature observations for reviewed diskless research. |
| Physical WD My Cloud EX4 | Historical diskless Stage A, B, B2 and B3 RAM observations and static board research. | The product revision roster is pending exact-board qualification. |
| Other My Cloud models | Separate hardware targets. | Outside the EX4 support scope. |

## Physical capability matrix

| Capability | Evidence available | Acceptance evidence still needed |
| --- | --- | --- |
| Machine identity, RAM boot and serial | [Board baseline and Stage A](README.md#stage-a-compile-only-safety-target) record one diskless RAM boot, serial marker and controlled halt. | Identify the exact board revision, SoC, usable RAM map and bootloader on the dedicated unit. Record exact-image repeated boot, restart and stop outcomes. |
| Both Ethernet ports | [Stage B2](README.md#stage-b2-dual-ethernet-link-observation-research-target) and [Stage B3](README.md#stage-b3-combined-network-and-sensor-observation) provide bounded link observations. On the 6.18.53 B3 trial eth0 received its factory MAC and eth1 kept its placeholder. | Demonstrate both factory identities, per-port and simultaneous link and traffic behavior, link loss and reconnection, and recoverable network changes. |
| SATA bays, USB and storage identity | [Legacy hardware reconstruction](LEGACY-HARDWARE-COMPATIBILITY.md#storage-identity-and-mount-selection) and generic ARMv5 storage tests inform the design. | Bind all advertised ports and bays to the discovered devices. Exercise absent, swapped and replaced media, hotplug if advertised, and storage loss with disposable disks. |
| RAID, filesystems, and WD migration | [Storage compatibility](../../../STORAGE-COMPATIBILITY.md) tracks static vendor evidence and generic offline observations by layout. | Attribute the exact WD layouts to the tested revisions and show independent restore, permissions, disruption recovery and data integrity for each supported combination. |
| Persistent management state and NAS services | [Software capability evidence](../../../ROADMAP.md#current-baseline) includes isolated ARMv5 state and service checks. | Confirm eligible state placement and durability on the EX4, storage-backed SMB/NFS/iSCSI behavior, and recovery from service and power interruption. |
| Sensor, fan, tachometer and thermal protection | [Stage B3](README.md#stage-b3-combined-network-and-sensor-observation) recorded five readings from the SoC thermal zone. The [legacy map](LEGACY-HARDWARE-COMPATIBILITY.md#mcu-display-and-fan-semantics) records static controller observations. | Measure temperature and fan speed independently. Establish safe startup and protection when readings go stale, the controller or fan fails, or the system overheats. Verify the safe shutdown outcome. |
| Display, LEDs, buttons, RTC, watchdog and power | [Legacy comparison](LEGACY-HARDWARE-COMPATIBILITY.md#functional-comparison) and [M7](../../../ROADMAP.md#m7-ex4-board-controller-and-thermal-qualification) provide partial protocol and configuration evidence. | Confirm the behavior, failure modes and recovery of each advertised peripheral on the exact revision. Confirm that alarms take priority and that shutdown completes. |
| NAND, boot selection and rescue | [NAND research](NAND-RECOVERY-RESEARCH.md) identifies stock source paths and gaps. Research targets leave NAND disabled. | Verify geometry, ECC/OOB, bad-block handling and the bootloader’s behavior. Demonstrate independent rescue and interrupted recovery on the dedicated unit under G8. |
| Signed installation, upgrade and rollback | [Installation design](INSTALLATION-DESIGN.md) records candidate layouts and trust, state and recovery decisions. The host verifier checks signed research metadata and artifacts. | Demonstrate the selected installation and rollback paths, power-interruption outcomes, and preservation of device identity and user data. Bind the result to the exact signed image and published instructions. |
| Performance and mixed load | [M11](../../../ROADMAP.md#m11-performance-security-and-public-release) specifies measurement and release acceptance. | Measure memory, startup, concurrent client throughput, responsiveness, disk health and temperature under the workloads claimed for release. |

The Stage B3 build tests the patched Kirkwood driver with synthetic register
values. This verifies signed millidegree conversion for all register codes
and rejection when the validity bit is clear. The observation script accepts
negative readings. Sensor accuracy, calibration and fan behavior require a
dedicated physical trial.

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
