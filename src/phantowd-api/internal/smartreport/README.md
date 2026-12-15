<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# Internal offline SMART report observation

M8.5 prerequisite only. `Parse` interprets supplied bytes and a separately
observed process exit value; it never executes `smartctl`, opens a device,
sends an ioctl or starts a self-test. No HTTP endpoint, scheduler, history,
notification, product installation or privilege expansion is added.

The explicit profiles are release smartctl **7.4 and 7.5**, JSON **1.0**, ATA
info+health fields. Version 7.4 matches the stock Buildroot recipe, and RC0
selects 7.5 after upstream archive and native-producer verification.
Version strings do not authenticate an executable or prove provenance. Other
versions and formats require separately verified profiles.

`ParseStandbyCheck` is the explicit profile for a trusted 7.5 backend using
`-n standby,3,5`. For an early ATA exit of 3, numeric `power_mode.ata_value`
of 0 or 1 yields `StandbySkipped`. A value of -1 yields `PowerCheckFailed`.
Both states carry no health assessment or ATA exit flags. Early exits without
conclusive mode evidence remain `Unavailable`. The mode name and diagnostic
text are ignored. `Parse` keeps the standard ATA bit interpretation.

The private observation retains only fixed states, assessment and exit flags;
JSON serialization is refused. Raw identity/path/model/serial/WWN, tool messages,
arguments, timestamps and vendor counters are not retained. A future public DTO
must be separate and describe collection scope, device generation and age.

## Meaning and refusals

- Exit bits 0–2 describe collection errors. Bit 1 alone cannot distinguish a
  failed open/IDENTIFY from a low-power skip. We do not call it "standby".
- Bit 3 is a reported failing SMART status; bit 4 denotes current prefail
  thresholds; bits 5–7 preserve historical threshold/error/self-test-log flags.
  Historical flags alone are not a present disk-failure verdict.
- A partial collection may still contain an explicit failing status. Preserve
  it with `Partial`; do not replace it with a reassuring blank report.
- `ReportedPass` means only the tool reported pass. It is not verified disk
  health, filesystem/RAID health, complete check coverage or data integrity.
- Process exit zero alone is not pass: upstream can return zero when SMART is
  disabled, with no health result. This remains `Disabled` / `NoAssessment`.
- Missing mandatory health fields, contradictory `passed`/bit 3, mismatched
  embedded/process exit, null/wrong-type known fields and contradictory
  support state refuse with no observation and a fixed, redacted error.
- Non-ATA protocols return `UnsupportedProtocol` without ATA flags or assessment.
  SMART-disabled and unavailable capability states remain separate. These are
  the tool's reported booleans, not independently verified hardware capability
  or enablement: ATA identify/cached-state uncertainty remains upstream. Neither
  path enables SMART nor suggests running a drive mutation.
- One UTF-8 object, at most 64 KiB / depth 12 / 8192 value+key tokens;
  strings at most 4096 bytes and keys 128 bytes. Entire ignored subtrees are
  validated and bounded. Duplicate/case-alias keys and replacement characters
  (including repaired unpaired-surrogate escapes) are refused. This deliberately
  narrow profile can reject otherwise valid large/vendor-rich JSON; no truncation
  or partial success is allowed. Unknown fields and their nulls are discarded.

## Remaining product gates

Bind reports to a trusted retained device generation, exact executable/options,
bounded subprocess/output/time and explicit observed exit. Qualify ATA transport
and a standby-preserving collection policy (autodetection itself can wake a
drive); an offline parser proves none of these. Add truthful freshness/error
states, bounded history, vendor-aware counters, self-test authorization/progress,
deduplicated notifications and UI only after those boundaries are verified.
No NAS/disks, recovery or thermal gate is bypassed.

The opt-in [CPU-only producer fixture](../../../../support/SMART-REPLAY.md)
checks real upstream native 7.4/7.5 JSON from seven invented ATA stdin responses
per release, with explicitly pinned archives and identical refusal bounds.
It compiles only the generic backend, not a Linux device collector; no
physical transport/standby compatibility is established. The separate static
7.5 generic producer and Go projection fixture now passes in an ARM926 guest
against an unchanged manifest-verified base. Complete local rebuilt-image/
package/SBOM and guest/service integration subsequently passed on `dd55481`,
including this producer against the new base. Independent clean builds and
hosted feature qualification remain separate. Neither replay lane executes
physical ATA commands.

## Primary semantics

- [smartctl 7.4 exit status and no-check behavior](https://raw.githubusercontent.com/smartmontools/smartmontools/RELEASE_7_4/smartmontools/smartctl.8.in)
- [JSON initialization and emitted exit status](https://raw.githubusercontent.com/smartmontools/smartmontools/RELEASE_7_4/smartmontools/smartctl.cpp)
- [ATA support/assessment and partial-read fallback](https://raw.githubusercontent.com/smartmontools/smartmontools/RELEASE_7_4/smartmontools/ataprint.cpp)
- [Pinned Buildroot recipe](https://raw.githubusercontent.com/buildroot/buildroot/2025.02.18/package/smartmontools/smartmontools.mk)
- [7.5 JSON profile](https://raw.githubusercontent.com/smartmontools/smartmontools/RELEASE_7_5/smartmontools/smartctl.cpp)
- [7.5 ATA assessment/support](https://raw.githubusercontent.com/smartmontools/smartmontools/RELEASE_7_5/smartmontools/ataprint.cpp)
