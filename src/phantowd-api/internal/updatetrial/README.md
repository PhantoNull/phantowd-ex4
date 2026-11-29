<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# Logical update trial evidence

The record binds a trial ID to two different exact image digests for the
candidate and the existing fallback. The initial record assumes the caller
has independently selected and verified the staged candidate and fallback.
The package evaluates boot and health observations in memory.

| Record | Evidence to advance |
| --- | --- |
| Boot pending | A matching trial and candidate boot with an independent boot ID records boot observed. |
| Boot observed | Confirm only after current management, storage, identity and cooling checks pass for that same boot. |
| Health confirmed | Terminal local health evidence for the recorded trial. |
| Review required | Terminal review after an observed interruption, mismatch or fresh failed check. Retain both image digests and the originally observed boot when present. |

The observation clock is monotonic elapsed time within the identified boot.
Health evidence must use the same boot, date from at or after the original
boot observation and fall within the freshness bound supplied by the owner.
The trusted collector establishes that all checks completed by the current
boot observation. A pending, stale or mismatched health report leaves the
record unconfirmed. A trusted observation of another running boot puts the
record in review.

The codec accepts one versioned document of at most 1 KiB. A compare-and-swap
writer can independently validate the transition. The trial binding and the
original observed boot and timestamp stay fixed, and both terminal states
refuse further transitions. The Linux test persists the record in a disposable
directory with the existing revision store and exits a child without closing
the store. Reopening preserves the observed state and still requires new
health evidence for the same boot.

A product owner must independently qualify signed staging, boot identity,
the state medium, and any required recovery. It must preserve and review
uncertain or pending storage evidence before permitting additional commits.
The package supplies logical outcomes. Physical boot selection, rolling back,
and restarting an interrupted installation remain under the
[installation and recovery design](../../../../board/wd/ex4/INSTALLATION-DESIGN.md).
