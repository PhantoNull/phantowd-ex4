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

The fixed Linux journal borrows a trusted directory descriptor and holds an
exclusive lock for its lifetime. It publishes a first trial only in a pristine
directory and accepts later changes through compare-and-swap. Its codec accepts
one versioned document of at most 1 KiB. The trial binding and the original
observed boot and timestamp stay fixed, and both terminal states refuse
further transitions.

A staged entry blocks opening, loading and advancing the journal. The journal
leaves that entry's bytes untouched for review. The tests use a real short
write followed by process exit and verify that both the partial stage and the
previous record survive. A separate process-exit test reopens a completed
observation and requires new health evidence for the same boot. The
ARMv5 fixture can also fill a disposable ext4 volume and verify that freeing
space still leaves a failed stage in review.

Run that fixture with `support/test-revisionstore-media.ps1 -UpdateTrial`
using the pinned local QEMU image and workspace. The guest uses a separate
32 MiB ext4 snapshot and checks the unchanged input image on exit.

A product owner must independently qualify signed staging, boot identity,
the state medium, and any required recovery. It must reconcile an uncertain
directory sync after rename even if no stage remains. The package supplies
logical outcomes. Physical boot selection, rolling back and restarting an
interrupted installation remain under the
[installation and recovery design](../../../../board/wd/ex4/INSTALLATION-DESIGN.md).
