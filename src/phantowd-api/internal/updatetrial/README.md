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

Each required check carries its own boot identity and monotonic elapsed time.
The journal accepts a check observed at or after the original boot observation,
at or before the kernel time read for confirmation, and within the owner's
freshness bound. A check from a different boot or outside that interval keeps
confirmation pending. A fresh failure still puts the trial in review when
another check is pending. A trusted observation of another running boot also
puts the trial in review.

The fixed Linux journal borrows a trusted directory descriptor and holds an
exclusive lock for its lifetime. It publishes a first trial only in a pristine
directory. `ObserveBoot` and `ConfirmHealth` read the running kernel boot ID
and elapsed boot time before attempting a compare-and-swap update. The owner
supplies the independently verified trial and image identities and collects
readiness in the same boot clock domain. The journal computes the transition
from the retained revision. A different boot puts an observed trial in review
even if the supplied health belongs to the original boot. Missing clock
evidence leaves the record unchanged and still permits `MarkInterrupted`.

`NewPendingWithHealthDeadline` records a positive, owner-selected deadline in
schema 2. It is measured from the candidate kernel boot using Linux
`CLOCK_BOOTTIME`. The journal admits both the first boot observation and the
health confirmation only while elapsed boot time is below that deadline.
An observation at the deadline or later records `health-deadline-expired` and
retains the candidate and fallback digests and observed candidate boot. The
owner can ask the journal to evaluate the deadline even when health checks are
absent. A different boot ID still records `boot-mismatch`. The deadline and
binding stay fixed on reopen and through terminal review. The schema 1 reader
path preserves existing records and leaves their deadline unspecified.

The codec accepts one versioned document of at most 1 KiB. Qualify the deadline
on the dedicated EX4 before supplying it to the constructor. An independent
boot path must handle a candidate that never reaches the journal or cannot
publish a terminal record.

A stage, publication intent or unfamiliar directory entry blocks opening,
loading and advancing the journal. The unfamiliar entry and current record
remain available for review. The journal syncs `trial.intent` and the directory
before renaming the new record. It syncs the directory again before removing
the intent.
If interrupted after rename, a retained intent requires review even when
`trial.pending` is absent. If only the final removal sync failed, reopening
finds either the already durable record or an intent that still requires
review. Retain the record and any markers for the recovery owner.

## Inspect evidence before recovery

With the journal writer stopped, run the Linux management binary as the
owner of the private trial directory and pass that directory on descriptor 3.
Set `TRIAL_JOURNAL_DIR` to the dedicated journal directory for the reviewed
trial. An offline rehearsal can use a private copy of the directory.

```bash
phantowd-api --review-update-trial 3<"$TRIAL_JOURNAL_DIR"
```

Exit 0 means that the command produced one JSON diagnostic. The `state` is
`empty-directory`, `current-record`, `pending-evidence`, `publication-intent`,
`invalid-record` or `unrecognized-entries`. A known publication intent takes
precedence over a pending file. A current record includes its revision, phase
and applicable review reason. Retained markers, invalid or unfamiliar data,
and records already in `review-required` set `review_required` to true.
The report omits paths, boot IDs and image digests. An active writer or an
unsafe directory produces a nonzero exit without a report.

The command holds the same directory lock as a journal writer during the
observation, inspects staged files by metadata and preserves the journal for
the recovery owner. Use the report with the separate boot and recovery evidence
for the exact trial. [Installation design](../../../../board/wd/ex4/INSTALLATION-DESIGN.md)

On the machine whose boot you want to inspect, add `--compare-current-boot`.

```bash
phantowd-api --review-update-trial --compare-current-boot 3<"$TRIAL_JOURNAL_DIR"
```

The optional `running_boot_relation` reports `same-boot`, `different-boot`,
`not-recorded` or `unavailable`. A retained `boot-observed` trial needs
review when this check finds a different kernel boot or cannot read a usable
boot identifier. The report preserves the stored phase and reason. A matching
ID establishes the boot relation. An observed schema 2 trial also reports
`health_deadline_status` as `open`, `expired` or `unavailable`. Expired or
unavailable deadline evidence requests review while preserving the recorded
phase. The command cannot confirm a trial or change its journal. For an offline
copy on another machine, use the default review without the comparison.

## Reproduce the tests

Tests verify a real short write, process exit and a SIGKILL at the shared
store's post-rename boundary. The disposable ARMv5 ext4 fixture verifies
refusal with only a retained intent or with unfamiliar evidence next to a
current record, diagnostic classifications without
metadata changes, review evidence after space is restored and fresh health
after reopening a successfully published observation. It also lets a schema 2
deadline elapse while the journal is closed, then verifies on the same guest
boot that diagnostics request review and fresh ready health records terminal
deadline expiry. The test re-reads the terminal reason from the ext4 journal.

Run that fixture with `support/test-revisionstore-media.ps1 -UpdateTrial`
using the pinned local QEMU image and workspace. The guest uses a separate
32 MiB ext4 snapshot for the single-boot cases. The runner also opens a
second disposable ext4 disk and records the first boot with its deadline. A
storage check from another boot leaves that record pending for confirmation. The runner then
kills the first QEMU process while the disk is mounted. The next guest reuses
that disk and submits ready health from the original boot. The journal sees
the distinct kernel boot ID and retains the original image digests, boot ID
and observation timestamp in terminal review.
The runner verifies that the original input image remains unchanged.

A product owner must independently qualify signed staging, boot identity,
the state medium, and recovery of a retained intent. Physical boot selection,
rollback and recovery from loss of power remain part of the dedicated EX4
campaign. [Installation and recovery design](../../../../board/wd/ex4/INSTALLATION-DESIGN.md)
