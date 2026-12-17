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
| Review required | Preserve the reason, image digests and candidate boot after interruption, mismatch, deadline expiry or failed health. The candidate can no longer be confirmed. |
| Fallback confirmed | Terminal evidence for the exact approved fallback, a distinct running boot and fresh fallback health. Preserve the candidate review in the same record. |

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

Before making a saved first observation or confirmation visible, the journal
checks the running boot again. Confirmation also checks readiness again. If
the deadline expires during synchronization, the journal records deadline
review. A changed boot records boot mismatch. Evidence that is unavailable,
has moved backward in the boot clock, or has become stale records interruption.
The final review retains the trial binding and any established candidate
observation. Schema 4 also permits confirmation of the approved fallback after
review without a recorded candidate boot. If saving the review fails, the
durable intent keeps the journal in review.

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

## Confirm a running fallback

After qualified recovery has independently selected and started the approved
fallback, the journal owner can call `ConfirmFallback`. Supply the current
revision, trial ID, independently verified fallback digest and fresh management,
storage, identity and cooling checks from the running fallback. The kernel
boot ID must differ from the recorded candidate boot. The checks use the
fallback's elapsed clock and the same freshness rules. The journal checks
them again after syncing the replacement and before retiring its intent.
If the evidence expires, the clock fails or the boot changes during
publication, the retained intent keeps the attempted confirmation in review.

An owner can use `ConfirmFallbackWithReceipt` to durably retain the exact
approved replacement outside the journal. The callback receives the proposed
record before publication and runs under the journal's lifetime lock. It must
return only after the external receipt is durable. A completed callback records
approval. The journal also checks kernel boot and readiness after retaining
the receipt, before updating the journal. Keep the independent receipt when
the procedure needs to reconcile a late refusal. Fresh evidence from that
fallback boot can complete the publication through reconciliation.

If the writer stopped before renaming the stage, hold the state-root lock,
close the journal and use `RetainUnpublishedFallback` with the independently
retained approval and trial binding. The operation matches the exact previous
candidate review, then saves the stage and any intent under unused
attempt-specific names in a private directory on the same filesystem. A repeat
can finish retention if interrupted. The original review remains at its
existing revision. To confirm the fallback, start a new attempt with fresh
kernel and health observations.
The [stopped RC0 console](../../README.md#rc0-fallback-stage-retention) can retain an
unpublished attempt using the independently pinned approval file.

If the writer exits after the replacement reached its final name, close the
journal before calling `ReconcilePublishedFallback`. Supply the separately
retained approval, the independently verified trial binding and running
fallback image, and all four health observations from the original fallback
boot. Their timestamps must be at or after the approved confirmation and
within the freshness bound. Recovery compares and syncs the exact published
bytes, then rechecks the kernel boot and readiness under the journal lock
before retiring the intent. A pending stage, altered bytes, another kernel
boot or expired readiness leaves the evidence for review. The stored
confirmation keeps its original timestamp and revision. The dedicated EX4
still needs an independently qualified recovery route and a place to retain
the approval receipt.

After the original fallback boot has gone away, the owner can instead use
`RestoreUnconfirmedFallbackReview` to abandon the attempted confirmation.
It restores the exact candidate review derived from the independent approval
while the intent still fences the attempted revision. The approval preserves
the attempted bytes separately. If restoring the review was itself interrupted,
the next call can retain the incomplete stage. Up to four retained stages are
allowed per approval, with each slot preserved. The next confirmation uses a
fresh boot observation and health check.

The ARMv5 reboot rehearsal terminates separate writers before and after
rename. It verifies retention of the unpublished stage,
restoration of the named attempt and a new confirmation after each repair.

For a schema 2 trial, confirmation requires a recorded candidate boot in
review. It writes schema 3 with the original candidate review, fallback boot ID
and elapsed confirmation time. The reviewer keeps an earlier or incomplete
record available for the physical recovery path. An older reader reports schema
3 as `invalid-record` and preserves the bytes. A product recovery image must
carry a reader that understands the records its updater can produce.

Use the journal's `BeginFromRunningBoot` when preparing a trial that must record
recovery even if the candidate never reaches the journal. This creates a
schema 4 record by reading the current kernel boot identity before returning
the durable pending record. The preparation boot cannot be recorded as the
candidate. The original boot identity, image digests and deadline persist
through review and confirmation.

If the candidate never reports its boot, the recovery owner can call
`MarkUnobservedAfterDeadline`. It checks that a kernel boot distinct from
the preparation boot has reached the deadline, then records an interruption
without recording a candidate boot. The preparation boot's uptime never
expires this trial. The owner can still record a separately observed
interruption with `MarkInterrupted`. For fallback confirmation, supply the
same independently verified fallback digest and fresh readiness checks.
Confirmation requires a new live boot distinct from
the preparation boot and any recorded candidate boot. The record retains the
original interruption reason and the absence of a candidate observation.
The same schema supports normal candidate observation and health confirmation.
The journal reads earlier schemas and keeps their original rules. A recovery
image for schema 4 needs a reader that understands that format.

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
A stable schema 4 record also reports `candidate_boot_observation` as
`observed` or `not-recorded`. The latter is historical evidence. Pending
trials still await confirmation, and a fallback confirmed on the current boot
keeps its confirmation status. A trial in interruption review with no
candidate observation produces the supervisor status
`candidate_boot_unrecorded`.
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
`not-recorded` or `unavailable`. A stable schema 4 record also reports
`preparation_boot_relation` as `same-boot`, `different-boot` or `unavailable`.
This compares the running kernel with the boot that prepared the trial.
Determining which image started after preparation still requires independent
image evidence. A retained observation, candidate health
confirmation or fallback confirmation needs review when this check finds a
different kernel boot or cannot read a usable boot identifier. The report
preserves the stored phase and reason as historical evidence. A matching ID
establishes the boot relation. An observed trial with a deadline also reports
`health_deadline_status` as `open`, `expired` or `unavailable`. This also
applies to a pending schema 4 trial on a later boot with no candidate
observation. Expired or unavailable deadline evidence requests review
while preserving the recorded phase. An expired first observation projects
as `candidate_boot_unrecorded` in the supervisor status.
A missed confirmation deadline after candidate observation projects as
`candidate_confirmation_expired`. A confirmed fallback from a different kernel
boot projects as `fallback_confirmation_historical`; the previous confirmation
remains in the stored phase and the current boot still requires review.
A `fallback-confirmed` result compares the running boot with the
recorded fallback and retains the candidate's review reason. The command
cannot confirm a trial or change its journal. For an offline copy on another
machine, use the default review without the comparison.

On RC0, a root operator can review the published management volume from the
console with `/etc/init.d/S51phantowd-management update-trial`. The command
holds the boot lifecycle lock, checks the published mount and inode, and opens
the fixed `update-trial` directory. This mode always compares the running
kernel boot. An unavailable grant or journal returns an error. The supervisor
may be stopped during this review.

To supply the independently verified pair for this mode, run the underlying
check through the same init script. For a paired RC0 QEMU rehearsal, take
the candidate and fallback digests from the verified host preview.

```bash
/etc/init.d/S51phantowd-management update-trial "$CANDIDATE_SHA256" "$FALLBACK_SHA256"
```

To check the retained record against the exact image identifiers from a
separately verified update plan, supply both SHA-256 values used to create
the trial. For a paired RC0 QEMU rehearsal, use
`rc0_trial_images.candidate_sha256` and `rc0_trial_images.fallback_sha256`
from the [verified host preview](../../../../board/wd/ex4/HOST-REHEARSAL.md#rehearse-a-candidate-and-its-signed-fallback-together).

```bash
phantowd-api --review-update-trial \
  --expected-trial-candidate "$CANDIDATE_SHA256" \
  --expected-trial-fallback "$FALLBACK_SHA256" 3<"$TRIAL_JOURNAL_DIR"
```

The report includes `expected_image_binding` only when both values are
supplied. `matched` confirms both roles in a stable record. `mismatched`
requests review and preserves the stored phase and reason. `unavailable`
means the check had no stable current record to compare and requests review
even when the directory is empty. The report keeps both digests private.
This comparison can run together with
`--compare-current-boot` and grants no installation or recovery authority.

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
storage check from another boot leaves the trial pending. The runner kills
the first guest while ext4 is mounted. The next guest refuses the old health
and retains the original review. With fresh checks and the exact synthetic
fallback digest it confirms the running fallback. Reopening for diagnostics
shows the preserved reason and matching fallback boot. On the same fallback
boot, a separate journal starts from the original candidate review. Its writer
is killed after replacing the record and before syncing the directory or
clearing the durable publication intent. Both the immediate diagnostic and
the following read-only boot refuse to use that replacement as a completed
confirmation. Both roles use fixture image identifiers with real QEMU kernel
boot IDs. The runner verifies that the original input image remains unchanged.

### Rehearse a switch between archived RC0 builds

Verify the candidate and fallback archives separately against their retained
full comparison receipts. Use the `rc0-armv5` subdirectory of each archive
as an input. Run the fixture on Linux with the pinned Go and e2fsprogs tools in
the Buildroot output directory, QEMU on `PATH`, and a private executable tmpfs.
Use absolute paths and allow enough temporary space for two expanded roots,
the cross-build cache and the disposable ext4 journal disk.
[Verify a retained build](../../../../support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build)

```bash
TMPDIR="$FIXTURE_TMPFS" bash support/tests/test-revisionstore-media-qemu.sh \
    "$CANDIDATE_DIR" "$BUILD_OUTPUT" "$PWD" trial "$FALLBACK_DIR"
```

The fixture checks every archive checksum and requires different root filesystem
hashes. It opens the candidate copy first and the fallback copy after the reset,
selecting the kernel and DTB from the corresponding archive in each case. Each
copy carries a witness for the SHA-256 of three checksum lines for `zImage`,
`versatile-pb.dtb` and `rootfs.ext2`, in that order. The guest checks the witness
and reports the corresponding candidate or fallback identity to the journal.
Both guests use the same writable trial disk. The fixture supplies the witnesses,
health checks and boot sequence, and rechecks the original archives and the two
boot set digests when the trial finishes.

The local replay switched from the newer RC0 archive to the older one on the
same ext4 journal. Both guests reported the expected source root hash. When the
fallback root was deliberately connected for the candidate boot, the guest
refused the mismatched witness before recording the candidate observation.
[Candidate archive](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267) ·
[Fallback archive](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46648892766)

The boot set check passed with the 112 MiB archived RC0 candidate at
`82fb07c` and the 128 MiB fallback at `d386c2c`. The fixture enlarged only
its private copies for the test runner. The fallback saw the original
candidate observation on the retained ext4 disk, refused old health
evidence, and confirmed with its own boot identity and fresh fixture health.
A second run changed only the declared candidate kernel hash at reopen.
With both boot inputs and the fallback witness fixed, the check refused
the changed binding before confirmation.
[112 MiB candidate](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46675423255) ·
[128 MiB fallback](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46661510267)

The RC0 build also passes the packaged `phantowd-api` to the guest fixture.
After the second boot confirms the fallback, the ordinary command reviews
the retained journal through its inherited directory descriptor. It reports
the expected pair as matched and swapped roles as requiring review. The
fixture checks the journal bytes and metadata and confirms that the JSON
omits digests and boot IDs. A third boot of the same fallback mounts the
journal disk read-only and requires review of the prior confirmation. The
fixture checks its unchanged phase and reason, verifies that the exact image
pair still matches, and compares the entire journal disk before and after the
third boot. For an archived rehearsal, set
`PHANTOWD_UPDATE_TRIAL_REVIEW_API` to the absolute path of a verified ARMv5
`phantowd-api` binary before running the trial command above. The runner
inserts the binary into its private fixture copy.

A product owner must independently qualify signed staging, boot identity,
the state medium, and recovery of a retained intent. Physical boot selection,
rollback and recovery from loss of power remain part of the dedicated EX4
campaign. [Installation and recovery design](../../../../board/wd/ex4/INSTALLATION-DESIGN.md)
