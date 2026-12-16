<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-FileCopyrightText: 2026 PhantoWD EX4 contributors -->

# Implementation roadmap

Reviewed: **2026-10-15**. This is the product specification and work breakdown,
not a release announcement. The [README](README.md) is the concise entry point;
component contracts remain authoritative for implemented behavior.

The separate QEMU provider boot campaign now tests init-driven provider loss,
two stable HTTPS refusals, original API lifetime and clean exit without reconnect.
Its exact-head gates remain required; product provider/state, certificate lifecycle,
service activation and physical qualification are not closed by this fixture.

The dated [code-to-roadmap comparison](IMPLEMENTATION-STATUS.md) records
implemented evidence, missing product integration, planning estimate bands and
the immediate execution sequence. Estimates are not release qualification.

NFS integration now includes a separate client in two isolated ARMv5 guests,
using the retained controller and verified read/write/fsync/teardown. Its
own-head gate does not qualify product startup, physical networking or migration.

## Product contract

Build a maintained, efficient, local-first replacement for the **WD My Cloud
EX4**, distributed through GitHub Releases. The first supported product must
provide authenticated web administration, SMB3, NFS, iSCSI, qualified storage/RAID
workflows, disk health, functional front-panel status, recoverable updates and
a documented migration path from WD 2.13.108 for explicitly supported layouts.

The target is ARMv5/Feroceon with approximately 512 MiB RAM. Select components
for this hardware, not desktop convenience. Existing data, stable ownership,
cooling and recovery take priority over feature count or visual polish.

### Non-negotiable boundaries

- No installable firmware exists yet. Build outputs and successful QEMU runs
  are not authorization to flash or use existing data disks.
- Each release binds to one exact model and supported hardware revisions.
  Other My Cloud models require separate board support and qualification.
- Never use bay number, `/dev/sdX`, a label, or a mount pathname as the sole
  persistent volume identity. UUIDs can collide and require whole-inventory checks.
- Missing/ambiguous/corrupt state is not an empty configuration. Refuse mutation
  and preserve evidence; never silently re-enroll, adopt, format or reuse IDs.
- Keep desired policy, observed state, operation outcome and validation freshness
  separate in storage, APIs and UI. Saving a policy must not claim activation.
- HTTP stays unprivileged. Privileged work uses bounded typed operations,
  independently validated authorization and fixed executable/configuration paths.
  NAS policy has opt-in API lookup/routing and a separate QEMU init-provider/HTTPS admission campaign; the dashboard can read counts and export coherent definitions. Product provider/state, certificate lifecycle and service activation wiring remain open.
- No passwords, hashes, tokens or private keys in argv, journals, API errors,
  diagnostics, repository artifacts or public logs.
- No experimental NAND/flash writes before reviewed format, ECC/OOB, bad-block,
  boot-validation and demonstrated recovery gates.
- Hardware tests require a separately reviewed plan. Important data disks are
  excluded; a SMART-failed spare is useful only for explicitly destructive fault
  experiments, never as healthy-media qualification evidence.
- Do not weaken a failing check, introduce automatic mutation retries, or use
  lazy unmount to obtain a green pipeline.

### Compatibility and retirement policy

Retain useful outcomes: SMB/NFS, managed file-service identities, qualified
arrays, iSCSI objects, backups, health visibility and front-panel controls.
Do not preserve insecure defaults or obsolete WD cloud/manufacturing services.
SMB1, unauthenticated administration and vendor manufacturing endpoints are
not required compatibility features.

Maintain a public compatibility matrix before claiming support. For each
candidate disk layout, filesystem, array mode, ACL representation and credential
format record: recognized / importable / requires owner action / unsupported.
Single-volume, multi-volume, JBOD and RAID layouts must be evaluated individually;
no RAID level or legacy layout is promised merely because Linux can parse it.
Unknown formats require an explicit backup-and-restore route, not conversion.
The initial evidence-backed status is tracked in
[`STORAGE-COMPATIBILITY.md`](STORAGE-COMPATIBILITY.md); no legacy layout is
currently product-qualified for migration.

## Current baseline

The optional fixed parent-share mount substitution now also passes: binding
the SAME directory at the parent path changes unique mount identity without
changing device/inode/content. Original-root-relative no-symlink metadata
fences reject that replacement before the next READ; verified stop, retained
review/originals, restored-metadata-only observations and retry/Close refusal
pass. Real directory/symlink/missing controls must execute, not skip, in the
pinned ARM guest; unsupported host kernels refuse without an identity fallback.
Eleven focused guests and pinned host/Windows checks pass on exact sources;
five fault kinds have10+136 receipt controls. No timer/fence/privilege widening
or new Docker storage/CI boot. Complete lifetime, request/OFD, uncertain-stop,
full/own-hosted/reliability/hardware/recovery/product gates remain required.

A fixed parent source-leaf substitution case now qualifies refusal after one
matched READ: byte-identical RAM copy is not the original object. Parent-
relative no-follow metadata checks bracket worker observations; next READ
returns zero metadata without advancing sequence, both groups stop, originals
and review remain, and restored metadata cannot allow READ/start/Close. Data/
base and reviewed FD counts remain unchanged. Its four input-fault kinds had
eight positive/109 malformed receipt controls. This is not complete source/
root/device lifetime or original OFD/request authority. Remaining uncertain
stop, SDK/construction, full/exact-head hosted, hardware/recovery/migration and
product gates are unchanged.
A complete clean focused union now passes ten ARMv5 guests plus pinned host
and Windows checks. Earlier healthy deadlines remain an engineering-reliability
gate; twelve new checks measured1.949ms in one guest are not a demonstrated
timing fix. Full/own-hosted/independent reproduction and product qualification
remain mandatory. Original owner fences and deadlines are unchanged.

A fixed optional ARMv5 canceled-collection case now verifies cancellation only
after original queued bytes appear, a joined bounded observer, zero returned
metadata/sequence, verified client/server stop and unconsumed original queue/
references in sticky review. Repeated READ/start/Close refuse with stable FDs
and unchanged data/base. This is collection cancellation, not confirmed client
completion or interruption of server I/O. Uncertain stop, original-source
lifetime, complete SDK/construction/OFD/request authority and all product/
hardware/recovery/migration gates remain.

A fixed optional ARMv5 missing-READ-acknowledgement fixture now verifies zero
metadata/sequence, the original 88-byte record left unconsumed, independently
stopped client/server groups and original references retained in sticky review.
Repeated READ/start/Close refuse with stable reviewed FD counts and unchanged
data/base. Byte count is not authenticated record content or a successful
client completion. Normal client bytes, launchers, privileges and time limits
remain unchanged. Next: uncertain stop, original-source lifetime
and construction/SDK closure, complete S4/S5/S6 and explicit request/OFD
admission before pending-I/O or product activation.

Three fixed optional ARMv5 cases now qualify original module/configuration/
receiver drift between completed READ requests. Each proves zero next frame,
verified client/server stop, complete original retention and repeated
READ/start/Close refusal even after restoration, with stable reviewed FD counts
and unchanged data/base. Restored metadata observation never clears the code
keeper/runtime review. The older negotiation-only drift fixture is reconciled
to that same retention contract, not aggregate healthy-release FD equality.
Next: uncertain stop and construction/SDK closure, then complete S4/S5/S6
and explicit pending-I/O admission. No product activation or hardware gate is
waived by these between-request observations.

An optional ARMv5 worker-exit fixture now qualifies loss between two requests:
one READ is independently matched, the original worker is terminated via a
generation-bound pidfd, the next READ returns a zero frame and both Owners
retain review/original pins after independently verified client/server stop.
Retry/restart/close refuse; data/base stay unchanged. Runtime Close now refuses
review before any disposal, with a real descriptor-effect host regression.
This is partial S5, **not interruption of pending I/O**. The separate input-
drift and missing-acknowledgement cases above add coverage, not complete S5.
Uncertain stop, retained SDK/construction/OFD/request qualification
and the exact regression union remain required.

The optional capture lane now qualifies two actual one-byte READs on the same
authenticated ARMv5 handle. Kernel-credentialled VFS metadata matches every
remote FileId/session/tree/worker/local-object field against independent STATUS
and the retained client tuple. One real O_RDONLY worker descriptor is selected
by a bounded proc census; an O_PATH object pin survives until verified stop.
Client-first dual locks bracket complete inputs, original worker and TCP/
namespace fences around each READ. Explicit CLOSE/data/base/FD equality pass
within unchanged deadlines after removing a duplicate tracer-only sweep.
This is **not an OFD or pending-request lease**. The separate fault cases above
qualify bounded review containment only. Finish SDK/construction/fault coverage
and exact regression union before any
pending-I/O admission or product activation. No physical NAS work is authorized
by these observations.

### Earlier capture prerequisites (historical checkpoints)

Dedicated capture OPEN now also binds and rechecks the original client/worker
processes, four retained namespaces and reciprocal kernel TCP pair in ARMv5.
Complete client/runtime/STATUS fences are serialized under fixed client-first
lock order, with no replacement peer on recheck. Explicit CLOSE, verified server
stop, data/base/FD equality and strict host/ARM regressions pass. Next, retain
the original worker data-FD and consume bounded VFS records to compare remote
FileIds with independent STATUS/local-object evidence; no READ/frame/request
authority or product activation is claimed by the current observation lane.

The capture OPEN lane now also qualifies two independent STATUS observations
on the original retained worker generation/executable/group/endpoint and local
file view; session/tree match the original client handle. Its fixed STATUS-only
bootstrap reuses the unchanged native twelve-input boundary and complete input
fences. Actual ARM, data/FD/base equality, host checks and original runtime
regression pass. Next, retain/recheck original process namespaces and reciprocal
TCP, then consume bounded VFS records to match remote FileIds to the local object.
No worker data-FD pin, READ/frame/request authority or product activation is
claimed; full/hosted/recovery and complete fault gates remain mandatory.

The optional capture OPEN lane now authenticates the original ARMv5 client,
opens synthetic data O_RDONLY and explicitly closes the same handle through
real Samba. Complete original client/bootstrap inputs remain revalidated and
retained until verified client/server stop; unchanged data and FD equality
pass. No READ/frame or independent original-worker lease is claimed. Next,
qualify the original worker generation and its FileId/local-object/transport
relationship before consuming bounded read samples. Full/hosted/product and
physical EX4 gates remain independent.

The capture module and dedicated account-bootstrap are now independently
declared/retained in a fixed private runtime profile. Actual ARM smbd/NEGOTIATE,
stop-before-release, existing synthetic passdb refusal without mutation, sticky
review/reference retention and FD equality pass; the original runtime also
passes. This runtime-only lane is partial S2 input composition, not frames.
The dedicated fixed client process adapter now passes host and ARM parser/
lifecycle-refusal tests, plus scoped host race checks; the newer OPEN lane above
also composes its complete retained root/bootstrap census with the authenticated
daemon. Next, qualify original worker/FileId/local-object/transport
matching and actual read/close/fault outcomes.

A dedicated fixed read-only capture client now passes host mock orchestration
(three positive flows, 121 refusals) and ARMv5 ELF compilation; authenticated
OPEN/CLOSE is now exercised by the separate guest above. It permits at most
two reads on one original handle and
imports no mutation accessor. The old close-only variant remains unchanged.
This is an integration prerequisite, not a completed client/worker bridge.
Next, retain independently expected client/module/bootstrap closures and prove
the actual authenticated OPEN, original worker/channel and remote/local match.

The optional dedicated VFS capture fixture now implements bounded synchronous
and asynchronous read sampling with two ordered nonblocking records and sticky
failure, without retaining FSA pointers in completion callbacks. Twenty actual
ARMv5 cases use real Samba registry/tevent/kernel sockets but synthetic opens
and a thin local-pread backend; data/FD equality and two-positive/30-malformed
receipt controls pass. This advances partial S1/S3 only. Next, include the
capture module/complete input closure in the retained daemon runtime, confirm
the original client's wire OPEN before two sequential reads, and join every
record to the same original worker, remote FileId and local object. No active
SMB worker, product activation, WRITE, full SDK or full/hosted qualification is
claimed by this fixture. Existing loader CONNECT refusal and launchers remain.

An earlier component-only follow-up passes host checks and all seven fresh ARMv5
Samba overlay guests. One authorized original IPC$ session remains under the
SAME planned service's exclusive supervision. Source-alias loss stops client
and daemon, retaining reviewed identity/storage/runtime despite restoration
or repeated Close. Older observers refuse the extra group. This is not a new
complete image or normal full-close/in-flight/durable-handle qualification.
The separate OpenSSL PR's earlier own QEMU run fails native account Enable at
the cumulative 60-second fixture deadline; its earlier source-child failure
is a separate historical observation.
That dated failure is not waived by a local result; new-head hosted checks
remain required before integration.

The newer focused `file` guest qualifies one actual original data opening:
the same composed service retains/matches its original O_PATH object and exact
session/tree/server/open identity through a complete exclusive supervised scan,
verified cancellation group stop and full runtime Close before release. It is
the ninth campaign at the fully audited checkpoint. The newer `file-source`
guest adds original-open-file source-alias loss as the mandatory tenth campaign;
all ten actual ARMv5 overlay guests pass with independent saved-log/source-witness
replay. Verified client/daemon stop retains the original file, 15 inputs and both
authorities in sticky review despite restoration/repeated Close. Frozen
`382004a` additionally passes complete cached integration and a separate exact
full-image/source/archive/SBOM audit. Own-head hosted qualification remains required.
The fixed exit fault runs within the same exclusive supervisor, correcting a
controlled fixture alias race without retry or relaxed proof/deadlines. In-flight
faults, durable reconnect and recovery remain open.

The latest fully audited local checkpoint `3ccc2df` selects Go 1.26.8 and host OpenSSL
3.5.9 and passes the
complete cached Buildroot/host/ARMv5 lane: all ten independently enrolled
Samba scenarios and both synthetic SMART lanes. Independent post-terminal
auditing matches all 1,026 API inputs to compiled package/source archive and all
1,370 tracked build witnesses, with 25,468 unchanged audit rereads. Configured
stripping, installed/image/exported
API, seven hashes, Linux AND headers 6.18.55, actual selected/installed Go SDK,
SBOM, release and legal sources agree. The OpenSSL recipe/four patches/original
and legal source/license/SBOM match; its three installed objects reproduce built
bytes after configured RPATH normalization. Actual Buildroot Python passes
mapped-library/version/certificate/private TLS 1.3 checks; see
[exact qualification](IMPLEMENTATION-STATUS.md#current-combined-local-qualification).

This combined checkpoint includes the desired SMB/NFS backup/reviewed-restore
workflow, sanitized snapshot report, supplied-TMPDIR staging fix and the
exact-proof worker-log correction. The original complete
scenario and independent artifact audit pass after that correction, without
changing proof bytes, output caps or deadlines. Seven intact Samba guest logs
also pass independent strict replay with four negative controls each; all ten
are verified by the original full controller and union. No saved-log replay is
claimed for lifecycle/file/file-source; incomplete capture is excluded.
Own-head hosted acceptance, clean reproduction and product/hardware gates remain
open. Do not infer pending-I/O, physical disk failure or installability.

The QEMU lifecycle fixture separates preparation (20 seconds) from revocation
(45 seconds), changing the combined allowance from 45 to 65 seconds. Original worker/service/readiness/stop/
guest limits and authority checks remain intact; this is not a speedup or a
demonstrated causal fix for hosted timeouts.

Disposable fixtures qualify same-authority planned startup/data access,
exclusive serial supervision, cancellation/verified stop, retained originals,
full-close-before-release, idle source-alias loss and original-owned idle exit.
The exit proof requires its retained worker capture to be unconsumed and
settled; reviewed authority is not released or automatically restarted.
Normal held-session retirement and original-open-file cancellation/closure
also pass in separate fresh guests. The newer mandatory file-source campaign
qualifies source-alias loss with that original idle opening, not in-flight
transfer loss or physical disk failure; its complete cached image audit passes.
An unchanged-source CPU-only differential reproduces the cumulative Enable
expiry locally, with a different inner worker boundary; normal-quota full native
qualification passes. This supplies a diagnostic loop, not a causal hosted fix.

The QEMU-only native driver now separates preparation (20 s) from enrollment
(60 s), instead of their shared 60 s allowance: aggregate 80 s, not a throughput improvement. Its
original parent, single-use handoff and uncertain/expired/canceled refusal
remain enforced. Actual-call-site RED/GREEN and typed post-revocation refusal
regressions pass. Low quota completes enrollment but still refuses a later
unchanged live-session 45 s deadline; normal CPU2 native and the complete current lane
pass. Worker/readiness/stop/guest limits and exact proofs are unchanged.
This qualifies the accounting/diagnostic changes, not every hosted failure.

After source restoration, two normal coordinator `Close` attempts are also
refused while the same runtime inputs and both original authorities stay retained.
QEMU-only failure diagnostics accept only fixed redacted labels and cannot satisfy
the exact proof contract; the intermittent failure cause remains unresolved.

This is not held-session/mid-transfer fault coverage, uncertain construction/
teardown, product recovery or production storage/identity composition.
The separate core PR passed its own hosted checks and merged into `develop`;
this OpenSSL update's own hosted promotion, independent clean reproduction, complete advisory
review, hardware, migration, recovery and signed release gates remain open.
Earlier PR #128/#129 checkpoints failed hosted coordinator-continuity checks; local success
is not their causal fix. Keep existing guards and finite budgets. No HTTP
service activation, NAS operation or installable firmware is introduced.
Historical task evidence below retains its original source scope.

Status vocabulary:

- **Implemented / host-tested**: code and deterministic local checks exist.
- **QEMU-tested**: actual ARMv5 guest behavior passed within the documented fixture.
- **Hardware-observed**: a bounded EX4 experiment, not complete support.
- **Product-qualified**: all acceptance, security, recovery and hardware criteria
  for an advertised capability have passed. No milestone has this status yet.
- **Planned**: specification only. A library is not a deployed product service.

| Area | Evidence and limits |
| --- | --- |
| Build/tooling | Pinned Buildroot 2025.02.18 LTS / Linux 6.18.55 LTS; current cached local source/image/SBOM audit and earlier clean CI. Exact-head hosted checks remain required; independent reproducibility was demonstrated for one earlier commit, not every revision. |
| Admin management | Host/DOM and ARMv5 authentication, password-change, revocation and clean-reboot tests. Product enrollment, state placement, recovery and certificates remain open. |
| Desired SMB/NFS policy | Strict models, revision stores and opt-in development editing. Stored policy does not activate services. |
| Native identities | Reservation ledger, protected local reader, creation journal, typed executor, cooperative owner/listener and multi-account router; Owner now supports a revisioned internal desired-state toggle that does not change Unix/Samba authentication or activate services. Not a deployed account manager. |
| Samba credentials | M2.3 root-only disabled-password patch passed exact-head hosted ARMv5 QEMU and Stage B3 checks, merging as `33df1ed`. M2.4 journals disabled-first enrollment and separate explicit enable through `identityowner`; its fixed executor and internal binary Unix-socket v2 fixture prove authentication denial before enable and success only after same-SID confirmation. A QEMU-selftest-only root Owner boot service now passes init start, protected socket, authorized/denied peers, process restart and drain checks; it is not product startup. Product config/state binding, HTTP authorization, review workflow and remaining lifecycle operations are open. |
| Storage | GPT/ext/MD image research, sysfs/mount observations, restricted libblkid helper, duplicate SCSI VPD identity reporting, generation-bound descriptor probing, complete-set matching, partition-parent correlation, holder/slave topology and trusted read-only broker. PR #42 passed exact-head host and ARMv5 QEMU checks on `7254555` and merged as `059fa24`; PR #44 added read-only mounted filesystem UUID / MD identity correlation and passed host, Stage B3 and QEMU checks before merging as `db9fd33`. Local M3.2a privately reconciles GPT disk GUID/PARTUUID and partition number/start/size against the full generation-bound sysfs set. Local M3.2b marks duplicate disk GUIDs/PARTUUIDs ambiguous only within the observed GPT-candidate subset; MBR stays unsupported and incomplete GPT coverage is explicit. M3.2c retains GPT type GUIDs privately; M3.2d derives only generic hints for a small known set, not content or WD compatibility. Raw IDs, type GUIDs and hints stay out of JSON; no mount/import authority is added. The dashboard exposes a separate authenticated explicit observation action; page load and ordinary refresh do not scan disk partition metadata, and the result contains aggregate counts only. Host tests/vet, smoke-only ARMv5 overlay and full local Buildroot/package integration passed on `1358202`; QEMU smoke and the state-reboot fixture passed and generated artifact hashes verified. The run reused existing fixed Buildroot/cache volumes, so clean independent reproducibility is not established. Hosted CI and EX4 qualification remain pending. Persistent volume identity, EX4 device-rule qualification, global-use accounting, WD compatibility resolution, import/mount authority and product RAID management remain unqualified or unimplemented. |
| Hardware | Short diskless serial/RAM and Ethernet/temperature observations. Networking stability, controller/cooling, storage and recovery remain unqualified. |
| Updates | Host-side signed metadata/payload/version assessment. No on-device installer, update transaction, recovery or installation release. |

The storage-discovery implementation at code commit
`2059a93afdbb3178c6112677013087a249622a49` passed [host CI
`36302718909`](https://github.com/PhantoNull/phantowd-ex4/actions/runs/36302718909)
and the [ARMv5 QEMU build/smoke plus EX4 research DTB
`36302718920`](https://github.com/PhantoNull/phantowd-ex4/actions/runs/36302718920).
The QEMU run also removed its isolated build volume successfully. These are
feature-branch results, not integration into `develop` or EX4 hardware
qualification; consult exact-commit CI for later revisions.

Known unresolved qualification issue: intermittent state-volume unmount
`EBUSY` in the two-boot QEMU fixture. Subsequent passes do not establish its
cause or resolution. See [fast-lane limitations](support/QEMU-FAST-TESTS.md).
The 2026-10-03 lifecycle correction separately prevents parent-only Samba
shutdown success with surviving same-group children. Native regression/race
and actual ARMv5 smoke/two-boot checks pass. Complete cached local integration
also passes on `28b16f4`; hosted topic qualification and original `EBUSY`
causality remain open. A passing run does not establish a release gate.

## Execution rules for contributors and agents

### Task contract

Take one bounded task ID below, inspect the linked implementation and tests,
and write down before coding:

1. **Input and authority:** trusted/untrusted fields, caller privileges, owned
   resources, supported platforms, and whether the action can mutate state.
2. **State transition:** before/intent/after states, revision checks, success
   evidence, cancellation boundary and interrupted-operation handling.
3. **Failure contract:** malformed data, missing/conflicting identity, concurrent
   actors, lost replies, process exit, storage refusal/fullness and partial results.
4. **Change boundary:** existing packages to extend, explicit non-goals and any
   proposed new package. Avoid a second policy owner or duplicate parser.
5. **Acceptance evidence:** named tests, expected assertions and environment.
   Use generated fixtures, not operator data. State which hardware gates remain.

Deliver code, regression tests, updated component contract and this task's
status/evidence in one coherent change. Report exact commit, commands, environment,
results, limitations and next dependency. A test that checks only exit zero is
insufficient where actual authentication, ownership, persistence or recovery
can be observed.

A contributor may implement pure models and disposable host/QEMU tests without
hardware authority. Do not invent undocumented WD formats, GPIO values, controller
commands, disk layouts, recovery steps or cryptographic schemes. If evidence is
missing, build the read-only interface/fixture and record the unresolved decision.

### Validation ladder

| Change | Required checks |
| --- | --- |
| API/domain/UI | Host wrappers, focused negative/concurrency tests, DOM tests for changed flows; pinned Linux vet/unit/race and relevant bounded fuzz lanes |
| Linux filesystem/privilege behavior | Real Linux tests for permissions, descriptor provenance, symlinks/replacements, contention, cancellation and process interruption |
| Guest services/native helper | Actual ARMv5 QEMU, permitted and denied operations, observed postconditions, owned-resource cleanup and relevant two-boot fixtures |
| Kernel/package/build recipe | Clean pinned Buildroot build; the userspace overlay lane is insufficient |
| Board behavior | Static configuration audit first, then a separately approved bounded EX4 test with explicit stop conditions |
| Installer/release | Independent reproducibility, license/SBOM review, device compatibility, security and recovery qualification |

Use [host wrappers](CONTRIBUTING.md#tests-and-handoff), the pinned Linux test scripts in
`support/container/`, and [QEMU fast-lane instructions](support/QEMU-FAST-TESTS.md).
Do not launch all historical Stage A/B/B2/B3 targets for an unrelated API edit.
Use the latest relevant board probe; historical targets remain reference tools.
Batch related userspace changes into a reviewed increment, then run clean CI.
Do not repeatedly cancel a running qualification build to publish small follow-ups.

### Sequencing and release gates

The [first release evidence snapshot](board/wd/ex4/HARDWARE-QUALIFICATION.md#first-release-evidence-snapshot)
records the dated evidence and remaining acceptance checks for M0–M11.

Software work can proceed without hardware, but product claims cannot:

```text
M0 test reliability
  + M1 state + M2 identities ----+
  + M3 volume lifecycle --------+--> M4 sharing --> M5 product UI
  + M6 networking --------------+
  + M7 board/cooling/recovery --> hardware qualification of M1/M3/M4/M6
M3 + M7 --> M8 migration/RAID + M9 iSCSI
M1 + M7 + M8 + signed verification --> M10 installer
M0–M10 + security/performance/recovery evidence --> M11 public release
```

UI mockups and pure domain models may proceed earlier. Do not connect a write
button to an unqualified backend simply because the screen exists.

## M0: Engineering baseline and test reliability

**State:** in progress. **Entry:** no NAS required.

- **M0.1 — Integrate verified work.** Extend the existing integration PR rather
  than opening separate PRs for every intermediate branch. Require clean checks
  for its exact final head; retain the fixed identity response-publication
  regression. Never substitute an older green commit. Delete superseded branches
  only with squash-aware provenance checks, preserving unmerged work.
  The [integration QEMU failure](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46240094190)
  reached the dashboard self-test with a 75,443-byte JavaScript asset and a
  fixed 65,536-byte read budget. The self-test now caps each response at the
  packaged asset's exact length plus one byte and compares the complete bytes
  and response headers. The tagged host test runs the same checks over HTTP.
  At `0bb9e2f`, the generic ARMv5 smoke and two-boot state test passed.
  Two line-length errors in the SBOM scripts then stopped the job before
  artifact publication. The corrected SBOM lint and unit tests now run
  before the first source download.
  [QEMU run 46922808912](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46922808912)
  At `a7befd4`, both RC0 jobs stopped before checkout because three recovery
  proof uploads referenced a mistyped action revision. All RC0 upload steps
  now use the reviewed revision, and the host workflow check detects a
  mismatched reference.
  [RC0 run 46932364714](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46932364714)
  Both `c0842b9` source-export lanes stopped during the build-feedback tests.
  The isolated archive rehearsal test omitted the release preview verifier
  from its temporary tools. It now includes that verifier and the shared
  trial log checker. Its controls require refusal when a boot-set binding or
  fallback reader preflight is missing. Both lanes run the build-feedback
  tests before preparing the container.
  [RC0 run 46974940391](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46974940391)
  A clean run at `e69be8a` passed both builds and all seven guest-evidence
  checks per lane. The local comparison, combined source receipt and
  release checksum list matched the hosted bytes.
  [RC0 run 46932714177](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46932714177)
  The generic ARMv5 build at ea68402 passed. The offline recheck matched the
  source receipt and all seven guest payload hashes. It verified that the
  packaged API matched the exported binary, checked its two Go modules against
  the SBOM, and found the expected markers in all five retained serial logs.
  [QEMU run 46943566502](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46943566502)
  Pull requests and develop pushes now apply the same RC0 build-input filter.
  Changes to the API entry point, package recipes and version locks trigger
  the two clean builds. Markdown-only changes skip that workflow.
- **M0.2 — Resolve shutdown fixture ownership.** Reproduce the intermittent
  state-volume unmount refusal; capture only bounded, redacted process/FD/mount
  ownership evidence. Test the concrete owner/lifecycle defect before changing
  cleanup. Do not assume parent process exit proves descendant exit. A fix needs
  a deterministic regression and a declared repeated two-boot campaign. Ten
  more local repetitions on 2026-09-30, using the current harness and existing
  manifest-verified rootfs artifact, passed without reproducing EBUSY; this does
  not establish a fix. A QEMU-only failure hook emits a 4-KiB-capped, redacted
  process/FD/mount snapshot if ordinary unmount fails. Its `/proc` reader now
  consumes at most 160 directory names plus one truncation sentinel and retains
  at most 128 numeric PIDs; normal process-exit races do not make the whole
  snapshot incomplete, while other collection errors remain explicit. Host
  fake-proc and bounded-enumeration tests, an actual Linux `/proc` redaction test,
  the no-Docker host suite, Linux-native tests and ARMv5 cross-compilation pass.
  A current-source overlay on `aedd22e` subsequently passed the ordinary ARMv5
  QEMU smoke and the complete two-phase state-reboot fixture after this
  refinement. Both unmounts succeeded; the diagnostic did not fire and EBUSY
  did not recur. This closes the post-refinement regression run, not the
  historical root-cause investigation or repeated qualification. Cleanup is
  unchanged: no retry or lazy/forced unmount. See the test-lane evidence.
  On 2026-10-03 the complete cached witness build `12f54d2` reproduced EBUSY
  at ordinary state-volume unmount. Preserved diagnostics list only the owner,
  no matching FD/path and one visible state mount; they inspect current
  descendants, not reparented/orphan processes or mappings. Ten-pair state-only
  campaigns pass on the older exported census image and separately on the actual
  newly built cached image. This is non-reproduction, not a fix. Do not confuse
  exported artifacts with the failed build's image: export is after successful
  state reboot. Next distinguish full process-group settlement, mapped/thread
  references and kernel deferred release with a deterministic lifecycle seam.
- **M0.3 — Keep CI proportional.** Host/domain changes use fast checks; runtime
  changes use QEMU; board changes use the relevant current probe. QEMU
  qualification must finish without cancellation by a subsequent commit on the
  same ref. The release-gate restoration changes QEMU's cancellation policy and
  versions a separate optional synthetic Samba-status diagnostic; local contract
  tests pass, but its own hosted/full and independent reproduction gates remain
  open. Neither diagnostic presence nor a passing transcript proves a timeout fix.
  Host toolkit
  CI selects and verifies the exact compiler from `GO_VERSION` in
  `versions.env`, independently of module minimums; pin-only push/PR changes
  trigger host checks. Local selector execution and path contracts pass;
  exact-head hosted verification remains a separate gate.
  RC0 retains the SHA-256 digests of the kernel, DTB and root filesystem at
  the end of the compile preflight. A failed lane can still yield a provisional
  hash comparison when both lanes produced the complete receipt for the same
  source and workflow attempt. The full comparison requires both boot suites,
  the original images and matching build, SBOM and source evidence.
  Windows host iteration has a no-Docker preflight and an optional Linux/amd64 test runner
  that reuses only an already-present read-only Buildroot cache; it must not
  pull/build an image or create a volume. Preserve isolation, exact-source
  hashes and clean-build/reproducibility lanes. Cache hits are an optimization,
  never qualification evidence.
  **Current source-loss gate:** earlier `5b90e22` failed final file-source
  quarantine/supervision despite nine accepted campaigns. Instrumented code
  checkpoint `5245ada` now passes the original complete cached lane, all ten
  campaigns/strict union, both SMART lanes and exact 1,472/1,067-input audit.
  This is not a demonstrated intermittency repair or integration waiver;
  independent clean/own hosted/product qualification remain open.
  Bounded failure-only cumulative step costs
  now distinguish held-client setup, observations, first scan and verified
  cover from final settlement. Host vet/unit/race and scoped ARM healthy checks
  pass; failing ARM emission/root cause remain open. Preserve all action limits,
  exact proof and1024-byte output cap. Use this minimized feedback loop before
  another diagnostic retry; neither isolated nor later full success resolves
  intermittency without a causal regression. See the
  [exact complete checkpoint](support/DEPENDENCY-REVIEW.md#current-combined-cached-qualification-2026-10-14).
  [Contract](support/QEMU-FAST-TESTS.md#failure-only-source-fault-checkpoint-costs).
  The local Linux API runner now has an explicit non-root/no-capabilities/no-new-
  privileges profile, four CPUs/2 GiB/256 PIDs/1 GiB disposable tmpfs and a 180s
  Linux-suite timeout with 10s termination grace. It bypasses ownership repair,
  forbids pulls, retains all four existing Go commands and refuses timeout/OOM
  without retries. Windows command-boundary tests cover six refusal cases;
  actual pinned Linux vet/units/tagged vet/proc diagnostic pass under inspected
  cgroup/mount limits. Workflow contracts route wrapper-only changes to cheap
  host checks, not QEMU/B3 rebuilds. This is not ARM, full-image, power-loss,
  general performance or product qualification; Docker preflight connectivity
  is outside the Linux-suite deadline.
  Native session-worker timing now has an explicit fixed profile, rather than
  doubling an aggregate command timeout. A slow-worker host model and controlled
  ARMv5 diagnostic reproduce the final-subdeadline failure. The fixture profile
  covers three complete inventories and one control: each worker remains capped
  at4 seconds, total verification20 seconds including bounded polling/parsing.
  Ordinary commands remain status2/total5; shorter parent deadlines always win,
  unknown profiles refuse before effects, and control is sent at most once.
  A successful status result after its own child deadline must also refuse,
  clear captured output and stop polling even if its parent is still live;
  the non-root regression reproduces this defect before the guard and passes
  after it. The phase-profile checkpoint passes the original ARMv5 union;
  combined-source complete cached integration and independent924-source/package/
  archive/strip/image/seven-artifact comparison now also pass. Own hosted
  qualification remains separate; cache success is not an independent clean build.
  Regression must execute in the ordinary non-root Linux lane, not silently
  skip until late QEMU. Original complete campaigns, full image/source matching
  and own hosted qualification remain required; no physical performance or
  product deadline is inferred from emulator timing.
  The full builder now runs the same workflow/fixed-fuzz-roster contract as
  hosted host CI before compilation. A locally reproduced stale 17-versus-21
  count after adding four network campaigns is corrected without weakening
  the exact roster/count guard. The regression also requires each new campaign
  exactly once and the early local invocation; real non-root fixed-repository
  Git mode checks and the feedback tests pass. Firmware runtime is unchanged.
  The pinned container now supplies Debian-snapshot CMake; a fresh disposable
  QEMU configuration exercises Buildroot's real minimum-version check and
  dependency graph before host-Go bootstrap. Missing/unsuitable tools refuse;
  no dependency override, prebuilt workspace or weaker test lane is used.
  A local cold build actually constructs host-ccache and its dependencies
  using system CMake without building host-cmake. Compare exact-head hosted
  timings before claiming overall CI savings; cached full validation is not
  independent clean-build or release qualification.
  The build feedback refinement runs pinned native Go vet/unit/race/fuzz tests
  before the full kernel/Samba compilation. Failed guest logs are preserved and
  their final 120 lines printed; failure-only artifacts are uploaded separately
  from successful image artifacts. A fresh completed-compile checkpoint permits
  only trusted, non-cancelled `develop` pushes to seed the bounded compiler cache
  even if later tests fail. This does not establish a fix for historical fixture
  failures or independent clean-build reproducibility. Cancel obsolete merged-PR
  runs only after confirming that the integration run covers them.
  A differential ARMv5 regression found the MD fixture PID-1 script recorded
  non-executable in Git, masked by Docker Desktop source permissions. Mode
  `0644` produces kernel `EACCES`/panic; changing only the inode to `0755`
  passes the MD/Owner fixture with the base image unchanged. Correct the Git
  mode and check direct guest entrypoint modes before compilation. Hosted
  exact-head confirmation remains necessary; historical state-unmount EBUSY
  is a separate unresolved issue.
  The later hosted standard smoke hit its 120-second readiness budget after
  compilation; local CPU-limited testing reproduced that timeout and completed
  the full smoke at 162 seconds with a bounded 240-second budget. Preserve all
  assertions, one-shot startup, prompt error/death handling and retained logs.
  Explicit override is limited to 1..300 whole seconds; report bounded progress
  every 30 polls. Exact-head hosted confirmation remains required, including
  the MD/state fixtures not reached by the timed-out run. Compiler-cache
  restore may try older QEMU/Linux entries after exact inputs; never restore
  prebuilt workspaces/images, weaken ccache input checks or change the trusted
  develop-only write/checkpoint/1 GiB policy. Measure actual hosted savings;
  a broader lookup is not reproducibility or a release qualification.
  The 2026-10-08 compound lifecycle replay completed candidate/startup but
  exhausted guest180 before fault. The current one-compile Samba lane separates
  candidate/startup/fault into independently enrolled guests. All six actual
  ARMv5 traces, complete original proof union, equal full censuses and base
  hash pass locally; 61 Linux verifier tests reject missing, duplicate,
  wrong-phase and census-mismatched evidence. No state or authority crosses
  boots, and worker/readiness/stop/guest limits stay unchanged. Candidate's
  separate declaration/prepared-input workloads use two serial30 contexts,
  explicitly replacing shared30; parent cancellation, late-result refusal
  and no continuation/retry after uncertain first work pass fake-clock tests.
  This is fixture orchestration only. New exact-source image/archive audit,
  own-head hosted checks and independent clean qualification remain mandatory;
  do not declare intermittent hosted enrollment or historical EBUSY fixed.
  The lifecycle fixture now separates original held-client preparation20 from
  actual disable/successor/peer/new-login verification45, replacing shared45
  with a combined contextual allowance65. SAME authority crosses the seam;
  uncertain/expired work never continues/retries, shorter parent bounds both,
  and late success refuses. Actual runner virtual-clock RED/GREEN, pinned
  Linux tagged command vet/tests/race3, Windows preflight and one focused
  actual ARMv5 lifecycle pass. Worker/readiness/stop/guest180 limits unchanged.
  An unchanged fresh guest also passes; another fails on an independent worker
  deadline at client preparation. Do not conflate these with hosted continuity
  expiry. New full source/image audit, repeatable-load and own-head hosted
  qualification remain open; this is not a product timing policy or speedup.
  Fixed QEMU-only live-operation/worker-stage telemetry now distinguishes
  shared-phase expiry from an internal worker deadline without logging raw
  output, account names or secrets. Pinned host/race/ARM-cross tests and one
  focused native guest pass; a same-source reduced-CPU control exhausts the
  unchanged45s parent at changed-pair post-admission, while an earlier local
  run expires an internal execution deadline with parent headroom. Latest
  hosted integration fails later at fresh login. These are measured distinct
  boundaries, not a causal fix. Next establish worker-cost/scheduling evidence
  before changing fixture orchestration or refreshing heavy CI; preserve every
  identity/session/admission/stop proof and do not enlarge timeouts blindly.
  After observed shared-budget refusals and explicit operator approval, the
  native-only fixture now separates live continuity/revocation45 from fresh
  authentication15, a combined allowance60 rather than shared45. SAME authority
  crosses this seam; uncertain/late/canceled first work cannot continue, and
  monotonic deadline checks reject exact-boundary late nil results independently
  of timer-goroutine scheduling. Actual-runner virtual-clock RED/GREEN, pinned
  tagged command vet/tests, phase race3, ARMv5 test cross-compilation and Windows
  API/UI preflight and the actual ordinary-profile native ARMv5 guest pass.
  Independent original-log replay refuses five invalid/incomplete proofs.
  Reduced-CPU stress completes both phases and authority closure, then fails
  the unchanged180s guest limit before data/final proof. Do not promote this
  partial result or claim a deadlock/hosted cause. Full default-union/image
  and own-head hosted requalification remain open.
  No per-worker/readiness/stop/guest180 or product limit changes, proof removal,
  retry or activation. First-phase expiry remains a hard refusal, not rescued by
  the authentication budget. This is accounting, not measured acceleration.
  The host refusal path now automatically summarizes only bounded fixed-label
  worker observations, with explicit non-qualifying/partial coverage, missing
  data unavailable, and last reported failure preserved after successful cleanup.
  Malformed/over-bound rows refuse all totals; helper failure cannot change the
  original exit1/verifier/deadlines. Host77 tests/lint/actual shell failure-block
  checks and complete actual ARM failure-log replay pass; no new guest/image
  qualification is claimed. Current CPU-reduced stress fails enrollment before
  the hosted fresh-login gate. A temporary single-variable preemption-off
  experiment does not pass it and is fully removed. Do not adopt that flag,
  claim a root cause from summed rows or refresh heavy CI on this diagnostic.
  A test-only identical-input ARMv5 digest comparison now measures the current
  bounded Go reader, chunked memory control and complete existing BusyBox process.
  All six1/16MiB lanes execute three times with exact digests and unchanged base;
  the base applet matches the pinned target bytes. The measured process is slower
  than the Go file path, so do not adopt it as an admission optimization. Sparse
  large-input samples and included process overhead cannot establish compression-
  only, complete-census or physical performance. Production checks/deadlines and
  the original hosted qualification gate remain unchanged.
- **M0.4 — Maintain release inputs.** Dependency update changes include source
  signatures/hashes, ARMv5 compatibility, package configuration, vulnerability
  review, license material and regenerated SBOM. Test the selected package set.
  **Samba follow-up:** current target4.22.11 must be re-evaluated against the
  newer stable line before release. Qualify the candidate's authenticated
  sources, six-patch disposition, ARMv5 footprint, private module/reader ABI,
  disabled-first credentials, exact status observations, ACL/streams/charset,
  session/source-loss proofs and migration. Do not reuse4.22 private layouts or
  enable experimental persistent handles as an upgrade shortcut.
  [Dated upstream findings and acceptance packet](support/DEPENDENCY-REVIEW.md#samba-update-follow-up-2026-10-14).
  The [dated dependency review](support/DEPENDENCY-REVIEW.md) now identifies
  Linux 6.18.55, host OpenSSL 3.5.9 and Go 1.26.8 as separate update packets.
  Go 1.26.8 has authenticated SDK/source/license and focused host proof on
  frozen `c995c6e`: ordinary/race/22 fixed fuzz campaigns, seven tagged authority
  packages/race3, ARMv5 cross-build and 64 Linux driver tests pass. Successor
  `01e6045` also passes toolkit ordinary/race/five fuzz campaigns and all six
  actual Samba ARMv5 campaigns compiled with the candidate. The complete
  original proof union, runtime census, unchanged base and independent trace
  replay pass; all 1,083 API/toolkit/harness inputs remain unchanged. At that
  earlier component snapshot the base still used Go 1.26.6; component execution
  was not a complete new image or full-image adoption. The feature now selects Go 1.26.8 through one
  exact-state, idempotent Buildroot recipe/hash patch and an early installed-SDK
  version check. Real-package RAM fixtures verify coherent application,
  refusal without effects and stale-SDK rejection. Frozen `970483e` now passes
  one complete cached Go 1.26.8 integration, every original campaign and an
  independent exact954 image/source/package/archive/SDK/license/SBOM audit.
  All 11,510 installed SDK files match the selected SDK and all 1,237 tracked
  witnesses remain unchanged. This supersedes the old complete Go 1.26.6 image
  as the latest local checkpoint; it is not independent clean reproduction,
  exact-head hosted qualification, complete advisory review or EX4/release
  qualification, nor a speedup or hosted-timeout fix.
  See the linked review.
  Linux source/signature/license authentication, unchanged-symbol ARMv5 kernel
  compilation and the original standard QEMU smoke now pass locally. Five
  firmware configurations/release files, both source hashes and the qualified
  GPL patch/driver coherently select 6.18.55; cheap local preflights pass.
  Complete new-output toolchain/kernel/header/userspace integration now passes
  locally on frozen `fb2f68c`: original host/fuzz/MD/state/launcher/runtime/loader/
  atomic/three-Samba/SMART gates and independent exact935 source/archive/license/
  strip/image/seven-hash audit. Actual kernel/header/SBOM/rootfs/legal sources
  bind55 and linked Go remains1.26.6. Exact-head hosted, clean reproduction and
  resolved EX4/physical/release gates remain open; no old image proof is borrowed.
  The 2026-10-08 frozen `4ca65d5` successor also passes the complete cached
  driver and independent exact937 source/package/archive and all original
  artifact/metadata/license audits. Its four-job quota ceiling reaches every
  Buildroot parallel consumer. QEMU-only fixed phase observations cannot
  replace acceptance; two added source files leave the normal product API
  and all seven final artifact hashes unchanged. This is local integration,
  not hosted timeout resolution, measured speedup or clean reproduction.
  The review distinguishes host libraries from linked Go target runtime,
  exact backports from base-version CPEs, and upstream ignore lists from product
  dispositions. All-package/call-path review remains open; no CVE-free or timeout
  fix claim follows from the partial review or focused kernel probe.
  The pinned Buildroot archive producer now has a one-line success-cleanup
  patch, gated by exact original/patched helper and patch hashes. The actual
  unmodified producer fails the temporary-file regression; the patched producer
  preserves compressed bytes, exclusions, unrelated CWD files and repeatability.
  Idempotence and unknown/missing/symlinked input refusals pass in disposable
  RAM. The QEMU driver qualifies/applies it before package builds. The complete
  cached host/ARMv5 build on frozen `d232054` and an independent post-terminal
  read-only audit now pass: exact935 package/archive inputs, zero generated-marker
  exemptions, declared licenses, configured strip/image/export and seven hashes.
  All original Samba/SMART gates are unchanged. No manual historical-marker
  deletion, error/interruption-cleanup claim, clean reproduction, full release
  compliance or native Samba timeout resolution is inferred.

The local full wrapper also provides an opt-in `-CachedOnly` mode: it checks
existing version-derived image/volumes and initialized current output before
one non-root, zero-capability, CPU/memory/PID/time-bounded invocation. Host test
caches and scratch use bounded disposable tmpfs; cold API race testing established
the current 2048 MiB temporary allocation. Command-boundary refusal tests and
actual Linux shell preflight tests pass. This neither reduces the full test set
nor qualifies independent reproduction, hosted results or device safety. Do not
run concurrent builds against the same workspace or silently seed missing caches.

**Start in:** `support/`, `.github/workflows/`, `versions.env`,
`package/`, `configs/`.

**Done when:** exact-head integration passes, known fixture failures have a
demonstrated resolution or explicit non-release limitation, and each build
records commit/configuration/toolchain/artifact identity.

## M1: Durable state and operation recovery

**State:** transaction libraries and QEMU persistence exist; product provisioning
and recovery do not. **Depends on:** M0 for tests; M7 for physical placement.

- **M1.1 — Specify state ownership.** Define the schema/version, permissions and
  single writer for admin credentials, desired services, account ledger, operation
  journals, Samba private state and system settings. Distinguish persistent
  state from cache/log/session data. Select actual EX4 placement only after layout,
  capacity, wear and recovery review; do not assume a legacy mount is suitable.
- **M1.2 — Explicit bootstrap and migration.** Define pristine, initialized,
  corrupt, incompatible and unavailable states. Enrollment is allowed only from
  proven pristine state. Version upgrades need checked preconditions, retained
  recovery evidence and no implicit empty-state fallback.
  The read-only local review reports whether initial state is absent, staged
  or published. It records missing staged roles and flags conflicting or unsafe
  layouts using bounded metadata inspection under the parent lock.
  The RC0 local resumption command checks the complete initial state against
  independently supplied revision-1 policy bytes, exact TLS bundle and the
  original administrator credentials. It syncs and publishes the original
  prepared directory while preserving incomplete or ambiguous evidence.
  The RC0 QEMU suite recreates the fully synced prepublication directory from
  normal provisioned output, interrupts the guest, and reopens the same ext4
  state disk. It requires journal replay, retention of the original directory
  and role bytes through refused confirmations and a repeated resume, then
  separate boot admission and authentication using the original HTTPS identity.
  An explicit offline action can retain an incomplete first stage under a
  sequence of three fixed private names. Known partial roles are synced and
  moved as the original directory. A complete stage stays available for
  independent resumption. A missing earlier slot, unexpected retained state
  or a full roster leaves the current stage available for review. The ARMv5
  fixture verifies all three retained inodes and partial bytes across a
  reboot, followed by authenticated HTTPS with the confirmed initial state.
  The root launcher can separately complete a volatile boot publication
  whose verified state clone survives and whose retained roles match the
  independent policy, boot record and storage proof. It creates only absent
  runtime files under the lifecycle and state locks. The ARMv5 recovery
  fixture checks held startup, proof independence, retention of unexpected
  entries and partial bytes, exact recovered roles, the original clone,
  authenticated HTTPS and clean withdrawal.
  The stopped RC0 command can also resume a complete empty service-identity
  stage using the previously approved native ID range. It preserves the
  original directory and documents and supports retry after publication
  while the role remains pristine. An ARMv5 ext4 rehearsal across two
  boots verified the original bytes and inodes and refused a live boot
  grant or a different allocation range. A separate stopped-state action
  preserves an incomplete stage before its completion marker. Across two
  ARMv5 boots, it kept the partial document's original bytes and inode,
  refused a live grant and mismatched allocation, and released the staging
  name for a verified fresh provisioning run.
  [Service identity recovery](src/phantowd-api/identityowner/README.md)
  When failed startup retains its control directory, console status can
  report the startup stage from that boot. The unreachable NFS recovery
  campaign requires `startup-nfs-recovery`, fenced ingress and unchanged
  original NFS state before rehearsing the next-boot retry.
  Stopped console status checks the published TLS fingerprint and Samba state
  layout and detects unfinished CHAP provisioning or rotation. It reads
  the published vault without opening its writer or syncing it, and retains the
  evidence for explicit review and leaves startup admission in the supervisor.
  Physical power-interruption qualification remains separate.
  **M1.2a/M1.3a — protected policy observation (host/ARM tested, not admission):**
  a bounded read-only observer/fixed NAS adapter distinguishes empty directory,
  valid current document, pending metadata, invalid/unsupported document and
  unrecognized entries; errors return zero. No sync/init/promotion/deletion/
  reset/lease, Owner admission or HTTP/startup. Empty directory is not NAS
  pristine; valid bytes do not prove acknowledged/durable publication. Format
  incompatibility and corruption are a combined diagnostic, not migration
  qualification. Lock/no-atime/no-follow/current same-filesystem, metadata/
  inotify and cancellation controls pass with whole tagged pinned host/scoped
  race3, Windows and strict2+123. The expanded ARM lane requires47 receipts;
  aggregate raw truncation is preserved and a same-source guest provides all
  complete receipts. **Next:** retain one product state authority across
  classification/admission, complete state-bundle/schema/provisioning/durable
  intent-review semantics, then operator-authorized reconciliation. Never use
  this value as permission or reopen an Owner automatically to erase review.
  **M1.2b — retained read-only policy authority (host/ARM tested):**
  hold the SAME directory/flock/codec/watch across serialized fresh observations,
  reuse the existing collector with confined read cursors and original metadata
  fences. Other writers cannot enter between reads. Drift/uncertainty keeps
  instance review after restoration; copied/serialized handles refuse. Explicit
  observer-only Close has no consumers/leases; close errors retain unattempted
  roots without retry. Controlled descriptor-close faults are not real EIO.
  Whole pinned API vet/unit/store race3, Windows and actual ARM52 receipts/
  strict2+133/unmount/base hash pass at unchanged bounds. No mutation/handoff/
  Owner admission/HTTP/startup. **M1.3b next:** specify durable intent/receipt
  records and recovery identity; interrupted publication without confirmed
  readback remains review. Keep state-bundle/provisioning and qualified physical
  placement separate. A volatile watch/value is never durable boot permission.
  The [proposed operation-evidence contract](src/phantowd-api/internal/revisionstore/RECOVERY-DESIGN.md)
  separates local commit records from client response delivery. It is a design,
  not an implemented journal or approved admission protocol. Implement in order:
  **M1.3b.1/b.2** private NAS-only strict record comparison now exists with host
  and required ARM fixtures; it grants no I/O, recovery or boot authority.
  **M1.3b.3** initial retained read-only six-role NAS evidence collector exists;
  fixed header/current/pending/intent/receipt/base roles retain the original
  root/lock/watch without mutation or Owner admission. Linux refusal/lifetime
  tests and optional generated-media ARM fixtures cover foreign UIDs and real
  same-device/different-device bind crossings with retained review/exclusion.
  Complete in-flight mutation/media and product fault coverage remains open;
  **M1.3c** latest-operation retention and six-role staging are adopted. A private
  fixed-role publication primitive and pure exact-pair record encoder exist;
  private capture, event fence and an ordered confirmed-NAS Owner exist.
  Disposable NFS consumer composition checks real activation/reapply and the
  matching ordered-operation receipt after verified shutdown. Complete
  transition validation, watch accounting and every interrupted boundary remain;
  **M1.3d** explicitly authorized reconciliation; **M1.2c** complete boot bundle.
  The NAS bootstrap can borrow an already-open policy-directory grant from a
  future supervisor and retain the same lock and watch through confirmation.
  The NFS reboot fixture uses this path. Host tests exercise a replaced
  pathname, caller closure and unsafe grants.
  An explicit RC0 management supervisor opens the policy, credentials and TLS
  from one admitted local ext state root. It starts one non-root API for the
  confirmed policy lifetime and releases authority after the child stops.
  The early boot handoff binds the selected mount and directory inode, an
  independent policy confirmation and the expected TLS fingerprint in a
  protected runtime record. The QEMU launcher exercises the handoff on
  generated ext4 media. The RC0 BusyBox init hook consumes a fixed protected
  handoff directory, starts the supervisor after admission and waits for
  verified stop. The default console boot remains available when no handoff
  is staged. The trusted launcher can publish and withdraw the volatile
  handoff from admitted descriptors, with an independent policy confirmation
  and a pinned certificate. Withdrawing releases only the mount clone.
  An explicit repeat publication can finish a complete interrupted preparation
  after rechecking the original mount and exact independently confirmed roles.
  Incomplete, mismatched and legacy stages stay available for review.
  An admitted supervisor exit outside verified init stop retains the protected
  boot-local control directory. The init lifecycle refuses to confirm stop,
  restart management or withdraw the grant after that exit.
  A remaining runtime directory also requires review if the control directory
  is absent. Init preserves the grant and refuses to confirm teardown.
  Withdrawal keeps separate states before and after detaching the verified
  mount clone. An explicit retry can resume an interrupted detach or finish
  clearing fixed volatile roles after detachment. An unexpected role requires
  review. The original state mount and its contents remain available.
  From a root console, `/etc/init.d/S51phantowd-management status` reports
  `state=waiting-for-grant` before boot admission, `state=stopped` with a
  published handoff and no supervisor, or `state=ready` after the active
  supervisor confirms readiness. Readiness reports startup acknowledgement.
  Use the authenticated dashboard to check the individual services.
  Interrupted staging or an unconfirmed control channel yields
  `state=review-required`. The command exits zero after reporting an
  observation and returns an error if it cannot acquire the lifecycle lock.
  For `review-required`, stderr distinguishes unconfirmed staging, an
  unconfirmed grant, an unverified control directory and a supervisor that
  did not acknowledge readiness. The diagnostic uses fixed labels.
  A policy save that reaches reconciliation also reports
  `policy-reconciliation-required`. The management listener retains HTTPS
  authentication and the original console stop authority until the operator
  stops the supervisor for offline recovery.
  Status and startup verify the published policy bytes against the digest
  in the published boot record. A readable policy with a different digest
  requires review before launch. The console can inspect state media and the
  update journal when the policy or protocol approval is unavailable. These
  observations require the protected boot record and matching mount identity.
  The ARMv5 fixture checks all four states through the init hook, including
  interrupted staging, an unsolicited supervisor exit and unprivileged refusal.
  The root console can also query `state-media` through the same init hook
  while management is stopped. It checks the published mount and inode
  before reporting free blocks, inode exhaustion or read-only state.
  Explicit RC0 management provisioning validates independent policy, TLS and
  administrator inputs before staging on an already admitted local ext parent.
  It publishes all three management roles together and retains interrupted
  staging for review. The same entry point supplies the original management
  state in the ARMv5 management, SMB and NFS boot fixtures. The platform
  launcher can also publish the init grant directly from the provisioned child
  of its admitted parent after independently confirming policy, TLS and any
  registered storage approval. This path checks the initialized administrator
  state and binds the actual boot-local mount and inode.
  Physical placement, complete state-bundle admission and recovery remain open.
  Missing/mismatched evidence never authorizes replay or service startup. The
  complete state-bundle namespace, admission and durable-review recovery
  require explicit decisions before the respective
  mutating implementation. Existing Store/Owner semantics remain unchanged.
- **M1.3 — Recover interrupted operations.** Extend current journal semantics
  to an explicit review/reconciliation workflow. An intent plus missing reply
  does not imply failure or success. Preserve orphaned publications; compare
  fresh observed state before any authorized recovery. No blind replay/deletion.
  The stopped RC0 console can distinguish a published NAS policy missing its
  receipt from surviving pending evidence, and check the matching receipt after
  explicit confirmation. It observes the original state under the withdrawn
  boot fence and omits the policy contents. The ARMv5 restore recovery fixture
  checks all three observations and refuses review while the boot grant is live.
- **M1.4 — Qualify filesystem durability.** Exercise write, rename, file/directory
  sync, ENOSPC, read-only storage, corrupt/truncated files, replacement/symlink
  attacks, concurrent writers and process exits at each durable boundary.
  Clean reboot and process exit are not power-loss guarantees.
  **M1.4a — abrupt policy writer (native/ARM fixture-tested; not complete):**
  a test-only child holds the actual revision-store lock while its parent
  confirms exclusion, then sends SIGKILL at seven write/sync/close/publication
  boundaries. Reopening returns the exact old/new nonempty SMB/NFS policy,
  never staged or mixed components; pending evidence survives observation,
  stale commits refuse and explicit subsequent commits succeed. Three native
  Linux race-enabled repetitions and whole tagged API vet/race tests pass.
  That original native campaign uses tmpfs regular files without mounts/devices;
  production code and firmware inputs are unchanged. Its result was not ARMv5/EX4
  execution, real ENOSPC/read-only-media qualification, power interruption,
  selected state-medium durability or an implemented reconciliation workflow.
  The optional `support/test-revisionstore-media.ps1` follow-up now executes
  both SMB/NFS and SMB/NFS/iSCSI profiles on synthetic ARMv5 ext4: all14
  interruption stages pass in two consecutive snapshots. Exact old/new policy,
  pending evidence, live lock and signal-exit checks are unchanged. This extends
  process-interruption qualification, not sudden-power-loss evidence.
  **M1.4b — actual full/read-only media (ARM fixture-tested; not complete):**
  the same generated32-MiB ext4 lane requires real zero-available-block
  exhaustion and read-only remount, failed owned Commit/sticky review, retained
  exclusive lock, refusal after space/mount restoration and exact confirmed
  three-protocol state after explicit fixture close/reopen with no consumers.
  Pending evidence remains. A bounded fresh-file tail fill fixes the harness's
  disproved assumption that one growing file's ENOSPC implies a full filesystem;
  no production error behavior or zero-space predicate is relaxed. Two actual
  guests, pinned host vet/unit/race3, Windows checks and strict2+64 pass.
  This does not complete M1: product provisioning/placement, durable review,
  power-loss/cache-flush/failing-device tests and operator recovery remain.
  The RC0 TLS rotation fixture also requires a real `ENOSPC` refusal from
  the packaged provisioning command on its generated ext4 disk. It compares
  the original identity inode and bytes, checks the empty staged role, then
  verifies explicit retention and HTTPS with the original administrator
  and certificate before a normal rotation. Both attempts now run against
  full ext4 media. Recovery retains the two original stage inodes in
  separate bounded slots and authenticates with the original certificate.
  Both clean build lanes require this evidence before publishing their
  comparison receipt. The three-boot verifier also binds the certificates
  to the order of those events.
  A separate ARMv5 boot uses a disposable ext4 state disk with a small inode
  count. It verifies authenticated management status during real inode
  exhaustion with blocks still available, after a read-only remount, and
  after restoring write access and allocation. It checks the original policy
  bytes and requires a clean unmount.

**Start in:** [admincredentials](src/phantowd-api/admincredentials/README.md),
[fileservicestore](src/phantowd-api/fileservicestore/README.md),
[identityprovision](src/phantowd-api/identityprovision/README.md),
[identityowner](src/phantowd-api/identityowner/README.md).

**Done when:** restart never invents ownership or loses the last confirmed
revision; ambiguous work is visible and cannot auto-run. Demonstrate recovery
on disposable QEMU media, then on the selected physical state medium.

## M2: Native identities and Samba credentials

**State:** native identity libraries are tested; the M2.3 Samba CLI patch is
merged and passed exact-head hosted ARMv5 QEMU and Stage B3 checks. M2.4
implements disabled-first enrollment, disabled password assignment, and
separate revision-checked enable/disable/re-enable under `identityowner`, with
durable intent/result phases and review on ambiguous outcomes. The fixed Linux
executor and internal binary Unix-socket v2 fixture are tested against
disposable Samba state: valid authentication fails before enable, succeeds
after same-SID confirmation, fails for new connections after disable, and
succeeds after a separate re-enable. M2.5 now extends the same journaled
`Disable` operation to revoke the target account's existing sessions and
verify absence in disposable QEMU; uncertain execution becomes review-required
without replay. This can interrupt active transfers. Open-handle/durable-
reconnect semantics and product integration remain unqualified.
A new M2.2
integration starts one root Owner from the QEMU-only init hook and verifies
protected-socket peer checks, process restart and listener drain before Owner
close. Its authority and Samba state are fixture-only; it does not provide
product startup or persistence. The fixture validates the pinned Samba
configuration before initializing Owner state and proves a missing config and
a `testparm`-rejected config are rejected without side effects. The
current-source QEMU smoke also exercises a revisioned registry desired-state
round-trip `disabled -> enabled -> disabled` (revisions 2 -> 3 -> 4) after the
listener drains.
The native identity journal remains unchanged; no Samba child journal,
authentication mutation, or service activation occurs. The process-restart
fixture deliberately resumes after `group-confirmed` and before Unix-user
creation. These are internal library/QEMU contracts, not account APIs.
The credential-free JSON v1 protocol remains unchanged. HTTP authorization
binding, retirement, operator recovery, live revocation integration and
hardware qualification remain open. Live session revocation is qualified in
the QEMU fixture.
The RC0 console can rotate one provisioned Samba credential after verifying
management is stopped and the boot grant is withdrawn. The isolated worker
performs a revision-checked disable, replacement while disabled and explicit
re-enable. A stopped-only backend cannot stand in for live session revocation.
Initial Samba provisioning can also be confirmed again after the empty
directory has been published. The command keeps the original directories
and refuses a boot grant, an additional stage or data in either Samba role.
An ARMv5 ext4 rehearsal checks the original directory inodes across boots,
then verifies refusal and the preserved contents after both roles hold data.
The stopped console now identifies an absent, staged-empty, published-empty
or populated layout before an operator attempts recovery. It also reports
conflicting stages or unsafe role bindings for review. The inventory reads
only the fixed layout and checks for the presence of entries in the roles.
[Samba state recovery](support/REPRODUCIBILITY.md#recheck-the-samba-credential-rotation)
The stopped console can inspect a provisioned account's Samba journal
against the identity registry and Unix journal. It reports an interrupted
operation's phase and revision and any retained stage without opening the
ordinary Owner. The SMB fixture tests this before a normal rotation and
requires the original journal and stage bytes to survive the inspection.
The normal two-guest SMB run drains the first daemon, rotates its existing
account and starts again from the same volume. The old password is refused at
login, and the replacement reads the prior file through the original share.
The client also checks allowed and denied reads under the retained ACLs.
**Depends on:** M1; M3/M8 supply storage/import exclusions.

- **M2.1 — Complete allocation inventory.** Reconcile local Unix accounts,
  reserved/tombstoned IDs, imported ownership and offline-volume reservations.
  Missing inventory must block allocation. An empty QEMU fixture is not proof
  that a real NAS has no external ownership. Keep immutable identity IDs
  independent of display names; define rename and group-membership semantics.
- **M2.2 — Deploy one authority.** Provision protected paths/socket through an
  explicit startup contract; enforce one writer for Unix/Samba identity state.
  Existing advisory leases do not exclude arbitrary root tools. A QEMU-selftest-
  only prototype now starts a root service at boot, creates fixed `/run` fixture
  paths, binds one `identityowner.Owner` and its trusted SMB backend at open,
  and serves only the protected AF_UNIX router (no HTTP). ARMv5 QEMU verifies
  non-root API UID admission, rejection of a different UID even when DAC permits
  socket access, operation state across process restart, and listener drain
  before Owner close. Current-source smoke additionally round-trips the
  registry's internal desired service-account state disabled→enabled→disabled
  at revisions 2→3→4 after listener drain; the native creation journal stays
  immutable, no SMB child journal/passdb mutation occurs, and no service is
  activated. The fixture also restarts at `group-confirmed` before the Unix-user
  step. These are library/QEMU-test contracts, not socket, HTTP, or product
  account APIs. This is not production startup: durable state/config
  placement, product boot ordering, readiness/failure policy, crash/recovery,
  installed-service authorization binding and real-device qualification remain
  open. Arbitrary root tools remain outside cooperative single-writer exclusion;
  HTTP must never open root stores directly.
- **M2.3 — Implement disabled-preserving credentials.** Follow the
  [credential integration specification](src/phantowd-api/SMB-CREDENTIAL-LIFECYCLE.md).
  The selected prototype adds root-only
  `smbpasswd --set-password-disabled`, requires `-s`/stdin and an existing
  disabled account, then applies password and disabled state in one SAM update.
  Its Samba 4.22.11 patch applies cleanly, builds, and passes the local ARMv5
  QEMU authentication fixture: replacement remains disabled until explicit
  enable, the old credential is denied, and Unix account files remain unchanged.
  Exact-head hosted ARMv5 QEMU and Stage B3 checks passed; PR #46 merged to
  `develop` as `33df1ed`. Failure/restart behavior, persistent operation
  recovery, tdbsam/password-history, SID/RID binding and single-writer
  serialization remain gates. This is not a product credential service.
- **M2.4 — Journal credential operations.** Enrollment, password replacement,
  enable, disable and retirement have separate authorized intent/result states.
  **Implemented slice:** disabled-first enrollment, password assignment while
  disabled, and separate explicit enable/disable/re-enable actions, through internal
  `identityowner.SMB(id)` methods under the same global lock as Unix identity
  creation. It revalidates the live Unix identity, refuses a pre-existing
  passdb entry, journals create/password/enable/disable intent, confirms the SID
  and disabled state before enable and enabled/disabled state afterward, sends a bounded
  password via backend stdin, and never persists the secret. One fixed backend
  is bound once to the Owner and
  journal at open; the validated config inode stays pinned for the Owner
  lifetime and is closed after active operations drain. Operation calls cannot
  substitute the backend. The base executor now fences every operation before
  its first close and preserves a terminal close error without retry or later
  false success, including empty observations. Real-file fault/concurrency
  regressions pass in ordinary and tagged Linux race tests; separate unmodified
  ARMv5 normal-path campaigns and complete cached image integration pass on the
  combined checkpoint, with all 928 API source/package/archive files and the
  configured strip/installed/image/export bytes independently matched. These
  do not prove injected kernel EIO, native-wrapper teardown, clean-build or
  physical-device qualification, or
  resolution of the independent promotion-blocking timeout.
  Reopened intent becomes
  review-required without command replay. The internal credential-bearing
  version-2 Unix-socket methods, including explicit `enable` and `disable`, are bound to the
  Owner resolver and used only by the disposable QEMU fixture; no HTTP endpoint
  exists; enable and disable are never implicit. M2.5 extends journaled
  `Disable` to account-scoped session revocation and confirms target-session
  absence in QEMU while preserving an unrelated same-IP peer. Uncertain results
  enter review-required without replay; active transfers may be interrupted.
  The executor is exercised in local QEMU using only disposable
  passdb/config state; it is not yet wired to product startup or persistent
  Samba state. The local Owner now permits an in-process read-only `Review`
  only for `review-required` operations. It verifies the current Unix identity
  under the Owner lock, reads a validated redacted Samba observation through
  the bound backend, never invokes recovery or a mutator, and leaves quarantine
  unchanged. On `6ccfa97b`, a disposable ARMv5 QEMU ext4 guest ran 17
  identity Owner, review and snapshot tests on the kernel built at that same
  commit. With a modeled Samba backend, the tests verified the phase and
  identity gates, lock, redaction, unchanged journal, and retained quarantine
  after process restart. The operator-facing authorization and recovery
  workflow remains open.
  [Verified ARMv5 kernel build](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48903615047)
  RC0 can explicitly resume interrupted first provisioning of its empty,
  root-private Samba directory while the boot grant is withdrawn. The
  standard ARMv5 SMB pair requires recovery of the original directory before
  account enrollment, and verifies authenticated file operations and restored
  ACL enforcement through the service. This recovery applies before databases
  exist. Existing database and credential journal evidence remains in place.
  **Still required:** production listener/startup wiring and HTTP-session-to-owner
  authorization binding; a human operator workflow to reconcile or resolve
  review-required state; and production integration/recovery for session
  revocation. Retain tombstones;
  retirement must not silently reassign existing file ownership.
- **M2.5 — Initial pre-JSON boundary (superseded by local QEMU follow-up below).** A disposable exact-
  build QEMU fixture now confirms that disabling an account blocks a fresh login
  but an already-authenticated writer can still complete a write. It holds two
  target sessions and one unrelated same-IP peer, then verifies QEMU-only
  PID-targeted shutdown removes the target sessions while the peer remains
  usable. This is characterization, not a product revocation primitive: this
  Buildroot Samba build has `--without-json`, `smbstatus -j` reports that JSON
  support is unavailable, and the human table exposes only PIDs without process
  generations. PID-only targeting is unsafe for production. Next provide and
  validate a supported generation-bearing inventory/target path; then test
  open handles, reconnect/durable handles, stale observations and uncertain
  command outcomes. Until qualified, disable means only blocking new
  authentication; incomplete revocation must remain pending/degraded. A panel
  logout does not revoke file-service credentials.

  **Intermediate local validation (2026-09-29; superseded by the account-scoped operation below):** At that intermediate stage, the
  tree enabled Samba JSON with Jansson while keeping AD-DC disabled.
  The QEMU fixture validates complete session server IDs and sends only
  PID/unique_id to smbcontrol; two target writer sessions are removed while an
  unrelated same-IP reader remains usable. Disable still allows an existing
  writer to finish a write before targeted shutdown, and denies fresh login.
  This qualifies generation-bearing targeting only in the disposable QEMU
  fixture. This PID/unique-ID targeting experiment was replaced by the
  account-scoped logoff operation below; its intermediate new-login-only
  behavior is not the current contract.

  **Account-scoped backend fixture (local QEMU passed 2026-09-29):** the
  trusted backend disables the passdb entry, reads a complete JSON session
  inventory, sends one `smbcontrol smbd logoff-user <unix-name>` if any target
  sessions remain, then requires two complete inventories without that user
  within five seconds. Malformed status, command failure, cancellation or
  timeout returns uncertainty; the already-journaled `Disable` enters
  `review-required` and is never replayed. Only read-only status verification
  may poll. QEMU verified two target sessions disappear, a new login is denied
  and a same-IP peer remains usable; the pre-disable active write was confirmed.
  Disabling can interrupt in-flight transfers. EX4 state placement, open-handle
  and durable-reconnect semantics remain unqualified.
- **M2.6 — Add account API/UI only after the backend.** Authorize typed account
  IDs and revisions; reject caller-selected UIDs, paths, shells and executables.
  Read status after uncertain replies rather than resubmitting mutations.
  The RC0 dashboard and authenticated HTTPS account review show the desired
  registry and the last Unix and Samba journal decisions. The read uses the
  supervisor's admitted identity Owner and surfaces interrupted intents for
  review. Two disposable ARMv5 guests exercised real SMB traffic and verified
  the dashboard endpoint before and after stopped password rotation. Both
  reads matched the recorded revisions and refused anonymous access.

  The authenticated Samba session census uses the admitted daemon's status
  worker and matches every recorded session to the admitted Unix identity.
  The ARMv5 pair observed one writer session and zero peer sessions, then
  zero writer sessions and one peer session with the writer disabled.
  Incomplete or ambiguous evidence reports unavailable. The counts
  describe recorded sessions, including any disconnected records.

  The same ARMv5 pair verified a generation-qualified Samba control ping
  through the admitted daemon's private messaging socket before and during
  rotation. The supervisor matched the kernel lock owner, socket and reply
  to the retained daemon.

  The root console can disconnect the active sessions of one admitted
  account at the expected identity registry revision. In the ARMv5 replay
  of source `70a67aca`, Samba removed both target sessions, preserved the
  original peer session and file access, and accepted a fresh login for
  the target. Stale revisions and unknown account IDs were refused. The
  Samba account journal kept its revision.

  The dashboard can now disable Samba access through the admitted
  supervisor. The operation records intent, blocks new authentication,
  revokes existing sessions and confirms the journal after checking the
  original daemon and complete post-operation account evidence. In the
  ARMv5 replay of source `4f96ce13`, both target sessions closed, fresh
  target authentication was refused, and a peer from the same IP read
  again on its original session. The journal reached revision 15.
  Anonymous requests, missing CSRF, stale revisions, unknown account IDs
  and replay of the original request were refused. A host test preserved
  the NFS identity proof across the verified journal change, and another
  kept management reads available after an interrupted HTTP exchange.
  Source `c407f3e1` also passed a live disable in the ARMv5 mixed fixture.
  The original NFS mount performed another fsynced write, and the original
  iSCSI socket wrote, flushed and read both LUNs after the Samba account was
  disabled. The supervisor still reported all three services admitted,
  verified the stored data and released the original resources on drain.
  Exact EX4 qualification remains open.

  An ARMv5 guest pair at `96d7af6c` reproduced the disk state left after
  publishing a disable intent. The ordinary init hook retained the
  journal as review-required at revision 9. Authenticated HTTPS reported
  the two account rows and the held Samba service. Anonymous reads were
  refused, the data volume stayed unbound, and the passdb matched its
  pre-start bytes. The guest then stopped and released the original
  state roles. This test used a disposable copy of the verified RC0
  root with the candidate API.

  The stopped console replay at `7b99784e` compared both quarantined
  journals with the original passdb after withdrawing the boot grant.
  It observed the same enabled entry and the same disabled entry,
  refused a stale revision and preserved both journals and the passdb
  byte for byte. The observations leave the journals in review.

  The ARMv5 pair at `782befa6` ran an explicit stopped password reset
  for the already-disabled entry. The reset refused the enabled peer
  and a stale revision, retained the target identity and settled it
  as disabled at revision 17. A separate enable reached revision 19.
  The client refused the previous password and used the new password
  to read the original file. Management then stopped, released the
  storage and both guests exited. The replay used the same API bytes
  as the initial attempt, which reached the client read but exhausted
  the fixture budget during the added shutdown.

  The ARMv5 pair at `2c3d6f92` also recovered the entry that remained
  enabled after the interrupted operation. The stopped console confirmed
  the original SID, disabled the entry and left the journal in review.
  It refused the stale revision and the repeat at the current revision
  changed no state. The explicit password reset then preserved the
  disabled entry. Ordinary startup admitted Samba again, kept that
  account's login blocked, and the separately enabled account could
  read the original file. Both guests shut down and released storage.

  The ARMv5 pair at `c2d00446` ran the reviewed peer reset through the
  ordinary maintenance init hook. It refused a caller without a foreground
  terminal and a mismatched confirmation, and compared the retained
  journal and passdb after the refusals. The guest masked both prompt
  entries and restored the terminal settings. The matched password
  settled with the peer still disabled. The candidate API and init hook
  ran in a disposable copy of the verified RC0 image.

  RC0 can reopen the original Samba policy during a stopped password
  rotation when the settled journal and retained passdb agree that the
  account is disabled. A disposable ARMv5 pair used the normal init hook,
  confirmed both the previous and replacement passwords were refused,
  and read the original file from an unrelated account's share.

**Start in:** [serviceaccounts](src/phantowd-api/serviceaccounts/README.md),
[unixidentity](src/phantowd-api/unixidentity/README.md),
[identityexec](src/phantowd-api/identityexec/README.md),
[identityrpc](src/phantowd-api/identityrpc/README.md), and the M1 packages.

**Acceptance:** real guest clients cannot authenticate during disabled enrollment
or replacement; after explicit enable only the intended new credential works.
An explicit disable must also revoke that account's existing sessions and verify
absence while preserving unrelated accounts, including a peer from the same IP.
Ambiguous control/verification results must enter review without replay; document
that in-flight transfers can be interrupted. Test stale revisions, unknown IDs,
concurrent requests, owner restart, lost replies, command failure and orphaned
intent. Open-file/durable-reconnect semantics, hardware durability and imported
identities remain separate gates.

## M3: Complete storage discovery and volume lifecycle

**State:** readers/probes/guards exist; complete resolver and mount lifecycle
are missing. **Depends on:** M1; M7 for hardware.

- **M3.1 — Define complete discovery.** Enumerate eligible devices from trusted
  kernel observations; bind open descriptors to the observed generation and
  inventory. Distinguish excluded, absent, unreadable and ambiguous devices.
  An unreadable candidate makes the relevant assessment incomplete, not unique.
  The read-only API marks every enumerated whole-disk node sharing a valid
  SCSI VPD serial or NAA WWN as `ambiguous`, without returning raw values.
  It rechecks fixed metadata and disk generations before publishing an
  all-or-error schema-v2 snapshot. Partition entries expose `parent_name`,
  `parent_major`, and `parent_minor` as current topology only; parent diskseq
  remains internal, and these values are not stable identity or authorization.
  `OpenObservedBlockSources` is a separate fixed-path opener that accepts only
  kernel names plus major/minor/diskseq from its caller, opens fixed `/dev`
  paths read-only/no-follow, validates major/minor and `BLKGETDISKSEQ`, and
  cleans up every partially opened descriptor on failure. The complete-set
  matcher rejects omitted, extra, duplicate, or reused sources and orders the
  validated set. The storage collector internally resolves each partition to
  exactly one observed whole-disk sysfs target and rechecks that link; the
  relation is exposed only as the schema-v2 partition-parent tuple. The QEMU
  fixture now detects mounts on a selected virtual disk or its directly
  observed partitions. This is fixture coverage only. The implementation
  also validates bounded, reciprocal sysfs `holders`/`slaves` links against
  the complete inventory and
  follows transient slave/partition-parent links when correlating mountinfo to
  a selected disk. A generated host test covers a synthetic
  disk-to-partition-to-MD-to-device-mapper chain and a multi-member MD mount.
  The new QEMU-only fixture creates a real RAID1 from two generated virtual
  disks, formats it with a synthetic ext2 UUID, mounts it read-only, verifies
  both backing disks are attributed (and an unrelated disk is not), then
  ordinarily unmounts and stops the array. It is isolated to the QEMU profile;
  it does not instantiate a guest device-mapper chain, prove global unmounted
  state/exclusive access, or qualify production discovery. The prior code
  commit `2059a93` passed exact-head host and ARMv5 QEMU CI
  (`36302718909`, `36302718920`). PR #41 points at `ac016b9`; exact-head host,
  QEMU and compile-only CI passed (`36340076242`, `36340076246`,
  `36340076277`). Those runs do not validate the local follow-on branch
  described below.
  The local follow-on branch adds an internal `completeObservedBlockDeviceSet`
  bridge: only a collector-produced, in-memory inventory with private
  completion evidence is accepted, all whole-disk generations are emitted in
  inventory order, and no caller-selected name list is accepted. Its internal
  discovery coordinator excludes visible mounts, virtual nodes, active
  MD/device-mapper stacks and removable devices. It refuses active or
  unreadable swap state and mounted Btrfs/Bcachefs/ZFS, opens the full
  read-only candidate set, and then rechecks sysfs, the current process mount
  namespace and swap observations; every partial descriptor is closed on
  error. VPD ambiguity is preserved and missing identity evidence is
  explicitly not considered uniqueness. Host fixtures cover eligibility,
  unsupported multi-device filesystems, complete-set ordering, active swap,
  mutation/replacement, topology cycles and descriptor cleanup. The disposable
  QEMU storage fixture now includes this coordinator and fixed `/dev` opener.
  Exact-head ARMv5 QEMU execution passed in PR #42 run `36364383677` on commit
  `7254555`; the smoke asserts broker/API group separation, `no_new_privs`, zero
  broker capabilities, whole-disk mode `0440`, hotplug recheck, duplicate
  serial/WWN redaction and read-only fixture scope. This qualifies the
  disposable fixture, not production storage authority or EX4 hardware.
  `support/test-api.ps1` passes, including `go vet`, the full Go suite and
  ARMv5 QEMU-tagged cross-compilation.
  **M3.1 is implemented and QEMU-tested, but not product-qualified:** the
  merged code has a dedicated non-root broker,
  read-only whole-disk device rules, a protected peer-credential-checked local
  socket, and an API that receives only bounded/redacted snapshots. The broker
  requires no-new-privileges, zero effective/permitted/inheritable capabilities,
  and no supplementary group beyond the read-only device group; it opens and
  closes the complete eligible candidate set without reading disk contents.
  SysV/mdev startup and the QEMU coldplug/hotplug assertions are implemented.
  Exact-head host run `36364383665` and QEMU run `36364383677` passed on
  `7254555`; the latter completed ARMv5 boot, broker smoke assertions, EX4
  research-DTB compilation, artifact upload and isolated-volume cleanup. PR #42
  was squash-merged to `develop` as `059fa24`. The previous pre-boot marker
  mismatch was corrected before this passing run.
  This point-in-time discovery does not
  establish global userspace or mount-namespace exclusivity and grants no
  content-read, mount, import or mutation authority. Those require separate
  evidence and hard gates, as do stable identity and compatibility.
  Cross-snapshot consistency comparisons also bind valid VPD status to a
  private, domain-separated SHA-256 equality digest, so a serial/WWN change
  cannot pass merely because both observations say `present`. Raw values stay
  in collector-local metadata; neither values nor digests enter API JSON or
  become stable identity. Host red/green coverage and the exact-head QEMU guest
  fixture pass; real EX4 enumeration and product policy remain unqualified.
- **M3.2 — Resolve stable identity.** Correlate device, partition, MD and filesystem
  identifiers; distinguish two descriptors for one object from two cloned
  filesystems. Never prove uniqueness from only the devices supplied by a caller.
  Report bay location separately from logical volume identity.
  The local M3.2a slice observes GPT only: its disk GUID and PARTUUIDs are joined
  to the complete generation-bound kernel partition set by partition number and
  exact start/size. DOS/MBR is unsupported and yields no disk/partition IDs.
  M3.2b classifies repeated disk GUIDs and PARTUUIDs independently as ambiguous
  within the observed GPT-candidate subset; singleton means only "seen once in
  this GPT subset," never globally unique. M3.2c retains the parser's GPT
  partition type GUID privately. M3.2d maps only a small allowlist of common
  GUIDs to generic declaration hints (`efi-system`, `linux-data`,
  `linux-raid-member`, `linux-swap`, and `linux-lvm`); unknown/vendor values
  remain `unknown`. A type GUID/hint is not evidence of contents, a WD role,
  or compatibility. Non-GPT candidates remain explicit
  coverage gaps, so unsupported MBR and no-table candidates cannot be mistaken
  for GPT uniqueness. A host integration fixture verifies duplicate IDs across
  two correlated candidates in a complete discovery snapshot. The QEMU smoke
  exercises the separate protected manual summary endpoint through the real
  broker against two distinct read-only cloned synthetic GPT guest disks and
  verifies duplicate GUID/PARTUUID classification end to end.
  The classifier revalidates canonical, nonzero lowercase disk/PARTUUID/type
  GUIDs and checks generic-hint consistency; malformed private bindings fail
  closed rather than weakening duplicate classification. Desired SMB/NFS
  policy now represents its logical `VolumeID` reference separately from the
  expected `FilesystemUUID` with distinct Go types; this does not imply a
  persistent resolver or physical identity proof. SMB/NFS previews derive
  proposed anchors from that logical ID; the filesystem UUID remains the
  expected lower-layer identity for a future resolver, not a check performed
  by the renderer. No anchor is provisioned and no mount/export authority is
  added.
  These observations are private and excluded from JSON; they confer no
  persistent identity, mount, import, compatibility or write authority. A
  separate authenticated, CSRF-protected manual `POST
  /api/v1/storage/gpt-observation` now invokes the trusted broker's fixed
  `observe-gpt` operation. It does not run during page load or ordinary storage
  refresh; those remain sysfs-only. The helper reads first-sector partition
  metadata and valid GPT headers/entry arrays only, never filesystem
  signatures, partition contents or file data. Exact generation-bound
  candidates are correlated to the complete current kernel partition set by
  partition number/start/size. The API receives only candidate/GPT/partition
  counts, coverage and duplicate counts; disk GUIDs, PARTUUIDs, geometry,
  kernel names and paths stay in the broker. MBR/DOS, other partition schemes
  and candidates without a valid GPT table remain explicit coverage gaps.
  The HTTP and broker each admit at most one GPT observation, and the broker
  retains one additional worker so ordinary inventory can remain available.
  Bounded request deadlines and redacted error handling return no partial
  result, but kernel uninterruptible I/O can outlive the timeout. Host/API
  tests, generated regular-image C tests, ARMv5 API-test cross-compilation and
  an ARMv5 helper link against the cached Buildroot sysroot/libblkid pass
  locally. A smoke-only local ARMv5 QEMU overlay also passed: it rebuilt the
  API and helper into a disposable rootfs copy, issued the authenticated
  explicit POST through the guest broker, observed two distinct cloned GPT
  disks/partitions, and verified duplicate counts plus summary-only redaction.
  The subsequent local integration run on `1358202` passed the Buildroot
  image/package integration, ARMv5 QEMU smoke and state-reboot fixture; artifact
  SHA-256 checks passed. It reused the existing fixed Buildroot and compiler-cache
  volumes, so independent clean-room reproducibility is still open. A later
  current-source API overlay on `0f2e44e` also passed QEMU smoke and the separate
  two-boot state-reboot fixture over cached kernel/packages; this is not a clean
  Buildroot rebuild. Hosted CI and EX4/product qualification remain pending.
  Keep raw IDs out of
  HTTP, MBR unsupported, and mount/import/repair/write authority absent.
  PR #44 merged the first read-only slice: correlate mounted filesystem UUID
  anchors with MD topology and verify the path against a disposable RAID1 guest
  fixture; it also fixes broker per-thread `no_new_privs` initialization. Exact
  host, Stage B3 and ARMv5 QEMU checks passed on head `f7bdc68`, merged as
  `db9fd33`. This does not provide persistent volume IDs, a bay map, a product
  resolver, import/mount authority or EX4 qualification; those remain M3 work.
  **M3.2e — mounted-root census (partial; locally tested):** a private Linux
  collector derives all eligible ext2/3/4 filesystem-root anchors from the
  complete current-process mount table, not a caller-selected subset. Explicit
  exclusions cover process root, subtrees, unsupported filesystems and
  zero-major devices; zero-major is not proof of non-block backing. Unknown
  nonzero devices, stacked mountpoint ambiguity or more than64 scoped roots
  refuse the entire observation. Fixed descriptor-based root observations are
  repeated and bracketed by complete sysfs/MD and mount-table observations.
  Private mountinfo ID/root retention detects same-path/device remount or
  subtree changes without confusing those IDs with statx unique mount IDs.
  Whole native vet/race, Windows preflight and actual ARMv5 existing MD/two-boot
  fixtures pass; seven base artifacts remain unchanged. No block node or file
  data is read, state written or product/API operation added. Next: join complete
  observations to an explicitly specified persistent VolumeID/compatibility
  authority and production roster. Do not convert this point-in-time census
  into qualification, global-use proof, an automatic import/mount or a lease.
  **M3.2f — scoped desired-volume review (partial; locally tested):** privately
  join validated desired VolumeID/expected UUID claims to the complete mounted
  census, never infer a persistent ID or select a pathname. Same-device root
  aliases count as one object; distinct devices with cloned UUIDs remain
  ambiguous. Missing/unclaimed objects and unresolved scoped physical-disk
  evidence remain explicit. Validate the full topology and independent original
  root observations before any desired subset, including empty policy. Native
  RED/GREEN checks cover changed derived UUID/unique mount IDs, and aliases,
  clones, incomplete input, ordering and16/64 bounds pass. Whole native race,
  Windows and actual ARMv5 existing MD/two-boot overlay pass; original base
  artifacts unchanged. No I/O, HTTP, persistent registry, qualifying token,
  Owner construction, mount/import or activation. Next authority still needs
  an explicit durable identity/compatibility contract, not a singleton UUID.
  **M3.2h — explicit full-census freshness (partial; locally tested):**
  validate the entire previous mounted-ext census before root observations,
  recollect through the fixed complete reader and compare scoped coverage,
  complete mount/storage snapshots, MD bindings and independent root metadata.
  Reject missing metadata, cancellation and changes even in unclaimed/excluded
  scope; ignore collection timestamps, not identity. Native cases cover empty
  and64-root scopes, corrupt prior records and drift. Whole pinned Linux race,
  Windows preflight and actual ARMv5 existing MD/two-boot overlay pass on
  `616579f`; the guest rejects coherent stale mount-ID and MD-UUID observations
  while accepting unchanged metadata. Base artifacts remain unchanged; this is not a
  retained lease, sticky Owner, persistent registry, global-use proof or service
  authority. M3.2g is the separate protected-registry contract below.
  Follow-up`fe1e855` extends the existing disposable MD fixture with actual
  ordinary unmount/read-only remount; ARMv5 standard smoke confirms absent/stale
  refusal, changed unique mount ID and fresh-census acceptance. Windows/native
  checks pass. Development-engine shutdown interrupts the original full overlay;
  after approved restart, unchanged API/runtime inputs rebase as`e22199b` on
  integrated PR80, and the remaining contracts plus actual standard ARMv5/
  two-boot overlay pass. Independent source/base hashes agree. This is local
  cumulative acceptance only; no production/physical authority is granted.
  **M3.2g — protected registry observation (partial; locally tested):**
  internal versioned explicit-ID/expected-UUID model with strict bounded JSON,
  canonical shareconfig validation and no writer/adoption. The Linux reader
  retains a trusted directory descriptor/shared flock, binds its effective
  owner once and accepts only fixed single-link0600 `volumes.json` beneath a
  private0700 directory, without symlink/cross-mount fallback or atime updates.
  Bracket file/directory metadata, refuse uncertainty and return immutable
  nonserializable provenance. Private pure reconciliation reuses full census
  validation and explicit scoped alias/clone/missing results, never a chosen
  mountpath or lease. Acceptance: strict model, actual Linux permissions/race/
  lock/lifecycle and complete resolver tests; existing ARMv5 disposable MD plus
  fresh tmpfs registry fixture, then whole standard/two-boot overlay all pass
  locally with the pinned image and existing two volumes; base artifacts remain
  unchanged. This is not clean/hosted/physical qualification. No product
  state placement, registration, root service, HTTP, mount/import or activation.
  Next: specify stronger backing identity/global-use/compatibility and recoverable
  registration separately; a UUID expectation is not durable physical identity.
  A private scoped backing review now distinguishes physical disk/partition,
  MD device/partition/stack and other block stacks after whole-census validation.
  Aliases count once, cloned/missing claims select no backing and unresolved
  physical evidence remains explicit. Whole local native race and actual ARMv5
  standard/two-boot fixtures pass, including the actual two-leaf MD array.
  Schema1 and authority stay unchanged; observed topology is not an expected
  durable backing selector, RAID health or WD compatibility qualification.
  The private policy-binding follow-up now compares validated atomic SMB/NFS
  policy with protected registry claims and the complete scoped census, requires
  exact ID+UUID agreement and retains separate revisions/reference counts.
  Unknown ID, conflicting backing, missing/cloned/unresolved scope and invalid
  split policy cannot become usable/planner evidence. Whole Windows/Linux race
  and actual ARMv5 standard/two-boot overlay pass locally; no registry writer,
  product state, HTTP, mount/import or service activation is added.
  **Reader-bound recheck (partial; locally tested):** a private origin and full
  file/directory stamps bind snapshots to one Reader. Retained nonblocking
  inotify mutation history closes a reproduced rapid same-byte/permission/
  directory ABA gap where full metadata remains identical. Recheck serializes
  with Read/Close and refuses zero/foreign/reopened/stale snapshots. Watch loss,
  overflow or64KiB drain exhaustion invalidates the Reader without retry;
  metadata-only fallback is forbidden. Whole Windows and pinned Linux tagged
  vet/race pass; actual ARMv5 standard/two-boot overlay verifies restoration
  refusal with unchanged base artifacts. Native synthetic overflow/drain tests
  do not claim actual kernel overflow reproduction. No schema/writer/HTTP,
  retained storage lease, global-use qualification, mount/import or activation.
  **Registry/census composition (partial; locally tested):** an internal
  collector takes one protected Reader and validated desired policy, observes
  registry plus the complete mounted-ext census and computes existing policy/
  backing reviews from that same pair. Recheck the entire census and original
  registry before returning; cancellation, restored registry mutations, root,
  excluded/unclaimed scope drift or reader closure return no partial result.
  Whole Windows/pinned native tagged race and actual ARMv5 standard/two-boot
  overlay pass, using the existing MD/tmpfs fixture and unchanged base. This
  sequential bracket is not an atomic/global snapshot, continued freshness,
  retained lease, compatibility qualifier or activation/planner authority.
  No writer, product startup, HTTP, mount/import or new privilege is added.
  **Explicit claim persistence (partial; locally tested):** the normal Linux
  registry writer reuses revisionstore's retained-directory/CAS/atomic transaction
  engine. Existing ID/UUID pairs cannot be removed, renamed or rebound; appends
  require validated explicit claims. Native real-file/race3 and whole API tagged
  vet/race, Windows and ARMv5 cross-compilation pass. The existing guest fixture
  now uses the writer; execution on this changed head remains pending. No product
  bootstrap, registration UI/CLI, adoption, physical identity or mount authority.
  RC0 offline resumption accepts independent canonical approvals for the
  current registry and its complete staged successor. It requires the existing
  intent and retains the original staged inode through publication. A separate
  confirmation keeps service startup fenced until the successor is approved.
- **M3.3 — Gate compatibility and mounting.** Define a per-layout/filesystem
  allowlist with evidence. Inspect before assembly/mounting; journal replay and
  automatic MD actions can write even during a supposedly read-only assessment.
  Unknown signatures, mixed generations and degraded cases require refusal or a
  separately qualified policy, not best-effort mounting.
  Static review of WD 2.13.108 also found a RAID1 monitor path that may remove
  fault-marked members and attempt to add expected-but-unlisted partitions using
  SATA-connector mapping to current `/dev/sdX` devices. The extracted runtime
  mapping values and invocation schedule are unavailable, so no bay-move
  outcome is claimed. Migration discovery must not run this implicit repair
  policy; member removal/re-add/resync needs its own explicit, qualified workflow.
  The host-only `phantowd-lab inspect-storage-image-set` now correlates bounded
  GPT, ext, MD v1.2, MD v1.0 and MD 0.90 metadata across up to four supplied
  regular-file images, detects duplicate disk/partition/filesystem identity fingerprints,
  and withholds cross-image conclusions when any GPT input is invalid. It
  reports mixed filesystem/array signatures and inconsistent or incomplete
  metadata for review (including ext state not marked clean, errors, unknown
  state flags, or journal/orphan recovery indicators, independently of the
  raw clean bit); even a clean `metadata-observed` result remains
  `wd_compatibility=unqualified` and cannot authorize migration, assembly or
  mount. The host inspector's ext schema2/image-set schema3 correction has
  actual parser/CLI RED-to-GREEN evidence, complete Windows/pinned Linux tests,
  and a focused MD/ext2 QEMU consumer check using an earlier audited base.
  The orphan indicators remain bounded superblock observations, not validated
  chains, recovery, new firmware qualification or physical-disk compatibility.
  Static review of the extracted stock installer found data-array
  creation paths using MD metadata 1.0 (root-array paths use 0.90); the generic
  host inspector now reads and compares 1.0 components from offline images. This
  advances format observation only, not WD layout qualification. A dedicated
  local ARMv5 QEMU fixture now creates GPT on two 32 MiB disk images in tmpfs,
  then uses mdadm to create MD v1.0 RAID1 on partition 1 of each. The host reads
  both GPT images, validates each selected partition and reconciles the
  checksummed metadata as a set, requiring complete active-role coverage and
  unchanged parser inputs. The bounded firmware parser and complete trusted
  coordinator now run behind fixed storage-broker operation `observe-md-v1.0`.
  The broker performs full candidate discovery, GPT-to-sysfs correlation,
  generation-bound O_RDONLY opens, parser reads only on GPT-declared Linux RAID
  partitions, and storage/mount/swap rechecks before and after reading. Its
  client sends no path, device name or selection; the response contains only
  validated counts, redacted coverage/status and fixed limitations. Protocol
  v3 strictly validates this payload; no MD HTTP endpoint or automatic scan was
  added. The block-reading provider is compiled only in the Linux QEMU test
  build; normal firmware builds contain a fail-closed unavailable stub, so a
  local broker request cannot trigger MD reads on an EX4. The focused ARMv5
  QEMU fixture starts the non-root broker after mdev
  coldplug, writes MD metadata only with mdadm to two tmpfs-backed synthetic
  members, stops the array, then runs a separate API-UID client. It requires two
  GPT candidates, two RAID partitions, one metadata-consistent array and
  complete active-role coverage. The broker operation itself reads no
  filesystem content and does not assemble or mount. Host tests cover incomplete, conflicting, divergent and ambiguous
  sets. The host parser then reads the same two regular files read-only,
  extracts each exact GPT partition range to another temporary regular file,
  and also runs the standalone `inspect-md-v1.0-component-set` comparison;
  source and extracted-component hashes must remain unchanged. This validates
  broker isolation and generic parser agreement against a mdadm-authored
  synthetic sample, not an EX4 disk or WD layout. The same focused local
  wrapper now also runs a separate M3.4 stage: it formats only the disposable
  MD array as ext2, stops it, reassembles it read-only, mounts ext2 read-only,
  and passes the live Owner observation into a planner snapshot. This passed on
  the 2026-10-01 working tree based on `74ca3f9`; it is not exact-head or
  hosted-CI evidence. The host whole-image check reports the expected shared
  ext UUID as review while MD metadata remains consistent. A
  sanitized corpus of exact EX4 data-disk layouts and an evidence-backed
  allowlist remain required. Linux host regressions now inject storage-
  generation, mount-inventory and active-swap changes after GPT observation
  and during MD reads: pre-read changes prevent the MD parser from running;
  changes during a set read discard the entire result and close every source
  descriptor. An incomplete GPT result set is likewise rejected before MD
  parsing. These test-only observers do not change the fixed production probe.
- **M3.4 — Own mount lifecycle.** Model absent, discovered, rejected, qualified,
  mounting, mounted, unavailable, draining and review-required outcomes.
  Derive the transient mount tuple from trusted observations, not HTTP or an
  arbitrary directory. Revalidate descriptors/generation before handoff. The
  internal `mountowner` prototype now binds one fixed driver and observer,
  consumes one-use qualification, issues directory leases only after mounted
  identity verification, blocks new access during drain, revokes Owner-tracked
  handles after identity change, and sends uncertain mount/unmount outcomes to
  `review-required` without retry or implicit cleanup. Its QEMU-only driver
  pins the source and destination directory descriptors, rechecks that the
  fixed target pathname still names the pinned destination, and attaches the
  cloned mount with Linux `open_tree(AT_EMPTY_PATH)` / `move_mount(EMPTY_PATH)`;
  it has no path-based mount fallback. Deterministic QEMU races replace the
  target after owner preflight, again in the narrow interval after the driver's
  final pathname check but before `move_mount`, and the source after its
  descriptor is opened. The replacement target is never used: in the late
  race the mount attaches only to the renamed, pinned original object, then
  enters `review-required` before any lease is issued. The source test likewise
  uses only the pinned qualified filesystem before quarantine. Linux host tests
  and the current-source local ARMv5 QEMU overlay pass for normal lifecycle,
  overmount/revocation, ambiguous mount/unmount results, filesystem mismatch,
  and all three path-replacement cases. The Owner now also exposes
  `ObserveMountedVolume()`: under the lifecycle lock it revalidates and returns
  a non-serializable tuple for its one active volume. The QEMU service-planner
  fixture consumes this method instead of reading private Owner fields. A
  fixed-roster `MountedVolumeSet` now locks every member Owner in canonical
  target order, revalidates all members, rejects duplicate device/UUID/mount
  identity, and emits an all-or-error aggregate fingerprint/generation. The
  current QEMU roster is one synthetic volume; completeness applies only to the
  roster supplied by trusted construction and does not establish physical
  inventory completeness. The Linux roster adapter accepts only already-mounted
  sources from a trusted supervisor. It revalidates the supplied descriptor
  and authorized UUID, rejects aliases and unsafe target mount propagation,
  and publishes the roster only after verifying every restricted bind. The
  Linux registry admission joins all protected claims to independent
  supervisor grants, including exact mounted identity and physical-disk and
  MD evidence. Complete census checks before and after the bind allow only
  the verified service mounts to appear. It retains the registry read lock
  through service shutdown. An explicitly empty committed registry remains
  dormant. The two-guest ARMv5 NFS test uses this path with synthetic media.
  An interrupted registration now blocks both a new writer and RC0 storage
  admission. Grant publication retains the registry lock and requires the
  exact revision and complete ID/UUID roster before staging. The root
  console can review the stopped registry and distinguish a pending stage
  from an intent without a pending file. It reports the observed revision
  and leaves every recorded file in place. Recovery still requires
  independent approval of the applicable registry bytes.
  Stopped boot status now checks the registry against the grant and
  distinguishes a mismatched source mount from a service target still
  occupied after shutdown. The status command leaves both mounts intact.
  Stopped review and startup match the approved source access mode. The
  mount owner verifies that mode on the detached copy before attaching it
  and preserves read-only access on the service mount.
  Each clean build retains both guest logs for the registry rehearsal.
  The [comparison check](support/REPRODUCIBILITY.md#check-volume-registry-recovery-across-two-boots)
  requires both lanes to record recovery on the same state disk across
  their two boots and binds the logs to the corresponding build inputs.
  A separate stopped-state confirmation can retire the intent of an already published
  registry from independently approved bytes while retaining any pending
  evidence for review. If the registry is still at its approved previous
  revision, a separate stopped operation can preserve the pending inode and
  its intent in revision-specific state-root roles. Entries already retained
  there are preserved, and a repeat can finish an interrupted move. The
  ARMv5 fixture restarts the previous one-volume roster before a separate
  explicit append, then verifies that the preserved evidence survives the
  next kernel boot. The two-boot fixture registers a second synthetic
  volume, reproduces the interrupted intent layout on the state disk and
  checks refusal of stale, incomplete and wrong-UUID approvals. The final
  normal init boot binds both original sources, verifies their distinct files
  and releases both binds on stop.
  A trusted EX4 storage discovery, compatibility and startup provider is
  still pending. A
  `MountedVolumeSet.Acquire` operation now retains leases for every member
  under the same canonical lock set and returns no partial authority: failed
  member revalidation rolls earlier leases back, and uncertain cleanup moves
  the affected Owner to `review-required`. Grouped directory opens are routed
  by logical volume ID; closing the set lease revokes all Owner-tracked handles.
  Linux tests cover multi-member drain blocking and rollback; the one-volume
  current-source ARMv5 QEMU overlay exercises acquire/open/release on synthetic
  ext2. A
  QEMU-only composed fixture feeds the synthetic MD v1.2 identity from the
  separate MD-stack fixture through a fixed M3.4 Owner roster and planner
  snapshot. A separate focused fixture now also composes the MD v1.0 broker
  observation with read-only reassembly/mount and the same Owner/planner path.
  Both prove only fixture bridges, not production discovery. The MD v1.0
  composition passed locally on the 2026-10-01 dirty working tree based on
  `74ca3f9`, not on exact-head hosted CI.
  These tests do not make unmount descriptor-based or establish production
  mount-point ownership. The prototype is not wired to product startup, the
  storage broker, a production qualifier or service handoff; no real NAS/disk
  test is in scope. It does not establish EX4 media compatibility or a
  deployable mount service. M3.4 remains incomplete until trusted production
  qualification, fixed mount-point ownership, service handoff, and operator
  review/recovery are specified and qualified.
- **M3.5 — Handle loss and return.** Stop new dependent access when a volume is
  lost, changed, read-only or unqualified. Never fall back to rootfs directories.
  Reappearance requires fresh identity/compatibility checks; a matching pathname
  or UUID alone is insufficient.
  The local `mountguard.Root` primitive now closes its own retained descriptor
  permanently after a failed identity/state check, so the same guard cannot be
  reused after the anchor reappears; opening a replacement requires a new
  trusted tuple. Host regression and ARMv5 QEMU mount-change coverage passed.
  A separate two-volume ARMv5 QEMU fixture now composes the M3.4 roster lease
  with distinct synthetic ext2 and read-only MD-backed filesystems. When the
  MD mount identity changes, that Owner enters `review-required`, its tracked
  handles are revoked, and the healthy volume's existing group-lease access
  survives. Returning the old MD anchor does not revive it; complete-roster
  reacquisition still fails all-or-error, while the independent healthy Owner
  can issue a fresh direct lease. This is disposable fixture evidence only.
  RC0 now retains and rechecks each independently approved source mount as well
  as its separate service bind. Samba checks this authority and its pinned
  share roots while running. A failed check quarantines ingress and settles
  the daemon in review while HTTPS and the backing data remain available to
  the supervisor. Returning the original source does not restart the service.
  The ARMv5 guest pair exercises a replaced source while the original bind and
  an authenticated client remain live. A second SMB guest pair makes the
  approved source read-only without changing its mount ID or its distinct
  writable service bind. It verifies quarantine, retained writes and
  authenticated management after restoring the source's write mode.
  NFSv3 also rechecks the original
  registered sources during service. On storage failure its firewall drops
  the three RPC ports while retaining the original kernel and export lifetime
  for review. The guest pair verifies a mounted client's failed lookup,
  refusal of new TCP connections and drained stop, preserved writes, and
  responsive HTTPS after the source returns. The normal RC0 iSCSI observer
  uses the same approved mount checks. Its independent containment deadline
  lets the original packet filter quarantine the target even when a check
  exhausts its deadline. The paired ARMv5 source replacement test verifies
  preserved writes on both LUNs, blocked new and existing traffic and
  retained review after the mount returns. A mixed ARMv5 guest pair now
  runs SMB, NFSv3 and iSCSI from the same ext4 source and remounts it
  read-only with the original mount ID and writable service bind intact.
  It verifies that new connections to all three services are blocked,
  an uncached lookup on the original NFS mount fails and a READ on the
  original iSCSI socket times out without reconnecting. After the source
  returns to writable, review stays latched, the original writes remain
  intact, and authenticated HTTPS responds. Cooling reports healthy
  throughout the storage fault. The check passed locally in QEMU using
  the archived RC0 kernel and current API. Both clean CI lanes now require
  these serial proofs before publishing a comparison receipt.
  The registered runtime records the kernel generation of each approved whole
  disk at admission. It checks those generations before reading the registered
  source and service mounts. A missing disk or a different generation at the
  same kernel name requires review. The separate `mixed-disk-detach` pair
  synchronizes the data, removes the disposable SCSI disk while both mounts
  retain their IDs, and checks quarantine and authenticated management. Its
  host runner reads the stopped guest's ext4 image and verifies the SMB and
  NFS files and both iSCSI backing files. For an approved Linux MD array, the
  runtime also pins the array generation, UUID, level, direct member set and
  configured device count. Redundant levels recheck the original degraded
  count. A faulted member can retain its original block identity while Linux
  serves the existing filesystem from the healthy replica. A disposable ARMv5
  RAID1 test verified the normal registered-volume handoff, faulted a member
  without removing its block device, and observed sticky storage review. The
  original mount and synchronized checkpoint remained available after the
  fault and after removal of the member from the array. Physical connector
  behavior, per-volume isolation and array recovery still require qualification.
  The group lease is not a production volume monitor or a per-service routing
  mechanism: dependent services are not yet owned, selectively withdrawn, or
  recovered by volume identity. M3.5 remains incomplete until production
  monitoring, per-volume service access revocation, fresh qualification on
  return, and operator review/recovery are integrated and qualified.

**Start in:** [volume probe](src/phantowd-volume-probe/README.md),
[supervisor](src/phantowd-api/volumeprobe/README.md),
[mountguard](src/phantowd-api/mountguard/README.md),
`tools/phantowd-lab/diskimage/` and `storageinventory/`.

**Acceptance:** generated disks cover duplicate UUIDs, aliases, omitted/unreadable
devices, signature collisions, mid-probe replacement, reordered discovery,
stale generation, filesystem refusal and volume loss. Assert no unexpected mounts,
writes or fallback directories. Physical bay moves require dedicated media tests.
Before any candidate descriptor is opened, a mountinfo device with nonzero major
must map to exactly one object in complete sysfs inventory; an unmapped nonzero
device fails closed. Major-zero pseudo-filesystems do not imply a block source.

## M4: Supervised SMB and NFS

The RC0 ingress guard reserves port 20050 for NSM and permits its discovery
and upcalls only through the kernel's IPv4 loopback path. Approved NFS clients
retain access to the existing NFSv3 TCP endpoints. Both listed and unlisted
network clients are denied on the reserved port. Host packet enforcement
and ARMv5 RC0 startup exercise the same filter. An isolated three-guest
experiment with temporary monitors demonstrated byte-range contention and
reacquisition. Reboot notification and lock reclaim remain open.
[NFS owner contract](src/phantowd-api/internal/nfsowner/README.md)

The offline RC0 monitor-state command now prepares a dedicated ext4
layout under the admitted state root. ARMv5 verifies the fixed account,
stopped-state exclusion, empty interrupted resumption and preservation
of unexpected data. Both clean RC0 build lanes require the guest receipt.
The RC0 supervisor now binds a provisioned clean directory to its
owned monitor, verifies process and registration, and keeps it alive
until NFSD has drained. The isolated locking fixture exercises the
normal init path, stops with no reserved listener and refuses leftover
peer records. The optional interruption campaign checkpoints an actual
client lock and write, terminates the virtual machines, and uses the same
state and data disks for a fresh server boot. It requires the retained
record and state counter to match both boots, the file data to survive,
and the refused start to leave no NFS process or packet-filter authority.
The live-client QEMU fixture restarts only the server, preserves the
original peer record and notifies the still-mounted Linux client during
lockd grace. It requires the same byte range to become occupied again and
ties its subsequent release to the original client file descriptor. This
uses an explicitly prepared guest fixture. The stopped-state recovery
review now confirms independent policy bytes, reopens the exact monitor
layout and matches each retained numeric peer to the admitted export policy.
It reports the next state counter for an active roster and marks a retired
queue for interruption review. Stopped-state preparation now atomically
publishes a synced root-owned intent for the exact reviewed digest. The
original counter and peer files are retained. The candidate must settle the
same intent after a lost response and refuse ordinary NFS startup while the
intent exists, including with an empty monitor queue. The QEMU campaign
reopens that intent after an abrupt guest termination and verifies the
original data, counter and record. The notification owner now binds a
durable per-peer journal to the prepared intent and Linux boot ID. The
live-client QEMU fixture persists the attempt before the notifier and
reopens the acknowledgement after the exact peer replies. Uncertain
attempts remain distinct from acknowledged peers and require review.
The RC0 boot grant binds a separately approved NFS-only recovery to the
exact intent. The supervisor prepares a fresh ext4 monitor workspace,
retains the original database and waits for acknowledgements before
publishing readiness. The ordinary API sends only to confirmed on-link
IPv4 peers from the approved source address and interface. It checks the
lockd grace budget, uses exact UDP RPC replies from the connected peer,
and records uncertain outcomes without retransmission. Both normal-init
ARMv5 campaigns use the ordinary API, with a surviving client and an
unreachable peer. After confirmed drain and managed shutdown, RC0
publishes an ext4 receipt and exchanges the monitors. It archives the
original monitor, intent and delivery records under the original state
counter. The ordinary startup resumes a captured post-exchange state
across a kernel reboot using that exact receipt. Local ext4 tests cover
each persisted rename boundary. After a restart where only the intent has
moved, settlement checks the journal at its original location against the
moved intent before renaming the journal. An ARMv5 ext4 regression verifies
that uncertain delivery leaves the split journal and both original monitor
inodes in place, while acknowledged delivery still settles.
For a recovery interrupted before drain,
the stopped review now verifies both monitors and the previous-boot
journal, and calculates a successor with a later counter and the union
of admitted peers. Explicit confirmation retains that plan beside both
originals. The isolated unreachable-peer campaign verifies this offline
preparation across a real ARMv5 reboot. Publishing an NFS-only boot
grant for that exact successor adopts its canonical monitor, retains
the earlier monitors and journal in an archive and hands the supervisor
the later intent. Native ext4 tests resume each relocation boundary.
After a partial relocation, adoption rechecks the approved intent, journal
and prior monitor at their current locations before moving any of them.
It checks the relocated copies before exchanging the monitors. ARMv5 ext4
tests refuse altered inputs at four intermediate states and preserve their
locations, both monitor inodes and the ordinary startup fence.
In QEMU the same client survives the interrupted and unreachable
server boots, receives only the successor counter, reclaims its lock
and releases it through the original descriptor. A first recovery can
also resume an incomplete monitor setup with an absent or empty
delivery journal under the same exact grant. Native ext4 tests cover
the valid preparation boundaries and refuse inconsistent layouts.
An interrupted ARMv5 guest reuses its prepared monitor and empty
journal, and the original client receives the reserved counter exactly
once. The clean RC0 comparison and offline replay require both campaigns
from each lane and bind their logs to the lane identity and payload receipt.
Physical EX4 qualification remains open.
[Monitor state contract](src/phantowd-api/internal/nfsowner/README.md)
[Interruption fixture](support/QEMU-FAST-TESTS.md#managed-nfsv3-lock-interruption)

Local controlled-restart coverage now exercises two complete retained NFSD
lifetimes with real NFSv3/TCP mounts, fsynced writes and previous-cycle byte
checks. Verified closure releases the original process reservation; old closed
handles refuse without poisoning a later lifetime. Review/uncertain disposal
retains the reservation. The full local baseline passes; own-head hosted CI is
still required. This is a disposable-guest kernel/component result, not product
activation, crash recovery, external-client or M4.6 persistence qualification.

Runtime prerequisite evidence now includes a disposable actual libatomic
ARM926 dispatch fixture: versioned exported calls, four widths, sequential
semantics/upper-64-bit CAS/overflow and bounded two-thread increments, with
zero-capability execution and exact target/image library checks. GNU readelf
resolver offsets are distinguished from selected function offsets. This
does not identify or qualify every implementation, instruction or memory
model, and cannot replace signed runtime manifests, process-set ownership,
physical EX4 testing or product activation. See the
[fast fixture contract](support/QEMU-FAST-TESTS.md#actual-libatomic-dispatch-on-arm926).

**State:** policy/rendering and isolated service fixtures tested. The internal
candidate planner has target parser evidence. A Linux adapter now obtains
identity evidence directly from `identityowner.Owner`; host tests and a local
ARMv5 QEMU Owner→adapter→planner fixture verify fingerprint freshness using an
empty policy and synthetic empty storage. A Linux adapter now converts a
lock-coherent, all-or-error snapshot from a fixed set of M3.4 mount Owners into
planner storage evidence. A local ARMv5 QEMU fixture uses a one-volume
synthetic roster to build non-empty candidates and validates the SMB candidate
with target `testparm`; the Owner-backed NFS candidate also binds the local
UID/GID census. Target `exportfs` separately accepts and withdraws this
Owner-backed NFS candidate in the disposable guest, requiring the prior export
table to be restored. The synthetic combined-plan `exportfs` fixture remains
separate. These tests reject stale identity/storage fingerprints and do not
enroll Samba identities or activate a product service. Roster completeness
means only that all Owners in that trusted roster were observed while their
locks were held; the QEMU fixture does not prove completeness over appliance
storage. The Linux roster adapter consumes independently admitted mounts.
Appliance-wide qualification, roster provisioning and service startup remain
open.
**Depends on:** M1, M2, M3; M6/M7 before LAN qualification.

- **M4.1 — Typed activation plan.** Resolve validated policy against qualified
  volumes and actual identities; compile a bounded plan with expected revisions
  and observations. Refuse stale plans. Validate generated daemon configuration
  before replacing active configuration. The current internal
  `fileserviceplan` prototype checks complete synthetic identity/storage
  snapshots, qualified volume/UUID/anchor bindings, SMB account/passdb identity,
  NFS numeric identities, readonly constraints and exact revision/generation
  freshness. Its candidate is non-serializable and has no apply operation. A
  dedicated NFSv3/TCP/AUTH_SYS request now preserves that same Plan's table,
  volume/root/client rules and all freshness fields; empty policy is disabled,
  zero/unsupported candidates refuse. Host regressions and the QEMU Owner/roster
  proof are required; this request is not a retained service or export authority.
  Prepared NFS closure checks fixed inputs and stopped state before release;
  uncertainty retains review. Memory-only start/stop/close additionally models
  partial effects and bounded settlement. A serialized fresh memory check now
  brackets readiness/stopped proof with input checks, retaining review on failure.
  Polling supervision and kernel/product lifecycle remain separately unqualified.
  Storage-only candidate comparison and a fixed original-roster lease fixture
  prepare source capture; constructor-review classification is model-only and
  grants no authority. A leased-NAS planner now reads original policy and retained
  identity/storage, then rechecks policy; this is data, not atomic service admission.
  Linux NFS input preparation now holds the complete roster lease and export
  roots for one exact enabled candidate. It checks the original policy and
  identity leases through both guest lifetimes and releases storage after
  verified stop. Kernel control has been exercised in the guarded QEMU guest.
  The ordinary Linux service Owner takes those inputs exclusively. Both real
  guest lifetimes exercise its start, check and stop, with runtime closure
  preceding storage release. The caller retains the policy and identity claims
  through that closure.
  The Linux registered NFS supervisor now acquires the exact policy and
  identity claims for one running service. Health and teardown recheck the
  protected storage registry through the retained runtime. Shutdown releases
  service claims only after the kernel and helpers close. Empty export policy
  leaves no claim or daemon runtime. The ARMv5 peer fixture exercises this
  composition. The local appliance adapter opens fixed image executables and
  the admitted NFSD mount and namespaces. It verifies the selected IPv4
  address is unique and assigned to the named kernel interface, then rechecks
  the original link identity. The RC0 boot provider still owns NFSD mount
  creation, endpoint selection and client-quiescence authority.
  The identity owner now borrows a verified startup-state descriptor and
  pins its registry and operations directories on that same mount. The
  fixed boot-state provisioner forms the empty native identity ledger before
  publishing the service-identities role. The opener refuses an interrupted
  stage. The NFS fixture provisions and opens the role through those entry
  points, closes the original descriptor and uses the retained owner for
  policy and readiness checks.
  Normal RC0 startup now opens and retains the committed identity role when
  installed, refuses interrupted provisioning and checks its lifetime during
  init startup and shutdown. A protected installer command uses the same
  state lock and an explicit allocation range. Existing management-only
  state can still boot without an identity role.
  An optional per-boot storage approval ties the fixed source mount and its
  independently supplied disk and array evidence to one confirmed volume
  registry revision. The protected BusyBox handoff carries the same bytes to
  the supervisor. Boot retains the verified service binds and registry before
  acknowledging readiness. Clean shutdown restores the target directory and
  releases the registry. The synthetic state and data media are distinct in
  the ARMv5 fixture. The RC0 research kernel supplies the MD census with
  automatic assembly disabled.
  The normal BusyBox handoff can opt in to managed NFSv3 through a digest-bound
  IPv4 endpoint and ingress interface, with the platform's existing NFSD mount.
  It starts the retained protocol owner after the management listener has bound.
  A private root control request authorizes teardown once clients have drained.
  The kernel stop checks that confirmation before modifying listeners or
  exports. Ordinary stop refuses an active NFS lifetime. An uncertain exit
  preserves the boot grant for review. The independent RC0 build fixture now
  runs this full startup and shutdown in two isolated ARMv5 guests. It requires
  a packet-filter drop for an unlisted address, a permitted NFSv3 mount and
  synced write, refusal of ordinary stop while mounted, and release after
  confirmed drain. Successful combined-image evidence and a physical EX4
  platform provider are release prerequisites.
  RC0 includes Samba tools and admits a separately provisioned
  persistent Samba state directory. The installer publishes private
  and shared database directories under the admitted local state mount.
  Startup holds their original descriptors and excludes a second owner.
  The ARMv5 Samba reboot fixture uses these same directories for its
  actual passdb and requires their original inodes after reboot.
  The normal BusyBox handoff now attaches the isolated Samba daemon to
  the approved storage and network endpoint, with the credential backend
  bound to the original persistent state. Stop keeps management available
  while the Samba service is fenced and the supervisor checks sessions,
  trees, open files and transport. The paired ARMv5 test covers SMB3 I/O
  and the stop sequence on virtual media. Physical EX4 qualification and
  the platform producer for these grants remain release prerequisites.
  The Samba planner now attaches only its declared share roots through the
  normal Linux handoff. It retains the complete original volume roster and
  exact, mount-protected share descriptors. A stale generation or a foreign
  roster refuses admission. The bounded ARMv5 planner fixture verifies this
  path against its generated volume, and the isolated Samba test harness
  passes these same descriptors to its runtime.
  The RC0 image build now stages the bounded Samba ELF closure and the
  fixed CP850 converter in a dedicated code-only root. The image includes
  its expected file hashes, modes and alias map. The boot test verifies the
  complete original code tree on a kernel read-only mount. The launcher
  attaches separate configuration, database and share descriptors.
  A Linux NFSD controller retains the original mount and namespace grants
  from a trusted platform owner. It verifies the stopped profile, holds a
  protected lock across the lifetime, and checks the explicit listener and
  threads at start and stop. A guarded guest uses that path for both real
  NFS lifetimes. The RC0 service runtime still needs platform admission.
  The Linux RPC layer retains qualified `rpcbind`,
  `mountd` and `rpcinfo` executables and checks process and RPC readiness in
  the admitted domain. It owns helper shutdown before releasing executable
  references. Both real guest lifetimes use this layer.
  A retained Linux export component publishes the attached candidate into an
  empty table, checks each rule through pinned `exportfs` and withdraws only
  its own observed rules after NFSD stop. The Linux managed runtime combines
  these components behind one Owner, verifies stopped state before releasing
  them and leaves the original inputs reserved if construction is uncertain.
  Both guest lifetimes exercise the constructor, including successful retry
  after checked rollback of an invalid executable grant. The managed runtime
  reserves fresh root-only `etab` and `rmtab` state on `/run`, rejects stale
  state and removes its tables after verified shutdown. Both guest lifetimes
  check the private tables and confirm the default tables were untouched.
  The managed mount protocol uses TCP on port 20048. Startup and health
  match kernel listener inodes to the original helper; pre-start and
  teardown require a free port. The loopback guest attempts a conflicting
  UDP bind before each lifetime and verifies refusal before normal startup.
  The managed runtime also serves a real NFSv3/TCP client on a private
  two-guest network. The retained policy denies an unlisted source and
  admits the configured source. The server verifies the fsynced write,
  anonymous UID/GID and private tables on disposable mounted storage.
  The client confirms unmount before the managed runtime drains and closes.
  The Linux production-path constructor requires an nftables grant and an
  explicit ingress interface. Its owned input table limits NFS, mountd and
  rpcbind TCP ports to the selected IPv4 endpoint and original policy sources
  and drops UDP on those ports. Host Linux namespace tests exercise actual
  packet decisions and protect an existing or drifted table from removal.
  A fresh common ARMv5 image builds the nftables tool and kernel support.
  Its mandatory peer campaign uses the ordinary production constructor,
  checks blocked and allowed TCP on all three ports, verifies UDP drop on
  the connected private link, and requires verified table removal at stop.
  The old-base overlay mode records export-policy coverage explicitly.
  RC0 includes the command and JSON dependency for future provider wiring.
  Its NIC-less management build fixture requires an actual inet table
  transaction, JSON readback and teardown from the shipped nft executable.
  The managed RPC lifetime requires its local socket and lock paths to be
  absent before startup and after shutdown. It pins the live Unix socket and
  checks the retained rpcbind process credentials through the actual socket.
  The shipped rpcbind creates the Unix transport root-only and preserves
  foreign or replaced paths. Full RC0 packet tests and qualified storage
  integration remain open.
  Actual root capture and existing process-constructor
  integration remain separate, not implied by adding the rollback utility.
  A guarded standalone ARM fixture exercises original-lease root capture, mixed
  clients, whole-volume paths, missing/symlink refusal, parent-close exclusion
  and replacement/restoration review. Actual uncertain-close injection and the
  remaining source-fault qualification are mandatory before any service join.
  A local ARMv5 QEMU fixture now checks the combined SMB candidate with target
  `testparm` and the NFS candidate with target `exportfs`; the temporary NFS
  export is applied only to the disposable guest fixture and then withdrawn.
  `identityowner.SetDesiredState` now supplies a separately revisioned,
  in-process registry desired-state toggle under the Owner lock and live Unix
  identity check; this does not mutate authentication, Samba state, share
  grants, or services. `identityowner.FileServiceSnapshot` now provides
  all-or-error registry/native/Samba evidence and local Unix UID/GID/name
  reservations under that lock; it uses one redacted batch passdb observation
  for Owner-ledger accounts (not a global Samba/foreign-identity inventory),
  rejects unjournaled existing entries and fails closed on interrupted or
  review-required SMB state before querying passdb, without rewriting journal
  evidence; it is non-serializable. Linux host tests cover this slice, and the
  Linux `fileserviceplan.IdentityFromOwner` adapter now turns that
  fresh observation into a planner input. ARMv5 QEMU exercises the real
  disposable Owner/passdb observation path, builds an empty-policy candidate,
  then changes desired identity state and verifies the old candidate is stale
  while a rebuilt candidate is fresh. Planner freshness now binds the registry
  revision and full SHA-256 identity fingerprint plus storage generation and a
  canonical SHA-256 fingerprint over the sorted complete mounted-volume tuple
  (logical VolumeID, expected filesystem UUID, fixed anchor, compatibility,
  mount ID, device major/minor and read-only state). Host regressions show that
  a changed mount ID or device tuple with a reused generation invalidates the
  old candidate, while volume enumeration order does not affect the fingerprint.
  Freshness, identity/storage evidence and plans reject JSON serialization.
  Current-source ARMv5 QEMU passes the planner and Owner-staleness markers; the
  isolated Owner freshness control still uses synthetic empty storage. A
  separate candidate now combines the disposable Owner's identity snapshot
  with the M3.4 fixed-roster snapshot, which acquires all Owner locks in
  canonical order and revalidates every member before yielding any evidence.
  A `fileserviceplan.StorageFromMountedOwnerSet` adapter converts that opaque,
  non-serializable set evidence into a snapshot carrying its owner fingerprint
  and generation. The QEMU roster contains one synthetic ext2 volume; its
  read-only NFS candidate uses the account's local UID/GID census. Host tests
  cover incomplete/ambiguous rosters, all-or-error behavior and lock ordering;
  the fixture rejects altered identity/storage fingerprints and performs no
  Samba enrollment or service activation. `fileserviceplan.BuildFromOwners`
  obtains the complete mounted-set evidence first and the identity snapshot
  second, holding both locks through evidence adaptation and deterministic
  candidate construction. External parsers and filesystem/process/service
  work remain outside those nested callbacks. Its ARMv5 NFS-only fixture also
  requires the Samba candidate to contain no share section. Roster completeness is only as sound
  as trusted roster construction. The combined SMB target-`testparm` and
  synthetic NFS target-`exportfs` checks remain separate fixtures. In addition,
  the Owner-backed NFS-only candidate is briefly loaded into a fixed temporary
  export file in the disposable guest; target `exportfs` accepts it, then
  withdrawal must restore the exact pre-test table. This validates parser
  compatibility for the combined Owner/mount tuple, not product activation.
  The production storage inventory-to-roster provider, legacy identity import,
  product service owner, HTTP route and transactional activation are absent.
  M4.1 remains incomplete until fresh storage and identity evidence are
  collected together through production owners and native validation plus
  configuration replacement are owned transactionally before product service
  changes.
  Isolated-root preparation now retains an immutable desired SMB policy inside
  the existing Plan. `SambaShareCandidates` pairs exact source-root requests
  with `/shares/<share-id>` sections and the same NSS/freshness context. The
  renderer preserves RO/RW grants and source-overlap checks; whole-volume `.`
  refuses only this isolated path. This is candidate-only host work, not a
  completed storage/native-Samba composition. Next acceptance must acquire the
  complete roster before admission, hand off exact declared descriptors into
  the restricted native namespace, exercise real writer/reader/denied clients,
  and stop all descendants before releasing any source pin. Source loss and
  uncertain closure must retain review without fallback/restart. Storage checks
  must not recurse from backend/runtime workers into held mounted-roster locks.
  The QEMU-only handoff now retains original per-share `O_PATH` descriptors,
  gates teardown and duplicates only those originals. The actual launcher guest
  proves two RO/RW roots, caller-copy closure, effective non-root ownership,
  kernel `EROFS`, legitimate data mutation, source-loss review/restoration
  refusal and final FD equality. This is storage-side lifetime evidence, not
  Samba access or namespace containment. The focused launcher guest additionally
  admits actual healthy mounted share pins before a controlled premature
  original-FD close: repeated release/use requests preserve review, later input,
  original grant mounts and complete roster; fresh admission refuses. Independent
  exact-object fixture disposal cannot revive the lifetime or release its
  reservation. All old controls, FD equality, deadline and base hashes remain
  required. Kernel EIO/live-service close faults, durable recovery and complete
  Plan/identity/runtime composition remain required.
  Host-only real `O_PATH` release characterization additionally passes tagged
  vet/package race-count3: preclosed originals retain reviewed handoff exclusion,
  later/replacement inputs remain untouched, concurrency cannot retry and known
  closure stays idempotent. This covers the existing bookkeeping contract,
  not admission of actual mounted authority, kernel EIO or guest fault recovery;
  it does not replace the actual controlled mounted guest case above.
  A distinct fixed QEMU data profile now qualifies individual original FD
  admission, nonrecursive native clones and real RW/RO SMB transfers, Unix
  ownership, kernel `EROFS`, symlink denial and stop-before-release/FD equality.
  It uses synthetic two-root documents after the prior identity runtime closes;
  it does not consume this complete-roster pin or continuously retain identity.
  Next bind the exact desired candidate/complete Plan and SAME storage/identity/
  backend/runtime before startup, qualify effective multi-user grant/ACL access
  and source-loss/uncertain-stop retention, then complete image integration.
  The fixed data prerequisite is not M4.1/M4.4 completion. Daemon data
  handles must not broaden credential workers' configuration/state-only profile.
  A positive guarded ARMv5 admission fixture now builds the isolated candidate
  with the SAME actual identity Owner/native backend and mounted roster, retains
  both authorities, matches exact RO/RW declarations and original objects,
  closes caller copies, recompiles fresh evidence and releases in order. Desired
  round-trip/stale refusals and normal volatile-anchor restoration are checked;
  the complete local three-campaign union passes without wider limits. This
  still starts no daemon from that candidate. The next composition must keep
  management lookup distinct from granted-only service lookup while preserving
  one Owner/backend/passdb, qualify descriptor-bound native configuration and
  effective access, then supervise complete identity/storage drift and settlement.
  `Plan.SambaRoleCandidate` now supplies an inert same-Plan pair: complete live
  native management lookup (including disabled/ungranted users) and unchanged
  granted-only service lookup/grants/root requests, bound to one freshness tuple.
  Missing unrelated native census IDs refuse only the paired candidate; existing
  share-only admission is unchanged. Retired rows remain reserved but omitted.
  `SambaRoleDocumentsQEMU` renders separate bounded trees with identical fixed
  global/passdb paths and no management share sections. Host coverage includes
  missing census, zero/unsupported plans, maximum live/retired capacity, copy/order
  independence, all freshness dimensions and JSON refusal. The original focused
  ARMv5 lifecycle campaign now passes on `7614c3e`, exercising paired rendering
  against the SAME actual native Owner/mounted roster and unchanged base. The
  complete cached integration on `f40fd82` and independent 930-input source,
  configured-strip/image/export and seven-artifact audit also pass. Hosted and
  independent clean-build qualification remain separate. This does not authorize two-role runtime
  construction, native validation, service bootstrap or product activation.
  The inert retainer additionally accepts the same-Plan paired candidate and
  matches its complete management expectations against the existing retained
  management roster before pinning service configuration. Original complete late
  revalidation and daemon-start refusal remain. The native credential renderer
  now preserves the already complete files-only NSS profile without appending
  duplicate tables. Host matching and actual temporary-Owner renderer regression
  pass; original all-three ARMv5 union on `79b5229` also proves management matching
  against the actual native Owner/mounted roster and preserves original guards,
  deadlines and base. The later complete cached image/source audit extends this
  focused proof; see [implementation status](IMPLEMENTATION-STATUS.md).
  This is not two-role startup authority or a fix for PR #123's native
  outer timeout. Continue to same-state original-object construction/access,
  complete storage/identity supervision and recovery before product activation.

  A QEMU-only prepared coordinator now retains its SAME Owner/backend, original
  complete storage roster and share pins, privately copies policy and compiles
  paired roles itself. Retained identity verification and planning share ONE
  fresh complete observation under storage-first locks. Normal preparation,
  observation, policy-copy/foreign-roster refusal and runtime-close-before-
  original-release pass host/race and the complete original three-guest union.
  This is not this milestone's completion: that prepared checkpoint had NO
  planned daemon Start, product policy authority or HTTP route. Frozen `19d1891` passes the
  complete cached host/ARMv5 driver and independent exact941 source/image audit;
  hosted exact-head, independent clean and hardware qualification remain.
  New code checkpoint `8dcd541` adds normal single-use paired-role startup in
  host/disposable QEMU with those SAME authorities, freshly recompiled on both
  sides. Original-object RO/RW child views, canceled/duplicate refusal, busy
  authority, live observation and full close-before-release pass the complete
  original three-guest suite. It has no HTTP/product policy surface; the new
  normal trace explicitly claims no data transfers by this coordinator.
  Code checkpoint `e3e1d5b` additionally qualifies six fixed data clients through
  that SAME retained service: exact SMB read/write bytes, Unix ownership,
  kernel read-only and symlink/write denial, genuinely enabled ungranted
  authentication refusal and verified closure before release. Host/race and
  all four actual ARMv5 guests pass; canceled/repeated probes refuse. This is
  not a complete ungranted UNC/mixed-ACL matrix or ongoing health claim.
  The new data scenario has its own fresh enrolled snapshot after measured
  cumulative overload, using the SAME single compilation. All prior proofs,
  complete per-guest hashes, worker/readiness/180-second bounds and privileges
  remain mandatory; no retry, borrowed state or extra firmware build is added.
  Frozen `2ce88f0`/`aa88877c` additionally passes the complete cached host/ARMv5
  driver and independent exact943 package/archive/image/kernel-header/SBOM/
  legal/linked-Go audit, with every before-build source hash unchanged.
  Next qualify constructor/late-close uncertainty, broader effective grant/ACL
  access and complete drift/settlement supervision. The earlier prepared941
  own hosted run still fails; this local success is not its repair. Guest
  isolation is not a proven hosted timeout fix. All hosted/independent-clean,
  hardware and product-activation gates remain open.

  The source-restoration/Close follow-up now reproduces retained-input/original
  authority release despite coordinator review. The coordinator's reviewed
  Close admission is fenced before low-level teardown; the original actual
  fault guest requires two refused Close attempts, retained runtime inputs and
  both original busy authorities. Missing/false `close_refused=true` refuses.
  Pinned Linux vet/unit/race3, Windows API/UI/ARM cross and the actual normal
  data/close-before-release control pass. No deadline, privilege, low-level
  cleanup or recovery contract changes. This is focused correction only: new
  exact source/package/image audit, own-head hosted and broader uncertain-close/
  held-session/product recovery gates remain separate.
- **M4.2 — Single service owner.** Define start/reload/stop and child-process
  ownership; bound diagnostics and verify readiness. Preserve the last known
  working configuration on syntax/start failure without claiming an unapplied
  requested revision is active. A Linux-only internal `processowner` primitive
  now pins and launches one foreground executable in an owned process group,
  bounds readiness, stop and diagnostics, and supports explicit lifecycle
  observation. If a process that passed readiness exits unexpectedly, the
  owner enters `review-required` and will not restart it implicitly. Linux API
  tests cover review/quarantine after unexpected exit; a local one-boot ARMv5
  QEMU smoke also starts disposable foreground `smbd`, waits for a real SMB
  readiness request, verifies generated access policy, and stops only the owned
  process group. Controlled BusyBox children then cover both recovery hazards:
  an unexpected nonzero exit moves `Observe` to `review-required`, preserves
  the generation and blocks restart; a second child ignores `SIGTERM`, forcing
  bounded `SIGKILL` escalation, review state, blocked restart and process-group
  cleanup. A third child times out before readiness while ignoring `SIGTERM`;
  after forced cleanup, a later `Stop` only verifies that its process group is
  gone and preserves `review-required` with restart blocked. The standard
  smoke passed locally on the current source tree; `qemu-smoke.sh` requires
  markers for normal start/ready/stop, unexpected exit, forced stop and
  failed-start quarantine. A Linux-only `processowner.Set` now owns a fixed,
  ordered set of child specs: all members must pass readiness before the set
  advances generation; a later startup failure rolls prior members back in
  reverse order, and uncertain cleanup quarantines the set. If a member exits
  unexpectedly, observation quarantines restart but leaves healthy peers
  running until an explicit stop; stop cleans all peers without clearing
  review. Host tests cover rollback order, immutable args, serialization
  refusal, member-level review and peer cleanup. The local ARMv5 QEMU smoke
  runs the same lifecycle with disposable BusyBox children. These synthetic
  children do not simulate an unexpected crash or forced stop of `smbd` itself.
  This is still not an SMB/NFS service manager, persistent service state,
  configuration reload, last-known-good transaction, or product startup.
  A separate host-only NFS userspace inventory now joins six fixed programs
  from one root with bounded/deduplicated dependencies and no partial refusal.
  This is static build evidence, not a service profile: kernel control, helpers,
  mutable NSM state/locking recovery, retained inputs and service activation
  remain required before the managed NFS join.
  Its QEMU-only inert consumer now checks complete metadata against a separately
  supplied expected root, fixes six entries and reuses the existing code Plan.
  Focused normal/race tests precede the ARM build; unsigned report acceptance
  does not supply trusted provenance, retained code or an enabled service.
  A dedicated networkless ARM fixture now consumes the generated report,
  stages a separate read-only code tree, rechecks retained references after
  caller-duplicate closure and verifies normal release plus descriptor census.
  Local focused checks pass; own-head integration and construction/close faults
  remain open. It executes no NFS program and owns no kernel or data service.
- **M4.3 — Access semantics.** Specify SMB3 grants and denied cases; keep SMB1
  disabled. Support explicit NFS client/network rules, export paths and numeric
  identity/squash policy. NFSv3 compatibility has guest evidence; NFSv4 is a
  separate protocol/identity/recovery qualification, not an assumed feature.
  The RC0 ARMv5 profile includes the NFSv3 kernel server and RPC tools for the
  managed runtime. The image build omits upstream init launchers and static
  exports. The stock boot fixture checks for zero NFSD threads, no RPC/NFS
  processes or listeners and an empty export table. Runtime activation
  requires the admitted kernel and storage owners.
  The combined desired-policy preview flags equal or ancestor/descendant
  SMB/NFS relative paths on the same logical volume for focused review. This is
  consultative only and does not block, mount or activate services. It is
  lexical policy evidence only: aliases, effective permissions and service
  behavior still require runtime qualification.
- **M4.4 — Storage-safe handoff (prototype; not complete).** The internal Linux
  `mountowner.ServiceHandoff` accepts fixed `ServiceShare` roots, retains a
  lease over the complete fixed volume roster, and clones only declared
  subdirectories from pinned `O_PATH` descriptors with `open_tree`/`move_mount`.
  It rejects whole-volume `.`, malformed paths, duplicate IDs and overlapping
  paths on one volume. Detached clones receive `nosuid,nodev,noexec`; a
  read-only request is applied with `mount_setattr` and verified through the
  attached mount. The private volatile handoff root remains
  `root:<service-gid>` mode `0710`. QEMU proves a 1000:1000 consumer can read
  inside the declared subtree, a sibling marker is absent from that clone, a
  read-only binding rejects writes with `EROFS`, UID 65534 cannot traverse the
  handoff root, and a mismatched process group is rejected. Source-anchor loss
  quarantines the Owner/handoff; the pathname does not follow a replacement.
  `ServiceRuntime` verifies bindings before startup, verifies storage after
  readiness, and stops its fixed process set before teardown. An uncertain
  stop retains the lease without retry. Callers must poll `Observe`; there is
  no automatic monitor, restart or production daemon wiring.

  Retained runtime-input release acceptance: after verified process absence,
  the first descriptor-close failure must remain observable on every later
  Close, stop releases of all not-yet-attempted inputs and keep runtime review
  without retry or restart. Successfully closed inputs remain released; the
  errored descriptor must not be assumed open. Code, management/service
  configuration, mutable state and executable pins require negative coverage,
  including replacement noninterference and later-role retention. Already-
  closed-file Linux regressions pass, as do separate normal static Owner/all
  three Samba ARMv5 campaigns. Complete cached integration and exact926-source/
  package/archive/configured-strip/image/export/seven-hash audit also pass.
  Native QEMU-wrapper terminal cleanup/error-state propagation remains a
  separately identified gap with a host-tested isolated follow-up. Actual guest
  fault injection, kernel I/O failure semantics and durable recovery remain
  open gates; these tests do not complete M4.4 or qualify a product runtime.
  Current native-wrapper close faults have fresh host RED/GREEN and race/vet
  proof on `3ffb811`; its original all-campaign replay passes service/native
  but lifecycle reaches outer180s. A temporary timing replay passes without
  proving the cause or resolution; it is removed. Optional bounded diagnostic
  JSON log output now preserves successful/failed fixture observations before
  cleanup, without modifying guest execution or acceptance. Reproduce/diagnose
  the intermittent timeout before current full-image/hosted qualification.
  The private worker boundary additionally retains only the first fixed
  phase/reason diagnostic, preserving review and internal cause inspection
  without exposing underlying output or secrets. Its gated observer must remain
  read-only after closure and refuse canceled/busy calls. Host-only bookkeeping
  and ordinary-adapter redaction tests pass; guest reports are diagnostic-only.
  Frozen `a257104` passes the original focused lifecycle and all-three ARMv5
  union, with all guards/deadlines and base hashes intact. No failure telemetry
  fires: qualify the failure path separately and reproduce/classify any timing
  failure before claiming its cause or resolution. Logging and positive normal
  execution alone are not a timeout fix, retry policy or product recovery.
  A later live-daemon guard fix preserves retained-tuple/bootstrap/process
  observation causes behind generic review-only text instead of discarding
  them. Public negative RED/GREEN, fixed-label redaction, pinned non-root
  Linux two-package vet/tests/race3 and ARMv5 compilation pass. The original
  focused lifecycle still fails peer-continuity45.125302s without CPU stress;
  keep that gate open. No timeout/authority/privilege/retry change is included;
  actual failed-worker classification and complete integration remain separate.
  A separate deterministic native-adapter inner-close regression now uses the
  real post-runtime step rather than a fabricated healthy runtime. It fails
  when repeated public Close forgets the original file error and passes with
  terminal first-error retention, operation fencing and replacement isolation.
  Focused host race3, root module tagged vet/five-package race3 and Windows
  preflight pass. Frozen `fdef51d` also passes the original all-three ARMv5
  union with unchanged guards/base/bounds. Actual runtime-close faults,
  complete changed-image/audit and durable recovery remain separate gates;
  the positive union does not identify the intermittent-timeout cause.
  A follow-up extends that terminal fence to the native session-pair and
  peer-continuity status reader, including the inner backend and pre-canceled
  admission. Real-file/canceled command-boundary RED/GREEN, pinned Linux tagged
  vet/tests/race3, Windows preflight and the actual ARMv5 native campaign pass.
  No worker is dispatched on the new refusals. Normal valid session parsing,
  complete runtime revalidation and all deadlines are unchanged. This remains
  focused qualification, not an uncertain runtime-close fault, full new image
  or the separate coordinator-timeout fix.

  Security limit: this is a share-scoped pathname view, not a complete service
  authorization boundary. Consumers still run in the host mount namespace and
  may reach the original volume path if its Unix metadata permits; that path
  could also bypass a read-only clone. Every process in the one fixed handoff
  group can traverse every share root in that handoff. No per-service grants,
  ACL enforcement/recovery, private process mount namespace, product identity
  provisioning or production storage constructor exists. Do not expose user
  data to this prototype and do not change source ownership/modes. Windows API
  tests, Linux API/vet, ARMv5 cross-compilation and the local one-boot ARMv5
  standard smoke pass with existing read-only Buildroot inputs and transient
  overlay/container space. The two-boot fixture, clean build, exact-head hosted
  CI and physical EX4 behavior are not qualified. No NAS or production media
  was used.

  Local follow-up: a separate native static-ELF launcher prototype passes a
  disposable ARMv5 QEMU fixture with a pinned restricted root, private mount
  namespace/propagation, zero capabilities, exact non-root credentials, FD and
  inherited-signal cleanup, preserved PID/PGID, and a read-only share. Eleven
  invalid launch cases are refused, including named filesystem FIFOs and
  read-only pipe ends on either diagnostic descriptor. The positive probe also
  checks closure of an inherited original-root FD 511. Complete cached local
  integration on `febc799` passes every existing guest lane; its seven exported
  artifact hashes are independently verified. The helper remains fixture-
  injected, not product-installed. The source is
  [phantowd-service-launcher](src/phantowd-service-launcher/README.md); run
  `support/test-service-launcher.ps1` using existing read-only cache/base
  inputs. It now runs through a fixed-input `processowner.IsolatedOwner` and
  proves readiness, descriptor/spec independence, normal stop/reap, refused
  close while running and pre-launch/live input-loss quarantine without retry.
  A separate `mountowner.IsolatedServiceRuntime` now composes exactly one
  static non-root child with a dedicated grant-only handoff root. A bounded
  root census refuses undeclared entries; an explicit pin blocks direct close
  while live. ARMv5 QEMU proves the original storage anchors are unreachable,
  writes through the grant fail with `EROFS`, and normal/source-loss cleanup
  reaps the group before releasing descriptors/clones/roster leases. Review
  never permits restart. This does not isolate the ordinary process Set,
  prepare daemon runtime manifests, implement per-client Samba privileges or
  control kernel NFS. Existing ordinary handoff behavior remains unchanged;
  no product service is enabled.

  Next: implement a trusted per-service root-manifest constructor and connect
  isolated owners to the multi-process Set/service-specific lifecycle,
  giving each service an isolated private mount namespace whose only
  storage roots are its explicit grants; prove the original volume anchors and
  ungranted shares are unreachable and that read-only access cannot be bypassed.
  The [Samba Owner packet](support/SAMBA-RUNTIME-PROFILE.md#samba-specific-owner-integration-packet-hostqemu-scope-approved)
  details the separate retained resources, code-only versus composed roots,
  process-group/`setsid` conflict, bootstrap/final privilege distinction and
  lifecycle acceptance campaign. It is proposed, not qualified or permission
  to run a new privileged composition.
  Keep daemon privilege profiles distinct: the real multi-user Samba QEMU
  fixture currently runs with root credentials and the pinned implementation
  performs Unix identity/group switches. The generic fixed-UID zero-capability
  child is not an implementation of those semantics. Define and validate a
  bounded Samba-specific runtime/privilege contract, preserving per-client
  Unix identities/ACLs; never substitute `force user` or shared credentials to
  make isolation tests pass. Kernel NFS remains a separate typed authority.
  The internal [runtime-bundle inspector](src/phantowd-api/internal/runtimebundle/README.md)
  now supplies a read-only prerequisite: a privately copied bounded code-only
  roster, complete descriptor-relative census, kernel-enforced read-only mount,
  exact hashes/modes/aliases and no cross-mount/symlink traversal. The disposable
  code-only permission regression additionally requires access/default ACL
  refusal on the root/directories and access-ACL refusal on regular files,
  even when mode bits and hashes match. Keep this distinct from supported
  data-grant ACLs; never strip users' permissions to satisfy code validation.
  The ARMv5 Samba-root fixture verifies this before adding configuration/state/
  grants and refuses altered plans. Its observation is not a lease, signed
  manifest, root constructor or execution token. The future constructor must
  obtain expected bytes from the trusted release boundary, serialize other
  writable views, retain pins and revalidate through start/stop/source loss;
  compose configuration, state, devices and Owner-held grants explicitly.
  Do not promote fixture text or the offline ELF candidate into authority.
  The internal digest calculation also refuses cancellation after the last
  pre-read check/EOF/finalization with zero digest/count. Three deterministic
  boundary cases reproduce the old result and pass after correction; pinned
  non-root Linux tagged vet/tests/race3 and ARMv5 test cross-compilation pass.
  Full byte/census/metadata/identity checks and budgets remain unchanged.
  `Inspect` already checks context before returning; no admission bypass,
  QEMU timeout fix, new guest or whole-image qualification is established.
  A separate `qemu && linux` prototype now stages fresh regular files from a
  pinned local read-only source into an exclusively owned empty 0700 tmpfs
  root. It uses descriptor-relative no-traversal/no-cross-mount operations,
  `O_EXCL`, hashes during bounded copies and exact final modes, then generates
  declared direct aliases. It rejects occupied trees, symlink source files,
  writable sources and canceled operations. Interrupted copies are disposable
  incomplete trees, never resumed or published. This replaces shell copying in
  the test fixture only; authenticated expected inputs, production root
  ownership/serialization, sealing and activation/recovery remain open.

  The internal retained-code Owner now privately holds the verified root and
  all regular files, plus independently pinned executables from a fixed process
  set. Its first adapter accepts only static ELF/non-root children: it does not
  authorize dynamic Samba or kernel NFS. Before/after launch and on explicit
  observation it checks the complete roster, hashes and original inode/mount/
  metadata identities. Drift or uncertainty requires permanent review and a
  bounded stop; restoring inputs never restarts. Explicit teardown stops/reaps
  every owned group before releasing pins, including accepted canceled cleanup.
  Unknown process ownership blocks release; later explicit verification cannot
  resend signals or clear review. Host/race and a separate finite ARMv5 fixture
  cover caller close, immutable inputs, duplicate Start, canceled teardown,
  same-byte replacement and live root drift. A subsequent ARMv5 fixture also
  proves aggregate Owner forced-stop retention through kernel `EBUSY`, followed
  by explicit reap verification/release without clearing review. This operates
  only on a private disposable code bind, not user data. Full cached local
  integration on
  `c93d936` passes; clean/hosted and EX4 qualification remain separate. Next
  compose the separately reviewed dynamic Samba root/privilege adapter with
  fixed configuration/state and Owner-held storage grants, then qualify durable
  review/recovery and source-loss supervision. Do not weaken the static adapter
  or treat a fixture-derived roster as a signed product manifest.
  The static supervisor and its focused-wrapper feedback contract also pass
  complete cached integration on `8e3ce63`, including actual ARMv5 fault cases
  and all existing image/guest lanes. Independent exported hashes match the
  preceding image: this remains a separately compiled probe, not product
  startup or hosted/physical qualification.
  The existing `NewIsolated` root pin now uses `SyscallConn.Control`, refusing
  caller Close-in-progress even when its kernel FD remains alive. A real
  deterministic constructor RED/GREEN, repeated host race checks and the
  actual ARMv5 launcher fixture cover this lifetime defect without starting
  any child with the invalid input or widening the static-child profile.
  This follow-up also passes complete cached local integration on unchanged
  `6cb8d46`, including all existing host/image/guest lanes and independent
  seven-artifact verification. Hosted and clean-build qualification remain
  separate; it does not grant service activation or EX4/product authority.
  Then define product-owned service identities and safe ACL provisioning and
  recovery without silently changing legacy ownership. Add the bounded
  source-loss supervisor and a fail-closed production storage constructor only
  after these denied cases pass. Keep real disks and services disabled until
  permission, recovery and compatibility matrices pass.

  An internal `runtimebundle.Owner.Supervise` now accepts only an already-ready
  static/non-root Owner. It serializes complete code/process observations,
  waiting a fixed bounded idle interval after each completed scan, without
  catch-up work or automatic restart. Accepted cancellation stops before return;
  code pins remain until explicit close, and uncertainty preserves review.
  The finite ARMv5 Owner fixture covers invalid/stopped/pre-canceled admission,
  exclusive lifecycle, clean cancellation, code drift, unexpected exit and forced
  stop, kernel group absence, pin retention and blocked restart. This is not
  production source-loss wiring or a dynamic Samba/NFS supervisor. Kernel stalls
  are not proven interruptible and physical polling budgets remain unqualified.
  A measurement around the existing Samba code scan produces redacted file/byte/
  monotonic-time evidence, without adding work. Treat QEMU time as emulation
  evidence only, never an EX4 throughput or resource-saving claim.

  Host-only prerequisite: `phantowd-lab inspect-runtime-closure` now derives a
  bounded ARM32 ELF candidate from the existing extracted-tree inventory.
  The host inventory now also observes processor-specific header flags; every
  selected object must declare EABI5 without hard-float procedure calls or BE-8
  code. Missing flags are refused, while implied base procedure calls are valid.
  This does not qualify ARM instruction/build attributes or symbol compatibility
  and adds no process or device authority.
  A further host-only observer now records explicit aeabi file-scope attributes
  with bounded lengths/counts, exact NTBS hex and absent/unobserved/refused
  states; private vendor payloads remain opaque and default/inherited values
  are not invented. The optional GNU target-readelf comparison covers 1,444
  CPU/ISA values across 361 objects, not every tag or hardware instruction.
  The current libatomic contains IFUNC variants and declares v7/Thumb-2 despite
  its EABI5 soft-float header. Qualify dispatch/kernel-helper behavior separately;
  neither blanket header acceptance nor a new CPU-tag-only allowlist is an
  approved runtime manifest. The dependency candidate's authority is unchanged.
  Pinned Linux unit/vet/race and 50,000 fuzz executions pass; the current cached
  target's `smbd` graph contains 105 distinct objects (27,110,832 bytes). It
  grants no execution authority and does not qualify loader caches, dynamic
  modules/NSS, runtime state, ABI or privilege semantics. The fixed disposable
  QEMU loader differential now passes with the default and 1000:1000 builders:
  all selected hashes/aliases match, 104 dependencies equal the candidate roster
  excluding smbd itself, and no daemon is started. The original rootfs stays
  unchanged. Fast parser/refusal contracts and full-build comparison hooks are
  implemented; exact-head full/hosted integration remains separate. Next inventory
  the remaining
  Samba runtime and implement a separately trusted root constructor. Do not
  treat this candidate as the product manifest or mark M4.4 complete.

  A separate [Samba restricted-root QEMU profile](support/SAMBA-RUNTIME-PROFILE.md)
  now verifies distinct-user SMB3, Unix file ownership/mode denial, kernel
  read-only grants, denied original paths, one Unicode filename and group stop
  under six bounded root capabilities. A fixture-only follow-up deliberately
  inherits original-root/ungranted-file
  descriptors and altered signal state, then checks actual closure, complete
  mask clearing and default dispositions before exec. Eight native negative/
  restoration cases exercise the actual checker before heavy builds. The live
  daemon additionally has zero inheritable/ambient capabilities; all prior
  distinct-user/ACL/streams/kernel-RO and verified group-stop tests still pass
  in the same actual ARMv5 boot. This is not the proposed separate Samba Owner,
  additional bootstrap authority or product startup qualification. One explicitly
  selected, hash-verified
  `streams_xattr` module also passes an SMB alternate-stream roundtrip, exact
  native xattr-byte checks and denied reader/kernel-read-only overwrites without
  modifying ordinary file data. It is a fixed disposable experiment,
  not a production constructor, per-client privilege certification, Owner-backed
  activation or full module/ACL/encoding qualification. Preserve that separation
  when constructing the trusted runtime and service-specific lifecycle.
  Before claiming ACL support, qualify the actual storage filesystem's POSIX
  ACL configuration and Windows ACL persistence/denials under the same bounded
  privilege profile. A disposable ext4 fixture now checks exact POSIX ACL bytes,
  named-reader access, denied writes/outsider reads and mask-based revocation.
  The missing ext4 kernel option was reproduced and corrected; kernel-input
  fingerprinting prevents cached fragments being silently ignored. This is
  not Windows ACL or migration qualification. Do not silently choose permissive masks,
  ignore system ACLs, change xattr namespaces or add mount-admin privileges.
  The separate CP850 gap is now reproduced by a dynamic ARMv5 conversion probe
  inside the same restricted root. QEMU selects only IBM850 through Buildroot;
  the fixed graph/canonical catalog validator and disposable overlay pass exact
  bidirectional bytes/aliases and reject unsupported or malformed UTF-8 without
  replacement. Full local new-config and combined integration now pass with
  the actual installed converter; exact-head feature CI remains separate.
  This does not enable SMB1 or establish complete legacy name,
  case-folding or Unicode-normalization compatibility.
  A separate ext4 inheritance fixture now creates a directory and file through
  real SMB and verifies exact access/default ACL bytes, setgid group ownership,
  `2750`/`0640` modes and reader/outsider denials without metadata/data mutation.
  Disable DOS-to-Unix execute-bit mappings in the explicit runtime profile while
  storing DOS metadata; the synthetic archive flag remains visible via SMB.
  Do not infer all policies, legacy import, reboot persistence or trusted
  product construction from these disposable tests, even after full local
  integration passes. Global policy is still
  separate from the share-section renderer and requires complete validation.
- **M4.5 — Failure and shutdown.** Cover startup with absent disks, service crash,
  read-only/full volume, client reconnect, stale NFS handles, shutdown with open
  files and restart ordering. Distinguish safely unavailable from healthy.
  The QEMU-only native worker now checks the original context at its final
  result decision, after settlement/closure, post-admission and diagnostics.
  Late cancellation/expiry refuses output, preserves review/first failure and
  existing error precedence, without retry, extra admission or new deadlines.
  Real seam RED2, Linux vet/unit/race3, Windows and three ARM seam cases3 pass;
  the unchanged strict actual native Samba campaign passes separately. This
  point-in-time seam proof is not real admitted-worker fault injection,
  pending-I/O, a hosted timing fix, new complete image or product activation.
  **Dedicated pending-client handoff prerequisite, host/QEMU only:** a new fixed
  helper (not the generic/root launcher) accepts original RO root/program FDs
  and four independent anonymous pipes. It clones before mount-namespace
  separation, drops all UID/GID slots to65534/groups/caps and sets no-new-
  privileges before original-inode exec. Real Linux descriptor controls and a
  static synthetic ARM probe pass; malformed inputs refuse and group absence
  precedes original-reference release. Exact receipt negative controls pass.
  A separate guarded ARMv5 input probe now constructs and retains complete
  original client/library/loader/config/model and bootstrap roots, using
  independently expected hashes and the existing immutable code contract.
  Complete rechecks, wrong-hash/partial-cleanup/canceled/released refusals,
  independent caller closure, exact receipts and final FD/base equality pass.
  It starts no process; this is not actual libsmbclient execution,
  request/extent binding or pending-I/O qualification. A private serialized
  containing Owner now binds these complete original inputs to the dedicated
  adapter; full rechecks fence start/close and adapter settlement must precede
  complete input release. Its actual ARM never-started constructor/closure,
  partial rollback, independent caller closure, copy/cancel/busy/released
  refusals and FD/base equality pass. Host vet/unit/race3 and ARM cross pass.
  The separate optional `pending` guest now executes that real client against
  a freshly enrolled retained native data server: one pre-existing synthetic
  object OPEN/CLOSE, no WRITE. Actual loader execution, unchanged retained local
  object/bytes, client exit0/group absence, daemon stop and FD/base equality pass.
  Missing dynamic CP850 inputs and caller/target large-file ABI have RED/GREEN
  guards. Only the new client startup is calibrated12s after measuredOPEN5.557s;
  CLOSE5/parent35/guest180 and the existing ten-campaign union remain unchanged.
  This is focused healthy execution, not full-image/hosted or product proof.
  The new guest also requires two independent original server-side STATUS
  snapshots with unchanged server generation/session/tree/share-file ID,
  retained worker proc/start ticks, daemon parent/group, original smbd and
  matching original local metadata/device/inode. Actual ARM acceptance and
  Linux/race3/Windows controls pass. Separate native/planned service-name and
  client access-mask contracts have RED/GREEN guards; older observers stay
  unchanged. Complete runtime admission still brackets each fixed worker once;
  redundant new-observer scans are removed without deadline changes.
  The same optional guest now qualifies the original owned client/worker TCP
  connection: client proc/start/parent/group captured before Wait, retained
  net/mount namespaces, executable/fixed credentials, complete bounded FD
  censuses and reciprocal inode/cookie/principal/endpoints; same-reference
  checks and both verified stops precede release. Complete input/server/object
  fences remain, with a one-second query cap and all existing parent limits.
  Actual ARM healthy binding, strict mandatory receipts, original bytes/FD/base,
  Linux vet/unit/race3, Windows and15 ARM TCP cases3 pass on1326 frozen inputs.
  The optional `pending-peer-exit` guest now qualifies deliberate verified peer
  stop after the real binding: concrete adapter refusal/verified client group
  stop, containing review, refused client CLOSE/start/rebind/repeated release,
  original proc/namespaces/complete client inputs/server code/helper/local file
  retained until private subprocess disposal; unchanged bytes and parent FD
  equality. Actual fault and healthy ARM regressions, tagged host vet/unit/race3,
  Windows and strict controls pass on1329 unchanged inputs/base. Defaultten and
  existing deadlines are unchanged. Other live drift/uncertain teardown in the
  new composition remain unqualified; sequential observations are not atomic
  or continuous. This is not
  the opaque SMB handle/request witness: `smb_object_bound=false`/`pending_io=false`
  remain required. Next qualify remaining composed fault controls, then the original
  handle and request/extent/cache/journal
  before any WRITE or pending-write fault. Keep ID domains separate: pinned
  Samba's STATUS `share_file_id` is a file-handle
  generation, not either CREATE persistent/volatile FileId. An original client
  mapping and independent same-server-open bridge are still required; see the
  [source-backed handle prerequisite](support/QEMU-FAST-TESTS.md#remaining-original-handle-witness).
  A separate source-built reader now passes actual ARM mapping/IDR controls
  (36 refusals and fnum reuse), using real pinned private definitions and one
  exported symbol. The positive connection getters are mocked; loaded DSO
  early-refusal checks are real. Strict receipts, inserted bytes and base hashes
  pass. An optional close-only client build now observes its original context/
  file after OPEN/stat and before CLOSE, validates bounded IDs and fieldwise
  continuity, and refuses all writes. Sixteen observer/identity/auth refusal
  mocks, exact ordered notices, old-client regressions and ARMv5 compilation
  pass; a fixed reader SONAME excludes scratch dependency paths. The separate
  `pending-handle` guest now executes the actual client with complete retained
  module/loader inputs, a constructor-fixed adapter and bounded initial-tuple
  cache/parser. Its original session/tree match independent STATUS, with original
  process/namespace/TCP/server/local-object rechecks before CLOSE, unchanged data
  and verified both-group disposal before release. The old `pending` regression
  also passes; no default-campaign change. Independent closure rejection corrected
  RPATH to genuine RUNPATH; real `DLIST_ADD` RED/GREEN corrected singleton `prev`
  from NULL to self, with ten pinned sensitive source hashes.
  The remote persistent/volatile FileIds are still not independently bridged to
  the server's share-mode file generation. Next qualify that same-server-open
  bridge and composed negative controls, then request/extent/cache/journal before
  WRITE or any proof flag change. Initial metadata is cached, not a live lease;
  sequential checks are not atomic or continuous. Keep review
  and original references on uncertainty; no generic-profile/idle-observer
  widening, product startup, HTTP or physical NAS action.
  A separate server-side source reader now copies both remote IDs and share-mode
  generation from one pinned files_struct, including worker/session/tree and
  real-descriptor device/inode checks. Actual ARM source and loaded DSO run 66
  refusals with real upstream getters/list/fstat; open/tree records are synthetic.
  Sixteen sensitive source hashes, ABI/import/SONAME/RUNPATH guards and strict
  base/receipt controls pass. This is not the active-worker bridge. Next bind a
  dedicated retained producer/metadata channel and capture the actual original
  worker opening before comparing the client/server/local-object tuple; preserve
  all existing fences, refusal/review, fault and pre-WRITE requirements.
  Pinned lifecycle analysis requires `is_fsa` for a normal file, but neither that
  flag nor CREATE_FILE returning success proves the final SMB response. Capture
  must be admitted only after independent original-client OPEN success, while
  the original file remains open. Do not use VFS CLOSE for the second sample:
  SMB2 sets `closing` first. Do not inherit the old synthetic child's parent-PID
  check: a real worker is forked by smbd, not directly by the socket creator.
  See the [server reader prerequisite](support/QEMU-FAST-TESTS.md#server-side-original-open-reader-prerequisite).
  Its optional private wire lane now proves explicit C-to-Go ARM framing,
  bounded capture, sequence/refusal controls and separate all-field comparison
  to synthetic client/STATUS metadata. Host race3/10000 fuzz and standalone/ARM
  regressions pass; raw IDs do not enter receipts. This is not authenticated
  worker provenance or global replay/lifetime authority. Next implement a
  dedicated admitted VFS producer/channel, retain its full original code/root/
  transport authority, then capture and compare the actual same opening with
  existing process/namespace/TCP/local-object fences and fault controls. No
  generic launcher widening, Owner activation or WRITE in this prerequisite.
  [Wire contract and exact command](support/QEMU-FAST-TESTS.md#server-open-private-wire-prerequisite).
  A private sequenced-packet prerequisite now passes host and actual ARM tests:
  original endpoint/option/cookie checks, per-packet kernel credentials (not
  creator credentials), two ordered equal records, extra-output refusal, sticky
  review, exclusive calls and unchanged FD counts on ancillary refusal. A fixed
  synthetic C producer inherits only its fixture FD3 and settles before close.
  It is NOT an admitted VFS worker/producer/code lease or live-generation proof.
  Private release bookkeeping now closes endpoints sequentially, retains the
  first terminal result and never retries or touches replacement fields after
  that result. Real-file regression controls cover premature closure at this
  private boundary, healthy public closure and refusal before release; they do
  not inject kernel EIO or qualify live-worker close uncertainty or recovery.
  Actual ARM credential-domain controls distinguish automatic real IDs from
  explicitly supplied effective/saved IDs accepted by the kernel even with zero
  effective/permitted/inheritable capabilities. Neither proves Samba account
  authorization. Preserve independent retained producer and identity admission;
  qualify the producer's fixed credential context before interpreting packets.
  Next qualify dedicated server descriptor handoff and complete producer authority,
  then bind actual worker observations under all original lifecycle fences. Do
  not infer active-worker, global replay, pending-I/O or WRITE qualification.
  The private fixed-producer status observation is now consumed by a separate
  original-object composition in the explicit `file` guest. A fixed authorized
  client opens one existing synthetic file once, without create/truncate/reopen.
  The service retains the original O_PATH object through its original share
  root and matches device/inode plus complete session/tree/server/open identity.
  Exact configured producer name `Writable` is calibrated, not case-folded.
  Complete original storage/identity rechecks precede and follow admission and
  recur under the same exclusive serialized supervisor. Accepted cancellation
  verifies client/daemon group settlement while the object,15 inputs and both
  authorities remain held until full runtime Close. Repeated-close/closed
  refusal and FD/base equality pass in an actual cleaned-source ARMv5 guest.
  Root/non-root vet/race3, Windows preflight and ARM cross-compilation also pass.
  The fixture omits only a measured duplicate pre-supervision Observe, retaining
  Start's post-admission and supervisor's complete rechecks and all prior limits.
  The focused proof alone does not imply a current full image,
  hosted failure repair, in-flight work, durable reconnect or product safety.
  The separately qualified idle-open-file alias-loss proof below does not
  qualify in-flight faults or uncertain teardown.
  The private original-session-pair recheck prerequisite now passes root-isolated
  host race-count3 and a focused actual ARMv5 native campaign. It requires the
  same complete pair before target-only revocation, refuses the old pair afterward
  and distinguishes validated inventory change from command/parser/deadline
  failure. All old same-peer/access/stop/FD/base guards and session45/guest180
  remain; the two new proof fields are mandatory in the 66-test driver.
  This is NOT a composed-storage held-session fault, retained data handle,
  in-flight/durable reconnect, complete changed image or recovery qualification.

  The composed held-session source-loss packet now passes all seven fresh
  ARMv5 overlay guests plus root/non-root host checks. The SAME original
  service retains one fixed authorized client; the enabled ungranted account
  stays excluded. Complete original-session observations precede the alias
  cover. Client and daemon stop/reap; originals and all15 private daemon inputs
  remain retained. Old observers refuse the additional group and restoration/
  repeated Close cannot revive or release review. Parent FD equality and base
  hashes pass. All1,260 witnesses match; existing startup40/data20/supervision20/
  child90/guest180 and worker limits remain.

  **Normal held-client retirement qualified, host/QEMU only:** the SAME fixed
  authorized holder passes accepted idle cancellation and normal full runtime
  Close in a NEW separately enrolled `held` guest. Original session, identity/
  backend/complete mounted roster and RO/RW grants remain; the excluded account
  is not admitted. Both group absence/reap and unused two-client gen0 census
  precede retained-input release; all three older observers refuse the extra
  group. BOTH original authorities stay busy until full runtime Close. Repeated
  healthy Close, closed-observer refusal, final FD equality and base hashes pass.
  Root/non-root vet/tests/race3 and all EIGHT actual ARMv5 overlays pass on 1,263
  unchanged inputs (970 API inputs), with 67 verifier tests and all prior proofs/limits.
  No new privilege, image/volume, HTTP or physical-device action is introduced.

  **Original-open-file source-alias loss qualified, host/QEMU only:** the
  mandatory `file-source` guest reuses the original data opening, object/session
  witness and complete exclusive supervisor. Actual source cover leads to
  verified whole client/daemon stop, with the file, 15 inputs and BOTH original
  authorities retained in review. Removing the exact cover and repeating normal
  Close cannot revive/release authority. Parent FD/base proofs and all ten
  independently enrolled ARMv5 overlays pass on 1,270 frozen inputs (977 API
  inputs), with independent actual-log/every-source replay and 71 verifier tests.
  No timing/guard relaxation or physical disk action; changed full-image/archive/
  SBOM audit and own-head hosted qualification remain separate.

  **Next bounded host/QEMU packet:** qualify actual pending I/O loss and
  late/uncertain cleanup separately. Keep idle IPC$ and actual-open-file proofs
  distinct; the new alias-loss proof holds an idle opening, not a pending write.
  A distinct fixed same-open client now passes host C mocks (ASan/UBSan) and
  ARMv5 compile/link only; it is NOT installed or wired to an Owner/guest.
  One fixed pre-existing object, one non-creating/non-truncating open, fixed
  offset/payload and one library write; wrapper errors/partial/auth drift refuse
  without retry/reopen or uncertain library cleanup. Notices are not proofs.
  Next qualify its retained executable/library/config/root construction,
  fixed nonroot launcher and original process lifecycle before actual use;
  then original session/server/open/object and pending request-to-extent/cache/
  journal correlation before any fault. Do not widen the existing root helper
  or relax the existing idle observer. Compile/mocks are not runtime admission,
  loader/transport/no-reconnect or pending-I/O-loss qualification. See the
  [bounded prerequisite check](support/QEMU-FAST-TESTS.md#dedicated-same-open-client-prerequisites-host-and-qemu).
  Require
  evidence that the actual original handle is open under the retained authorized
  session before fault injection; a successful earlier transfer or IPC$ echo is
  not sufficient. Never substitute a new login, backing object or backend.
  Verify whole-group settlement before any release; uncertain results preserve
  the first error, review and authority without retry/restart. Do not infer
  durable reconnect, data integrity or recovery from idle-session coverage.
  Hosted source-child data failures still need an exact-head local feedback
  loop and a causal fix before promotion; local green is not one.

  The fixed operation/worker-stage feedback seam now passes root/non-root
  host/race and all seven actual ARMv5 overlays on1,262 unchanged inputs.
  Private data-error wrappers preserve existing error/review semantics;
  only allowlisted operation/phase/reason rows survive diagnostic relay.
  Unknown labels, secrets and diagnostic-contaminated success proofs refuse;
  child-output1,024 and all existing deadlines remain unchanged. Guard/coordinator
  failures stay coarse. This improves the feedback loop only: no intermittent
  failure was reproduced or causally fixed. The normal held-retirement packet
  above adds a distinct qualification, not a hosted-failure fix.
- **M4.6 — Product persistence.** Reboot with saved policies, identities and data;
  verify activation of the intended revision and no recreation of credentials,
  permissions or missing directory trees as a recovery shortcut.

**Start in:** [fileservice](src/phantowd-api/fileservice/README.md),
[smbconfig](src/phantowd-api/smbconfig/README.md),
[nfsconfig](src/phantowd-api/nfsconfig/README.md), M1/M3 stores and guest fixtures.

**Acceptance:** actual permitted/denied clients, ownership/ACL checks, multiple
connections, volume substitution/loss and restart cases pass. Observe effective
access, not just rendered text or daemon exit status.

## M5: Product web management and security

**State:** development UI/authentication exists. **Depends on:** each backend
milestone before enabling its controls; M1/M6 for deployment.

- **M5.1 — Secure first use.** Define owner-presence/enrollment and reset recovery
  without default passwords or unauthenticated remote enrollment takeover.
  Preserve admin/file-service identity separation. No reset may silently erase
  data or ownership.
  The ordinary API starts only with initialized administrator credentials.
  A trusted supervisor can provision the first administrator over private
  stdin and a locked, empty credential directory on FD 3. Browser enrollment
  is limited to the QEMU development build. An operator can enter and
  confirm the credentials on an admitted foreground root console while
  provisioning or resuming RC0 state. The same independently confirmed
  policy and TLS grants apply. The clean RC0 comparison requires the
  console provisioning, resumption and retry records from both ARMv5 lanes
  before accepting the authenticated recovery.
  Both independent lanes at `6fc9885` passed. A local replay matched all
  twelve allowlisted files and verified the console and HTTPS recovery
  records against the official same-attempt comparison receipt.
  [Clean RC0 console provisioning and recovery](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47050695917)
  Offline administrator review classifies the original credential store
  under the same state and account locks. It reports a validated revision,
  an absent or empty store, pending publication, invalid data or unfamiliar
  entries without disclosing credentials or changing the files. The RC0
  management fixture checks live refusal, the original revision and retained
  pending evidence before continuing authenticated HTTPS recovery.
  An explicit offline recovery command preserves an unpublished administrator
  stage in the protected state root while validating the independently known
  current revision. The ext4 fixture checks refusal before publication,
  retention of the original inode, safe retry, collision refusal, renewed
  boot grant publication and subsequent authenticated HTTPS.
  Both grant publication commands and the supervisor check the original
  credential store. A stage appearing after grant publication puts the
  stopped grant in review and blocks startup until offline recovery. The
  managed API also refuses pending evidence under its own account lock.
  The password interruption rehearsal uses the live HTTPS change endpoint on
  disposable ext4, checks revocation of a separate session, and stops QEMU at
  the confirmed commit. The next boot rejects the old password, authenticates
  the replacement and reports revision 2 with the same TLS identity and NAS
  policy. [Password interruption rehearsal](src/phantowd-api/README.md#administrator-password-change)
  With the boot grant withdrawn, a foreground root console can replace an
  existing administrator's password after confirming the account revision.
  It reads the new password twice with echo suppressed and preserves the
  account name. The ARMv5 fixture checks grant and pending-stage refusal,
  then verifies that HTTPS accepts the replacement and refuses the previous
  password and session. The fixture retains the existing TLS identity and
  NAS policy, and a distinct guest boot reloads the committed replacement.
  [Console recovery](src/phantowd-api/README.md#administrator-password-recovery-from-the-root-console)
  Platform admission of the console and state medium, persistent first-use
  authority and recovery from missing or corrupt state remain open.
- **M5.2 — HTTPS lifecycle.** Specify initial certificate trust, device naming,
  replacement/renewal, key permissions, time errors and restart behavior.
  The Linux API accepts one root-owned certificate/key bundle from its
  supervisor over read-only FD 4. The standard API fixture exercises this mode
  with administrator state on FD 3. The RC0 supervisor opens that bundle, and
  the local `--provision-rc0-tls` mode installs the first valid origin-matched
  identity. Both refuse while staged publication remains. Client trust and
  issuance stay with the operator. Offline replacement requires the current
  leaf fingerprint and the exclusive state-root lock. The QEMU gate compares
  both identities actually served before and after separate guest boot cycles.
  The local TLS review reports current and staged role states and readable
  leaf fingerprints under that lock. It reports validity dates relative to
  the device clock and the origin name match separately, so an operator can
  distinguish a date problem from an origin mismatch while management is stopped.
  An operator can resume a complete stage
  using the previously recorded current identity and the independently approved
  staged identity. An already published match is reconciled without replacing
  it. An explicit offline command preserves a private incomplete stage in one
  protected retention slot after confirming the prior identity. It leaves the
  active identity untouched and lets first provisioning proceed or a valid
  previous identity serve again. A complete stage, unsafe metadata or occupied
  retention slot requires separate review. Physical power-interruption and
  device time recovery remain to be qualified.
  The authenticated system snapshot reports the active HTTPS leaf's UTC
  validity interval and its status according to the device clock. The ARMv5
  maintenance boot compares both dates with the peer certificate. Chromium
  checks the dashboard expiry against the fixture certificate and the
  disappearance of the value after a failed refresh.
- **M5.3 — Typed operation API.** Map privileges and state transitions to endpoints.
  Preserve strict decoding, origin/Host validation, CSRF, bounded requests,
  generic errors and per-operation concurrency limits. Long jobs return durable
  identity/status; cancellation must distinguish requested from actually stopped.
- **M5.4 — Complete workflows.** Setup, system health, disks/arrays, shares,
  identities, iSCSI, network, updates and recovery screens must show freshness,
  partial failure, confirmation/preview and observed results. Do not display
  configuration-only saves as successful service changes.
  **M5.4a — desired-policy change review (partial; locally tested):** after the
  existing whole-policy preview, compare explicitly loaded baseline/candidate
  by stable definition/user IDs and exact NFS CIDRs. Semantic before/after
  rows cover volume/user references, SMB definitions/grants and NFS definitions/
  client access, squash, anonymous IDs and security. Reordering/revisions alone
  are not access changes. At most 512 changed entries; larger/ambiguous reviews
  refuse without partial output or Save. Text-only semantic table and candidate
  lifecycle clearing add no endpoint, request, automatic save, activation or
  browser persistence. Complete DOM/Windows/native tests and actual ARMv5
  embedded-asset standard/two-boot overlay pass. Real-browser/accessibility,
  hosted feature and production management remain separate gates; no current
  service or filesystem permission is inferred from this desired comparison.
  **Cross-protocol pair advisory (locally tested extension):** loaded baseline
  and candidate identify equal/nested SMB/NFS folders by stable share/export
  IDs on the same policy VolumeID, including pairs removed from the candidate.
  Counts cover the complete bounded pair census; retain only64 sorted details
  with an explicit remainder. Missing lexical overlap is not alias/effective-
  access proof; SMB and NFS revocations remain independent. The advisory limit
  does not block Save. Complete DOM/Windows checks, pinned Linux tagged
  API vet/race, fixed fuzz/contracts and actual ARMv5 standard/two-boot overlay
  pass on the combined increment. Counts/retention limits are fixture-tested,
  not measured browser/device performance. Hosted acceptance, browser and
  product activation remain open.
  **M5.4b — desired-policy backup and reviewed restore (partial; locally tested):**
  The complete NAS API also previews lossless candidates for the existing whole-
  policy PUT. The dashboard reviews all three protocols with exact capacity
  display, explicit save and uncertain-reply reconciliation. Service activation
  is separate. Load current state, download the private definitions backup or
  select one bounded versioned file. Validate original bytes server-side,
  require the observed expected revision and rebase every policy revision only
  after strict validation. Review the whole replacement with M5.4a and require
  the existing explicit CAS Save; preview never commits. Preserve auth/CSRF,
  shared request admission, deadline/session lifecycle, stale-writer refusal and
  uncertain-write reconciliation without automatic retry. Complete backups
  carry private names, networks, filesystem UUIDs and iSCSI definitions.
  Credentials, native accounts and user data require separate backups.
  Windows/DOM, pinned Linux tagged/race-count3 and actual ARMv5 HTTP/HTTPS
  standard/two-boot overlay pass on frozen source. Chromium over the ordinary
  HTTPS management endpoint verifies keyboard review at 390 pixels and recovery
  from a simulated lost save reply. Focus stays on Review until the response,
  then reaches the change table before Save. Reconciliation returns focus to
  the file field and leaves the original PUT count at one. Browser restore
  replies use a synthetic owner. Production persistence, provisioning,
  service composition, recovery and assistive-technology trials remain open.
- **M5.5 — Accessible efficient UI.** Keyboard operation, labels/focus, narrow
  viewports, screen-reader status and high contrast; bounded static assets and
  shared observations. Avoid per-client hardware polling, stale-response
  overwrites, duplicate submissions and unbounded retained logs.
  **M5.5a — diagnostic request ownership (partial; locally tested):** one browser
  snapshot generation owns the existing four read-only requests and a 10-second
  deadline, including body decoding and a snapshot-originated auth reread.
  Sign-out/password-change or unavailable/unauthenticated status invalidates
  that generation, aborts its reads and clears observations immediately. Late
  successes, errors, auth bodies and finalizers cannot repopulate a retired
  session, overwrite a new session or unlock its current refresh. Duplicate
  refreshes do not issue another set; no read is automatically retried. Domain
  failures still clear only failed values and report partial freshness.
  Actual-source DOM regression first reproduces retired-session data after
  logout, then passes eleven deterministic cases in five groups. Windows/API,
  pinned native tagged vet/race and actual ARMv5 asset integration plus clean
  two-boot overlay pass on code `fab3b7e`. No server endpoint/authorization,
  privilege, job, hardware polling or service activation changes. Browser abort
  does not prove server/kernel work stopped; real-browser/accessibility and
  product authentication/recovery remain separate gates.
  **M5.5b — authentication focus continuity (partial; host-tested):** a first
  skip link targets the main landmark; headings accept programmatic focus
  without adding tab stops. When an auth boundary hides the focused control,
  move focus to the visible destination heading without scrolling. Initial
  status, unchanged views, unrelated visible controls and retired responses
  do not move focus. Shared keyboard outlines include links, buttons, form
  controls, summaries and explicit tabindex targets; forced-color overrides
  use system colors. Actual-source DOM regression reproduces the missing
  login destination on the previous source and passes after correction,
  including logout, password-change uncertainty and stale-response cases.
  Complete Windows API/UI checks, ARMv5 test cross-compilation and pinned
  Linux embedded-asset tests pass. DOM focus/stylesheet contracts are not
  browser rendering, screen-reader, contrast or whole-image qualification.
  No new request, retry, endpoint, privilege, polling or activation.
- **M5.5c — Secondary text contrast (partial; host-tested).** The small-text
  `quiet` palette now meets the unrounded 4.5:1 numeric threshold against the
  three declared opaque surfaces and the two tested maximum highlight stops.
  The actual embedded CSS regression fails before the color-only correction;
  black/white and equal-color controls check the calculation. Complete DOM/
  Windows API checks, ARMv5 test cross-compilation and pinned Linux embedded
  asset tests pass. This is not computed-style, gradient-rendering, browser,
  screen-reader, all-text WCAG or complete-image qualification. No dependency,
  request, endpoint, service behavior or activation change.
- **M5.5d — Storage display envelope (partial; host/ARM asset-tested).** HTTP
  success with missing/malformed storage data no longer means zero devices.
  Require existing schema2/sysfs/read-only flags, exact count at most32 and
  typed row kind/read-only/removable/block-identity status labels before DOM
  mutation. Invalid storage clears only storage/GPT values, preserving freshly
  received other domains with partial freshness; no new/retried requests.
  DOM regressions cover27 malformed cases, valid empty/32-row boundaries,
  partial-DOM refusal and matching report unavailable/invalid classification.
  Whole pinned Linux tagged vet/units and actual single-boot ARM overlay pass;
  terminal raw guest capture is truncated and kept as such. QEMU serves/checks
  assets, not JavaScript execution. Complete metadata/response-byte validation,
  real-browser/accessibility, two-boot/full/hosted/product gates remain open.
- **M5.5e — Remaining snapshot display guards (partial; host/ARM asset-tested).**
  System memory/uptime/runtime flags, RAID status/health/counts and mount namespace/
  flags/counts now use existing schemas before rendering or declaring freshness.
  Bounds match producers: 16 arrays, 32 members, 128 mounts. Invalid sections
  cannot become empty inventories or clear freshly read independent domains.
  Valid partial/unsupported/unavailable RAID and zero available memory remain
  distinguishable. Rejected private display details yield a fixed invalid report
  marker, not an available aggregate. Four existing requests/session/deadline
  behavior remain unchanged. Actual-source RED/GREEN, 55 additional malformed
  cases, mixed-domain/report/maxima controls and whole pinned tagged Linux units/
  vet pass. Single-boot ARM overlay passes with complete raw HTTP/HTTPS asset
  markers; no browser JS execution, full metadata/byte/provenance, two-boot/full/
  hosted/hardware/product qualification is implied.
- **M5.5f — Diagnostic transport budgets (partial; host/ARM asset-tested).** Existing
  five read-only paths now bound decoded bytes before UTF-8/JSON parsing:
  auth/system16KiB, storage64KiB, arrays512KiB, mounts4MiB. Reject empty chunks,
  more than16384 fragments/depth16/1024 containers; geometric storage avoids
  per-chunk retained objects. No unbounded JSON fallback or Content-Length trust.
  Initial auth gets10s, shared snapshot deadline/session retirement unchanged.
  Failure requests cancellation/releases reader without waiting for uncertain
  cancellation; HTTP status preserved/no error-body consumption/no retry.
  Correct-seam RED/GREEN and native stream size/UTF8/cancel/lock/deadline/max-escape
  controls, whole pinned tagged Linux vet/units and single-boot ARM overlay pass
  with complete raw HTTP/HTTPS asset markers. This is not full JSON/schema/provenance, browser heap/CPU hard
  limits, live/compressed transport, all mutation/import response bounds or
  verified server/kernel stop. See the component contract before extending it.
- **M5.5g — Signed-in browser reconnect (partial; Chromium host-tested).** Run
  `node support/test-dashboard-browser.mjs /path/to/phantowd-api` as a non-root
  Linux user with Node.js 24+, Chromium 146+, OpenSSL and NSS `certutil`.
  Use a test account without a legacy Chromium NSS database so the fixture can
  isolate its trust store with `XDG_DATA_HOME`.
  The ordinary API uses loopback HTTPS with a per-run ECDSA P-256 issuer and
  server certificate and a locally provisioned administrator. Chromium refuses
  the untrusted issuer from an empty trust store and refuses a hostname that
  differs from the certificate after the issuer is installed. On the approved
  origin, sign-in and the dashboard load with ordinary certificate validation.
  After the host daemon restarts with a new key and certificate from the same
  issuer, the same browser loads the original origin with its existing trust
  store. The old session retires, the retained administrator can sign in
  again, and the dashboard shows the replacement certificate expiration.
  [Chromium trust store documentation](https://chromium.googlesource.com/chromium/src.git/+/refs/heads/main/docs/linux/cert_management.md)
  The browser checks username constraints, keyboard activation,
  the accessible refresh label and live status, and the dashboard's viewport
  at 390, 768 and 1280 CSS pixels. Refreshing while disconnected clears stale
  diagnostic values and displays an unavailable status. Refreshing after
  reconnect restores a current sample with the same authenticated session.
  A headless Firefox ESR 153.9 check at `6ccfa97b` used the ordinary API on
  loopback with a private browser profile. Firefox refused both the untrusted
  issuer and the wrong hostname. Keyboard sign-in and refresh preserved the
  expected focus, and the dashboard fit at 390, 768 and 1280 CSS pixels.
  Signing out cleared both tabs. After a management restart, Firefox trusted
  the replacement certificate under the same issuer, retired the old session
  and authenticated the retained administrator.
  The [PR #361](https://github.com/PhantoNull/phantowd-ex4/pull/361) follow-up
  uses a polite, atomic live section for the snapshot result. Before the
  change, Orca discarded the completion event during a burst of inventory
  updates and read the mount rows aloud. Two Linux replays with Firefox ESR
  153.9 and Orca 48.1 announced the credential labels, authentication controls,
  dashboard heading, partial refresh result and return to sign-in. Both used
  native keyboard input, verified HTTPS and synthesized speech. An independent
  ARMv5 build of the prospective merge `1609c7ec` reproduced the `develop`
  reference executable before building the changed dashboard. The candidate
  ran under QEMU user-mode ARM926 emulation, served six source-identical
  dashboard resources over verified HTTPS, and reported its own matching
  executable hash after sign-in. Both clean RC0 builds of `1609c7ec`
  reproduced the ext2 and native SquashFS/XZ images. The replay verified 36
  archives, 30 guest reports and both packaged SBOMs. The independently built
  executable matched the installed binary and authenticated measurements from
  both ARMv5 guests. The ordinary QEMU replay verified four build archives,
  including the RAID1 rebuild result and the unchanged EX4 research DTB.
  GitHub integrated the tested tree and its ordered parents as
  `12027c7b`. The wider operator workflows and physical appliance performance
  need qualification.
  [PR #361 RC0 comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48909975275) ·
  [ARMv5 baseline](https://github.com/PhantoNull/phantowd-ex4/actions/runs/48909975285)
  In a second same-origin tab, a sign-out or password change clears the
  displayed observations and derived support report. This also applies if
  a submitted change has an uncertain outcome. The browser sends a fixed
  notification with no account or credential fields. In-flight diagnostic
  and authentication results cannot restore the retired display. The
  operator can check the current sign-in status from the affected tab.
  Chromium tests use the shared first-party HTTPS session and cover a held
  diagnostic response, a held session check, logout of all panel sessions
  and a password change whose response is withheld after the server accepts
  it. The operator can sign in with the updated password after the single
  submission.
  An in-flight snapshot keeps its button focus and exposes its disabled
  state in Chromium's accessibility tree. Sign-in, sign-out, session
  recheck and password change move focus to the visible heading when the
  active panel disappears. The DOM tests also verify that repeated
  activation during a pending sign-in, session recheck or refresh issues
  only one request or snapshot.
- **M5.6 — Audit and diagnostics.** Record actor, operation ID, revisions and
  redacted outcome; bound retention. Export a sanitized support bundle that
  excludes credentials, private keys, passdb hashes and user file contents.
  **M5.6a — sanitized snapshot report (partial development workflow):** explicitly
  download a versioned browser-created report from the already loaded four-domain
  snapshot. Allowlist runtime/memory values and aggregate sysfs, MD-health and
  mount counts; omit names, paths, identifiers, addresses, configuration and raw
  errors/logs. Preserve per-domain unavailable/invalid/partial states and report
  browser receipt/export times with unknown age after clock regression. Cap
  output at4 KiB; never retain original inputs in the report factory, poll,
  authenticate again or perform device operations. Refresh/session retirement
  immediately clears report authority; late replies cannot restore it. Blob
  URLs and temporary anchors are disposed. This is not trusted attestation,
  an atomic inventory, SMART history, appliance backup or operation audit.
  The Chromium HTTPS fixture downloads the actual file by keyboard at a
  390-pixel viewport, keeps focus and verifies the 4 KiB limit and absence of
  new API requests. A pending refresh withdraws the previous export. A
  disconnected refresh produces a new file with all four domains unavailable.
  An explicitly loaded update trial status can be included with its own
  browser receipt time. New snapshot and supervisor checks retire that value,
  and late or invalid replies cannot add it back. The keyboard download
  verifies interrupted publication is included after a successful check and
  omitted after an offline refresh.
  The same authenticated supervisor response reports the current management
  state filesystem allocation status. On generated ARMv5 ext4 media, a
  guest observes space available, exhausted ordinary data blocks and
  restored space in order through authenticated HTTPS after real ENOSPC.
  The dashboard and sanitized report carry the fixed label, bytes available
  outside the filesystem reserve and free inodes from the same observation.
  The ARMv5 fixture matches the counters to ext4 during inode exhaustion,
  block exhaustion and read-only operation. The counters expire with the
  existing supervisor observation.
  An authenticated data volume space check reports the same allocation
  counters by logical volume ID from the supervisor's admitted mount
  descriptors. The ARMv5 registry-publication fixture compares the reported
  counts with ext4 before and after the second volume is admitted. The mounted
  volume awaiting admission is absent from the first report.
  The clean-build comparison requires both one-volume seed checks and the
  two-volume reopen check from each lane, before the final result of its boot.
  The HTTPS Chromium fixture exercises the volume check with the keyboard,
  verifies the live status and list in the accessibility tree, and checks
  that a 64-character volume ID fits a 390-pixel viewport. Refresh retires
  the old volume result and cancels an outstanding check.
  The sanitized report includes data volume counts by allocation state
  from a successful manual check, with its own browser receipt time.
  It omits volume identifiers and individual counters. Chromium verified
  keyboard download and retirement after refresh. A verified empty set
  exports zero counts.
  Other browsers, screen-reader use and the remaining audit workflow are open.
  The authenticated RC0 dashboard now reports the original SMB, NFS and iSCSI
  supervisor states separately from the saved definitions. A mount failure
  maps to review-required after the corresponding lifetime detects it.
  When an approved storage source can no longer be verified, the retained
  reason appears alongside the service state. The private channel supplies
  bounded states and reasons without paths or raw errors.
  Active service and failure checks run over verified HTTPS in the ARMv5
  fixtures. A refusal from a protected snapshot read clears the displayed
  data immediately and cancels its siblings. One session recheck can load
  a fresh snapshot after authentication. Persistent audit history and
  operator recovery remain open.

**Start in:** `src/phantowd-api/http.go`, authentication handlers, `ui/`,
component API contracts, `support/test-dashboard-ui.mjs`.

**Acceptance:** real-browser responsive/accessibility checks plus DOM/HTTP tests;
expired/revoked sessions, concurrent tabs, disconnects and uncertain writes cannot
publish stale success or widen privileges. Complete a threat-model review before
exposing management on a LAN.

## M6: Network and system services

**State:** internal desired-policy model tested; product application planned;
board network observations limited.
**Depends on:** M1/M5; M7 for physical networking.

- **M6.1 — Network domain.** Specify DHCP/static addressing, subnet masks, routes,
  DNS, hostname and both physical interfaces. Validate conflicts and interface
  identity; do not hardcode an operator network or assume all LANs use /24.
  **M6.1a — desired syntax (partial):** the internal
  [networkpolicy contract](src/phantowd-api/internal/networkpolicy/README.md)
  validates schema-1 IPv4/IPv6 modes, static aliases, default priorities,
  non-default routes, hostname and manual/automatic DNS for two logical slots.
  Bounded strict JSON, duplicates, cross-slot static subnet conflicts,
  gateways and route ties are checked. Windows preflight, pinned Linux
  vet/race, fixed-count mutation/fuzz tests and same-boot ARMv5 QEMU plus
  the clean two-boot overlay pass. No network syscall, persistence or HTTP.
  Slots are NOT qualified kernel/factory identities. Next M6.1 work must
  admit actual interfaces and observe current/leased address conflicts; the
  model cannot establish connectivity or authorize application. Cached overlay
  is not a new full Buildroot image, EX4 test or product qualification.
  **M6.1b — private kernel observation (partial):**
  [networkinventory](src/phantowd-api/internal/networkinventory/README.md)
  uses fixed bounded link/address netlink dumps, namespace pin/checks and two
  matching samples. Interrupted/filtered/truncated/incomplete dumps, malformed
  records, namespace/set drift and cancellation refuse without retry/partial
  output. Raw names/MACs/addresses/state stay private; summary is redacted.
  Native unprivileged collection/race/mutation/fuzz and actual ARMv5 same-boot
  kernel observation plus clean two-boot overlay pass. Recheck is not an event
  subscription, generation lease, factory identity or atomic snapshot. Remaining
  M6.1 work: board-qualified slot bindings, route/use/conflict and DAD admission,
  fresh authority and production integration. No policy application or HTTP.
  **M6.1c — configured FIB observation (partial):** the same private collector
  now includes bounded IPv4/IPv6 configured routes across all returned tables,
  terminal/local routes, source/destination prefixes, effective table, metric,
  gateway/via, preferred source and correlated interface/ECMP references.
  Attribute ordering is normalized; ECMP member order is preserved (M6.1e
  corrects the earlier sorting assumption). Unknown attributes, nested metrics
  and referenced nexthop IDs remain private and explicitly unresolved. Semantic
  changes refuse matching samples; volatile cache usage/expiry is excluded,
  reported cache error retained. Fixed strict requests exclude cached exceptions;
  only the declared route scope accepts Linux's FILTERED response flag.
  Link/address filters and interrupted/truncated dumps remain refused.
  Windows preflight, pinned Linux whole-API vet/race, generated wire tests,
  bounded fuzz and actual ARMv5 route assertion plus two-boot overlay pass locally.
  No route lookup/evaluation, rule/object dump, event lease, reachability,
  persistence, application, HTTP or physical qualification follows.
  **M6.1d — private IP routing rules (partial; locally tested):**
  two fixed strict IP-family dumps, checked response family, prefix/scalar/range
  framing and bounded private semantic equality. Preserve within-family order,
  same-priority ordering and duplicate multiplicity; normalize only family dump
  order. Detached interface, goto/complex/unknown semantics remain unresolved.
  Native actual unprivileged capture/race/fuzz and Windows preflight pass.
  QEMU multiple-table support is requested/audited in the existing network
  fragment; refresh Linux within the same cache, not a new output namespace.
  Complete cached new-kernel integration passes on unchanged `e0986fc`, including
  actual same-boot positive rule assertion, clean two-boot and all other guest
  lanes. Seven exported hashes and image/export/target API equality are checked
  independently; resolved kernel options are audited. This is local cached
  evidence, not hosted topic or independent clean-build qualification. Production
  EX4 profile/configuration remains a separate gate. No rule evaluation or apply.
  **M6.1e — private nexthop objects (partial; locally tested):**
  one fixed strict AF_UNSPEC dump observes all returned objects, not just route
  references; completed empty and missing rosters are distinct. Bound 128
  objects/32 ordered members, correlate local OIF and route/group IDs, reject
  missing/duplicate targets and group nesting, retain effective 16-bit weights.
  FDB/encapsulation/unknown semantics and resilient groups without bucket
  observations remain unresolved; joined route IDs still grant no routing
  authority. Object dump/attribute order is normalized, member order preserved.
  Two complete sets/recheck must match, with private IDs/count-only summary.
  Inline ECMP sorting reproduced a real hidden-drift regression; corrected
  parser preserves order and non-adjacent duplicate refusal. Pinned no-flag LWT
  encapsulation framing has a separate RED/GREEN test. Native whole API
  vet/race, actual UID1000/zero-capability collection/FD counts, 25,000-execution
  object/route fuzz and Windows preflight pass. Actual ARMv5 kernel collection
  plus nonempty generated weighted-group assertions and clean two-boot overlay
  pass on code `319a331`; those overlay checks alone are not a full image/SBOM
  build or independent clean/hosted/physical qualification. The subsequent
  complete cached integration passes on `cec1527`; PR #74 then passes its own
  exact `02bdb0c` host/QEMU checks and integrates as `f19e6eb` with whole-tree
  equality. No physical networking or release qualification follows.
  Live nonempty kernel-group behavior remains a separate acceptance gap.
  **M6.1f — local address preflight (partial; locally tested):** privately join
  a validated policy and complete immutable inventory through exactly two
  transient slot-to-ifindex bindings. Return overlapping diagnostic counts,
  never admission: exact/missing prefixes, same-address/peer use and subnet
  overlap anywhere locally, conservative link/address flag blockers, scoped
  local gateways, unresolved dynamic families and disabled unbound slots.
  Validate every bound link, including disabled slots; reject invalid/copied/
  canceled inputs with zero output. Observe interfaces outside the bindings;
  handle /16,/31,/32 and IPv6, alias flags and link-local gateway scope explicitly.
  Windows preflight, complete native tagged vet/race, fixed 2,000-case mutations,
  existing bounded fuzz/feedback contracts and actual ARMv5 standard/two-boot
  overlay pass on code `68fae6b`, tree-identically rebased as `8bf993d`.
  The generated fixture is mandatory in the existing boot, with actual kernel
  collection checked separately. No new stage, parser, syscall, privilege,
  endpoint or network change. Counts do not prove external address availability,
  policy ownership, address lifetimes/DAD or routing/DNS reachability. Factory
  binding, fresh authority and M6.2 recovery/application remain open.
  **M6.1g — Manual network diagnostics.** The authenticated RC0 dashboard
  exposes only aggregate kernel counts, with explicit unavailable status for
  incomplete observations. The RC0 kernel profile requests both routing
  rule families, and the management QEMU fixture awaits the same authenticated
  result over HTTPS. The fixture uses one authenticated session to observe
  a temporary guest loopback address being added and removed. It requires the
  address count to rise by one and all counts to return to their baseline.
  The sanitized support download can include those same eight counts and
  their browser receipt time for the current snapshot. Refresh and session
  retirement clear the observation. Export uses the already loaded data.
  Physical networking and recoverable network changes remain separate
  qualification work.
- **M6.2 — Recoverable changes.** Apply changes as a trial with explicit confirmation
  and a safe timeout/recovery route. Loss of the management connection must not
  strand the owner permanently. Qualify reboot mid-trial and address conflicts.
  A Linux journal retains both exact policies and the original boot identity.
  Only an observed candidate and a matching management confirmation before
  the deadline select the new policy. Restart or expiry selects the previous
  policy. The owner checks the elapsed deadline again after syncing the
  confirmation and before clearing its publication intent. If it expires
  during that write, the journal keeps the previous policy and the owner
  leaves the candidate lease unpromoted.
  A private Linux link rehearsal qualifies a single additive static IPv4
  alias on the same subnet. A client verifies the certificate, logs in to
  the normal RC0 management binary through both addresses and reads system
  diagnostics. It confirms the candidate or observes the alias disappear on
  expiry while the original address stays reachable.
  The Linux link owner also stages a finite kernel address lease after
  durably recording the proposal and matching the supplied port's ifindex,
  MAC and original IPv4 prefix. In an isolated two-namespace test, HTTPS
  responds on the leased address, the owner is killed, the kernel expires
  the alias and the reopened journal records the previous policy. The
  original management address and main routes remain available. With a
  network owner attached, the HTTPS handler promotes the leased address
  only after an authenticated request through that address names the exact
  candidate digest. The journal records confirmation before promotion. A
  private-link test verifies fresh HTTPS connections at both addresses after
  the original deadline and reloads the confirmation. The startup supervisor
  accepts an optional trusted slot and MAC, and resolves a new ifindex before
  replaying a durably confirmed address. Private-link controls reset the
  address table, rerun startup replay and refuse an unconfirmed candidate
  from another boot. The unprivileged management process forwards confirmation
  through its retained Unix channel to the original supervisor. That action
  keeps policy and service status usable after an ordinary network refusal.
  The panel can review and start the exact alias proposal pinned by the
  launcher. The supervisor accepts the reviewed digest only through the
  original address and creates a finite lease. The owner probes that one
  candidate on the bound Ethernet link before installing it or replaying
  it after a reboot. A conflict leaves the original address selected.
  The authenticated status check compares the journal with both addresses
  and the candidate's live kernel lifetime. A missing address, a lease extending
  past the trial deadline, or a finite lease after confirmation requires review.
  For an active unconfirmed trial, the status reports the remaining whole
  seconds at observation using the shorter of the journal and kernel lifetimes.
  The dashboard displays that sample alongside the confirmation instructions.
  A private-link HTTPS test checks these cases and confirms that startup
  restores the approved address while preserving the original HTTPS endpoint.
  When startup finds an interrupted trial journal, the ordinary init service
  retains management access and reports reconciliation through authenticated
  HTTPS. An ARMv5 guest with a matched virtual Ethernet port verifies that
  the stage keeps its original bytes and inode, trial mutations are refused
  and the NAS policy remains readable.
  With the boot grant withdrawn, the root console can review the journal,
  preserve its unpublished stage and transaction marker, or finish syncing
  an already named approved record. Both recovery actions require a
  separate exact copy of the approved current trial. The ARMv5 fixture
  preserves a would-be confirmation without selecting it, clears a separate
  post-publication marker while keeping the approved applied record. A
  named confirmation with an active intent now recovers the original policy.
  The console preserves a partial recovery stage while the intent still
  fences the confirmation. The fixture verifies over authenticated HTTPS
  that startup selects the original address after the finite lease expires.
  The ARMv5 prepare guest verifies the same kernel lifetime distinction on
  an isolated virtual Ethernet hub and replays the confirmed lease.
  Status and startup replay check that the alias is secondary, has global
  scope and carries the no-prefix-route flag. The guest replaces the
  confirmed alias with a plain address. Replay requires review and leaves
  both addresses present, then restores the confirmed alias after the
  fixture removes the unexpected address.
  The two-boot fixture carries a confirmed address and a live, unconfirmed
  trial on disposable ext4 across a guest reboot. The second kernel enumerates
  the approved MAC at a different interface index. Recovery retains the
  original IPv4 address, leaves the unconfirmed alias absent and reinstalls
  the confirmed alias permanently with the expected route flags.
  Both clean ARMv5 lanes at `ec56271` passed the two-boot network trial.
  A local replay matched both retained network records to the same attempt
  and independent image comparison.
  [Clean build and network records](https://github.com/PhantoNull/phantowd-ex4/actions/runs/47048222808)
  The dashboard releases its status control when the start or confirmation
  deadline passes, including when the transport stays pending. It requires a
  fresh status read before presenting another action. A late successful reply
  cannot resolve the earlier outcome in the dashboard.
  Factory port identity, LAN address allocation, ongoing conflict handling,
  broader changes and physical testing remain open.
- **M6.3 — Port modes.** Validate independent interfaces before choosing failover
  or bonding modes. Document loop risks and switch requirements. Two sockets on
  the rear do not imply bridged, bonded or simultaneously qualified operation.
- **M6.4 — Time/discovery/administration.** Define RTC/NTP failure handling,
  local service discovery, firewall defaults and optional key-based SSH/SFTP.
  Debug access is opt-in; management is not internet-exposed by default.
  The authenticated system snapshot and dashboard report the Linux kernel
  clock's synchronization state, including an unavailable observation.
  This is a read-only query. RTC accuracy, selection and trust of time
  sources, and synchronization configuration still require qualification.
- **M6.5 — System jobs.** Time schedules, notifications and shutdown/reboot are
  typed, authorized and coordinated with services, active storage operations and
  cooling. Bound retention and notification repetition.
  The root console exposes the existing NFS-confirmed stop through the normal
  init hook. The mixed-service ARMv5 fixture unmounts NFS, disconnects SMB and
  keeps the original iSCSI session active. It requires the console to report a
  pending drain while authenticated HTTPS and the storage still work. After
  iSCSI logout, the same console action must release all three services and
  their storage before the boot grant can be withdrawn.
  The maintenance stop now keeps the lifecycle lock through the service
  stop and grant withdrawal, so startup requires a new grant. The NFS variant
  requires the operator's explicit drain confirmation. The ARMv5 rehearsal
  checks refusal and authenticated HTTPS with an active NFS export, then
  checks teardown, withdrawal and a repeat request. Physical mount and power
  control still require the dedicated EX4 qualification.

**Acceptance:** host network-policy tests, isolated QEMU namespaces/clients where
appropriate, then both EX4 ports under sustained traffic, reconnect, reboot and
recoverable-configuration trials. Report exact factory MAC identity handling;
do not fabricate or clone addresses.

## M7: EX4 board, controller and thermal qualification

**State:** hardware research only. **Entry:** a separately approved plan with
stop conditions and suitable equipment/media; not ordinary software work.

- **M7.1 — Evidence inventory.** Map supported board revisions, SoC/RAM, UARTs,
  GPIO/pinmux, interrupts, controllers and boot handoff. Keep model-specific
  evidence and source attribution next to board definitions.
  The [EX4 hardware qualification matrix](board/wd/ex4/HARDWARE-QUALIFICATION.md)
  records the current release scope and the remaining evidence by capability.
- **M7.2 — Controller protocol.** Passive internal-UART captures first; qualify
  framing/checksum, selectors, timing, replies, asynchronous alarms and failure
  behavior. Console UART is not the management-controller UART. Validate parser
  fixtures before considering any transmitted control command.
  **M7.2a — passive receive restart (host-only):** static byte-identical final/
  older daemon and direct RS232-read evidence establish immediate0xfa restart.
  Decoder refuses interrupted standalone frames and recovers following frames
  without inventing button events, independent of capture chunk boundaries.
  Keep15-byte buffering and unknown checksum status. Generic ACK flag evidence
  does not establish command correlation. No serial opener/transmitter, safe fan
  setting, active hardware or complete wire-protocol qualification is provided.
  **M7.2b — length-specific passive dispatch (host-only):** classify7-byte
  thermistor replies by fixed03/08 prefix plus supported sensor1/2 and status
  families40/41/42 by byte1; only MCUVer is eligible at15bytes. Leave13-byte
  envelopes unclassified because the legacy RTC path bypasses selector checks.
  Preserve raw dispatch bytes, bounded diagnostics, unknown integrity and no
  temperature conversion. Acceptance: actual regression failures before fixes,
  all38templates across3lengths, sensor/status byte boundaries, capture splits,
  CLI behavior and complete Windows/pinned Linux vet/race/fixed-count fuzz.
  This does not establish checksum/payload validity or authorize hardware I/O.
- **M7.3 — Cooling safety.** Independently measure temperature and fan/tach
  behavior. Define startup-safe fan state, unavailable/stale sensor handling,
  controller/daemon failure, overtemperature and safe shutdown. Do not disable
  watchdogs or alarms to prolong an unstable experiment.
  An [in-memory assessment](src/phantowd-api/internal/thermalpolicy/README.md)
  exercises the startup and operating decisions against synthetic calibrated
  readings. Missing evidence holds startup or requests shutdown during
  operation. A fresh critical temperature, fan underspeed or controller fault
  requests shutdown in either phase. Hardware calibration, a trusted provider,
  actuator behavior and durable recovery remain open.
  The profile also sets the maximum span across usable temperature,
  tachometer and controller acquisition windows. Age uses the earliest possible
  sampling time. Unknown, stale or unfinished windows cannot establish
  readiness. Fresh hazards retain shutdown priority.
  The in-memory supervisor evaluates current evidence on explicit workload
  admission, and preserves the first shutdown decision for its lifetime.
  A regressed observation time holds startup or requests shutdown in operation.
  A complete normal assessment can clear an operating warning within the
  profile's required cooling recovery interval. Missing that deadline requests
  shutdown and the restart guard retains the reason. The supported interval
  and assessment schedule require dedicated-board evidence. The Linux restart
  guard records that supervision is armed before
  admitting work. The thermal owner can schedule the earliest freshness or
  warning deadline independently of the reader. A missed assessment latches a
  shutdown decision at that deadline, and the restart guard retains its reason.
  A same-boot restart requires shutdown even if the previous
  process died before recording the cause. The first fault flags can be saved
  after dispatching protection. RC0 startup withholds approved data mounts and
  SMB, NFS and iSCSI when cooling remains unqualified. Management can report
  `cooling_unverified` over authenticated HTTPS. The exact Versatile PB research
  profile still runs the isolated software rehearsals. A guest fixture with
  inaccessible board evidence verifies the hold with all three services requested.
  The storage owner requires cooling at registry entry, before service
  mounts and before handoff. A [two-guest rehearsal](board/wd/ex4/THERMAL-QUALIFICATION.md#cooling-loss-during-volume-setup)
  exercises a synthetic fan stop and caller cancellation during a real bind.
  It checks rollback, registry release and refusal to resume the failed owner.
  Active QEMU service owners now share a rechecked admission basis with
  sticky loss. The two-guest mixed fixture completes writes over SMB, NFS and
  iSCSI, then covers the board evidence while the sessions remain open. The
  owners quarantine their original ingress and report cooling review over
  authenticated HTTPS. Restoring the model observation leaves quarantine in
  place. The fixture verifies the saved backing bytes, refused new connections
  on all three protocols and blocked lookup from the existing NFS mount.
  The original iSCSI session also submits a new READ after quarantine.
  The guest verifies that it reaches TCP and times out on the same socket
  while backing data and HTTPS remain available.
  The clean comparison requires both lanes' startup and runtime cooling
  records. The [runtime replay](support/REPRODUCIBILITY.md#check-rc0-cooling-loss-during-active-sessions)
  checks both serial logs against the matching release research image receipt.
  Integrating a qualified provider, confirmed actuation and dedicated-board
  qualification remain open.
  RC0 management distinguishes another board from missing, invalid or
  ambiguous SoC temperature evidence. Only a fresh readable EX4 kernel
  observation supplies a numeric value. Versatile PB is checked over
  authenticated HTTPS and EX4-specific cases use synthetic sysfs inputs.
  The collector retains each inspected thermal zone descriptor, repeats
  the zone census and board identity read, then rechecks the registered
  directories before publishing. An observed roster or identity change
  makes the reading unavailable. An incomplete temperature line is invalid.
  The [cooling qualification plan](board/wd/ex4/THERMAL-QUALIFICATION.md)
  defines the timing, independent measurements and stop evidence for the
  dedicated unit. Its host replay tool checks reviewed measurement timelines
  against the shared supervisor and records the decisions with a trace digest.
  The shared supervisor latches a missed operating deadline even when a
  trace jumps directly to a later fresh sample without a timer step, so the
  replay cannot certify uninterrupted cooling across a gap in observations.
  The supervisor and [fan replay](src/phantowd-api/cmd/ex4-cooling-replay/testdata/synthetic-fan.json)
  accept a calibrated continuous pulse count with acquisition and last-edge
  bounds. Synthetic tests cover an ambiguous speed, a complete stop, a late
  stop hidden by an acceptable average, interrupted observations and the
  retained shutdown reason after supervisor loss. The [Linux GPIO recording
  replay](board/wd/ex4/THERMAL-QUALIFICATION.md#replay-recorded-gpio-events)
  checks sequence loss and pauses both within and across consecutive samples.
  The candidate tachometer line comes from three matching WD libraries and
  the pinned Kirkwood kernel. Board acquisition, measured
  limits, control and physical shutdown remain open.
  The dashboard and sanitized support report now share validation of the
  sensor state and millidegree value. A failed system refresh clears the temperature from both.
  Stage B3 carries a signed arithmetic fix for the pinned Kirkwood kernel
  driver. On ARM32 the unpatched driver converted register code 323 to
  314493 m°C instead of -733 m°C. The build tests all 512 register values
  with the validity bit set and cleared, then compiles the sensor-only
  research image. Calibration and actuator testing remain physical gates.
  [Pinned Linux driver](https://raw.githubusercontent.com/gregkh/linux/v6.18.55/drivers/thermal/kirkwood_thermal.c)
- **M7.4 — Peripheral support.** Qualify SATA bays, USB, RTC, LEDs, LCD, buttons,
  watchdog and power control. Hardware alarms override cosmetic display choices.
  Record LED/button semantics and shutdown completion, not just driver presence.
- **M7.5 — Non-persistent boot.** Keep research targets and product configuration
  separate. Audit enabled write-capable subsystems, readiness/stop markers and
  state effects before a RAM trial. Never turn a narrow B3 success into a blanket
  authorization for longer boots or attached data disks.
- **M7.6 — Recovery foundation.** Determine exact NAND geometry, ECC/OOB,
  bad-block policy, vendor headers/checksums, boot validation, environment and
  device identity dependencies. Verify backups and an independent rescue path.
  A raw image copy or recognizable SquashFS magic is insufficient.
  **M7.6a — stock source/configuration cross-check (partial, offline):**
  hash-bound GPL configuration/Orion/core ECC evidence selects software Hamming,
  not the compiled-out RS override or its `nandEcc=` parser. For observed
  2048/64 geometry the source path implies 256-byte steps, three ECC bytes per
  step and OOB positions 40–63; this is not a measured page decode, exact build
  reproduction or U-Boot parity. Final `chk_image` separately selects an mtd4
  fallback from a register bit and seeks 5 MiB + 4 KiB in a requested 10 MiB packed
  dump; unchecked command/seek/write results prevent a restore guarantee.
  The [supplied rescue kernel configuration](board/wd/ex4/NAND-RECOVERY-RESEARCH.md#supplied-rescue-kernel-configuration)
  retains the stock Orion ECC selections with MD disabled. The published GPL
  kernel exceeds the fallback range by 1,362,080 bytes, strengthening the
  requirement for an independently captured active partition map.
  Acceptance still requires reconciling both rescue readers/producers and the
  register writer, a reviewed raw-versus-logical capture specification with
  identity/ECC/bad-block preservation, and independent bootloader-readable
  restore/interruption drills on sacrificial EX4 hardware before any writer.
  The [offline capture checker](board/wd/ex4/NAND-RECOVERY-RESEARCH.md#check-an-existing-capture-on-the-host)
  checks the file length and independent SHA-256 against a declared aligned
  window. The fixture exercises raw data plus OOB and packed data with omitted
  whole blocks using synthetic files. An optional packed comparison checks
  both independent digests and raw-to-packed data agreement using explicitly
  recorded physical omission offsets. Optional source-derived Hamming
  comparison counts matching, differing and all-0xff pages for 2048/64 raw
  captures. Exact Linux 3.2.40 reference vectors match on the host. The
  checker performs no correction or physical profile qualification.
  See the [source anchors and remaining gates](board/wd/ex4/NAND-RECOVERY-RESEARCH.md).
  **M7.6b — rescue identity and legacy mutation boundary (partial, offline):**
  final updater merger rewrites only its 2 KiB binary header plus an
  identity-bearing config text file, with unchecked I/O and pathname reopen;
  its serial-derived field labelled "key" does not establish cryptography or
  explain the inner rescue body. Synthetic host inspector tests retain this
  field's opacity through success/refusal/errors without mutating input.
  Host rescue read errors now discard private reader text/unwrap chains; shared
  checksum guards require full declared consumption and refuse mixed EOF/error
  outcomes. Actual REDs cover privacy and XOR-preserving truncation; Windows/
  pinned Linux toolkit, focused race3 and the existing10,000-case fuzz campaign
  pass, including a real temporary file truncated after stat. This does not
  establish source immutability or qualify physical rescue/installation.
  Static `mtd_check` main can select destructive UBIFS config reinitialization
  and return zero without verified remount; its stock init invocation is
  conditional on USB detection/retry state. Never execute it as a diagnostic.
  Acceptance still needs an independently evidenced rescue body producer/
  payload, register writer, exact-unit capture design and recovery drill;
  no new payload parser, legacy-helper execution or installer is authorized.

**Start in:** [EX4 board research](board/wd/ex4/README.md),
`board/wd/ex4/`, `configs/`, `tools/phantowd-lab/mcuproto/`,
`vendorupdate/` and `uimage/`.

**Acceptance:** independently reviewed evidence for each advertised peripheral,
bounded failure tests and demonstrated recovery. No destructive qualification on
the only important-data system. Lack of suitable hardware blocks these gates,
not host/QEMU progress.

## M8: RAID, health and legacy migration

**State:** research inspectors exist; management/importer planned.
**Depends on:** M1/M2/M3/M7.

- **M8.1 — Sanitized layout corpus.** For every candidate WD layout, record provenance,
  metadata dependencies, array/filesystem versions and recognition conditions.
  Keep proprietary firmware and private user metadata out of the repository.
  Project synthetic JSON is not a verified WD XML parser.
- **M8.2 — Read-only assessment.** Report data/configuration that can be retained,
  uncertainties, required owner actions, free-space needs and exact unsupported
  features. Explicitly assess ownership/ACLs, shares and iSCSI backing objects.
  A recognizable filesystem does not establish safe assembly or migration.
  The host ext inspector now records free/reserved counters, including 64-bit
  values, with explicit zero versus unobserved/null and bounded subtraction.
  Inconsistent reservations refuse observation. This is superblock evidence,
  not allocator availability or migration admission; required migration space,
  ownership/ACLs, configuration retention and exact-model qualification remain
  open. No filesystem is mounted to produce these counters. The image-set
  report carries them by input/partition, withholds conflicting ext/MD layers
  and never infers a cross-image or array capacity total.
  Its optional per-filesystem byte request now compares those recorded counters
  without deriving migration needs. Shortfall/unknown requires review; prior
  ambiguity or filesystem review remains. This is not allocator qualification.
  Feature declarations and unclassified bits also remain explicit; selected
  constraints require review without inspecting file contents or claiming
  kernel/product feature support. A quiet review is not migration admission.
  The ext inspector recognizes the geometry from an e2fsprogs-generated
  1 KiB ext4 filesystem with 16 KiB allocation clusters and first data
  block zero. The whole-image report retains `bigalloc` for review while
  showing the recorded free and reserved counts. The fixture used a regular
  GPT image and independently checked the filesystem and counters with
  e2fsprogs.
  A host-only DOS primary-entry observer reads one 512-byte header, withholds
  the whole partition list on ambiguity/unsupported containers and preserves
  slot numbering without returning disk signatures. It does not follow EBRs,
  inspect filesystems or qualify any WD layout, capacity, identity or migration.
  The offline MD 1.0, 1.2 and 0.90 image-set comparators retain review when one
  supplied disk image contains multiple assigned RAID members for the same array.
  Reports preserve member and partition observations for review. The
  optional MD 1.0 component-set comparison reads the declared RAID1 data
  extent across all members after checking metadata and geometry. It
  distinguishes matching bytes, differences and unsupported input, and the
  synthetic mdadm fixture covers the complete extent. The host command can
  also compare explicitly selected partitions directly in regular GPT images,
  without extracting temporary copies. The ARMv5 fixture matched direct and
  extracted comparisons, with all source image hashes unchanged. The replay
  used the [archived generic ARMv5 guest](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46891165439)
  from `c7d22ed`. Physical provenance and WD import qualification still
  require the exact-model corpus.
  The MD 1.2 image-set command also compares one explicitly selected GPT
  partition per active RAID1 member. It uses each checksummed member's own
  data offset. The generic ARMv5 guest and native host agree on the declared
  16 MiB of an mdadm-created mirror with differing offsets. The last-byte
  control requires review, and the original image checksums remain stable.
  For MD 1.0 and 1.2, the optional ext check reuses the bytes already
  compared across every active member. It reports recorded geometry, space
  and recovery flags inside the declared logical volume. Unsupported or
  damaged superblocks and recovery flags require review. Divergent mirrors
  withhold the filesystem observation. A generic ARMv5 rehearsal returned
  valid ext4 checksums for both metadata versions, and the host matched the
  free and reserved counters to `dumpe2fs` on the synthetic reference. A
  matching ext4 error flag still required review in the host control.
  The mirror check also accepts a planned per-filesystem byte requirement.
  It compares the requirement to the logical filesystem's unreserved
  superblock counter once across the array. Shortfall or an unobserved
  counter requires review, independently of any filesystem or mirror finding.
  The native and ARMv5 fixtures agreed on an exact fit and a one-byte
  shortfall for both metadata versions. The fixtures used the independent
  `dumpe2fs` counters from the synthetic ext4 reference.
  Both RAID1 comparators now hash the single matching logical extent while
  comparing members. They can check an independently recorded SHA-256 and
  withhold the ext observation and recorded capacity when it differs. The
  MD 1.0 fixture reads the Linux kernel's assembled virtual device before
  stopping the array, then verifies that its byte count and hash match both
  offline component views. For MD 1.2, an ARMv5 replay built a 16 MiB mirror
  with different member offsets. The kernel, the ARMv5 tool, the native tool
  and independent reads at both offsets agreed. A final-byte difference
  withheld the common digest. Both rehearsals used disposable generic disks.
  The offline share identity review checks numeric file owners, owning groups
  and named access and default ACL entries against an independently pinned
  destination roster. It reports unresolved numeric IDs and additional system
  or access metadata that needs review before a restore.
  [Identity review](STORAGE-COMPATIBILITY.md#review-ownership-and-acl-identities)
- **M8.3 — Import identity and settings.** Preserve qualified volume/array identity,
  ownership and access policy across bay moves. Refuse collisions. Incompatible
  credentials need explicit reset/re-enrollment, never silent permissive access.
  Define how stock export paths/names map to stable product references.
  The offline share restore check verifies explicit one-to-one UID and GID
  mappings across ownership and named access and default ACLs. In the SMB
  and NFS guest fixtures, the approved remapped reader has effective access
  on the allowed files and is denied on the controls. WD stock account and
  filesystem migration remain a separate qualification.
  [Remapped share verification](STORAGE-COMPATIBILITY.md#verify-a-restored-share-with-remapped-identities)
  Static WD 2.13.108 analysis distinguishes connector-based MD member mapping
  (connector/partition pairs resolved to the current `/dev/sdX`) from the
  logical `/DataVolume` mount. The live `DVC_MDS` mapping and bay-move behavior
  remain unverified; the legacy RAID1 auto-reinsert path is mutating and must
  not be reused for discovery. See the [storage compatibility matrix](STORAGE-COMPATIBILITY.md).
- **M8.4 — RAID jobs.** For each supported mode specify create/import, degraded
  operation, replace/rebuild, resync, scrub and removal. Plan destructive extents
  before confirmation; reject wrong members and conflicting generations.
  Do not auto-assemble, reshape or repair unknown arrays.
  The ARMv5 smoke exercises a disposable Linux MD 1.2 RAID1 after losing
  one of its two members. It reads a prior checkpoint, syncs a new file
  while degraded, adds the original member back as a spare, and waits
  for the same array to report both mirrors active. It then removes the
  original survivor and verifies both files after a fresh read-only
  mount with only the rebuilt side present. The array UUID and filesystem
  UUID remain the same. A separate four-boot ARMv5 test reopens the
  degraded array after an abrupt stop, replays its ext4 journal and
  rebuilds onto a blank disk with a different virtual identity. The
  final boot verifies both checkpoints and the original array and
  filesystem UUIDs with only the replacement available. The read-only
  verification leaves the entire replacement copy byte-identical.
  Physical rebuilds and operator RAID jobs still require qualification.
  [RAID1 reboot fixture](support/QEMU-FAST-TESTS.md#raid1-rebuild-across-guest-restarts)
- **M8.5 — SMART and health.** Bounded collection/history, stale/unsupported/error
  states, scheduled checks that respect standby, authorized extended tests,
  progress and deduplicated alerts. A SMART pass is not an integrity guarantee.
  - **M8.5a — Report semantics (partial implementation).** The internal
    [offline parser](src/phantowd-api/internal/smartreport/README.md) projects
    bounded smartctl 7.4/7.5 / JSON 1.0 ATA reports into fixed states. Match the
    embedded status to the separate process exit; preserve collection errors,
    reported status and current/historical flags independently. Reject
    ambiguous/inconsistent input atomically. Host/fuzz and synthetic ARMv5 tests
    are not device, transport or executable qualification. A separate
    [native producer oracle](support/SMART-REPLAY.md) runs actual upstream 7.4/7.5
    with the generic backend and seven synthetic ATA stdin transcripts per release, including
    exit-zero disabled and partial failing status. This is not an ARM producer
    or physical collector test. No device commands,
    public endpoint or installed collector exist yet. Newer tool/schema profiles
    need upstream review and attributed generated reports before selection.
    The earlier C-only output was retired and the new C++ toolchain rebuilt.
    Actual static7.5 producer/projection tests pass on the ARM926 guest against
    the unchanged manifest-verified earlier base; v5TE/v5TEJ soft-float are the
    explicit guest profiles. Complete local C++ image/package/legal-info/SBOM
    integration and existing guest/service requalification passed on `dd55481`,
    including seven final artifact hash checks. This cached run is not clean
    independent reproducibility, hosted feature or physical qualification.
    Reuse downloads/bounded ccache and a single generated output; do not add a daemon or physical
    collector authority as a side effect of that prerequisite.
  - **M8.5b — Trusted collection.** Bind each report to the retained disk's
    generation and recheck it before publication; refuse replacement, disappearance,
    duplicate identity and stale observations. Review a separate least-privilege
    SMART command boundary: the raw read-only metadata broker does not already
    authorize ATA/SMART ioctls. Pin executable/runtime/options, bound stdout/stderr,
    concurrency, duration and memory; distinguish process signals/timeouts from
    8-bit exits. Unsupported transport and command/checksum errors must not become
    healthy states. First test fakes/QEMU only; physical qualification is separate.
    The internal [coordinator](src/phantowd-api/internal/smartcollect/README.md)
    now fixes a backend/target/budget at construction, checks complete-census
    token and major/minor/diskseq before and after one capture, and quarantines
    changed sources or uncertain process cleanup. Constructor-issued handles
    cannot be copied to fork lifecycle state. Host/race/fuzz and the existing
    diskless ARMv5 parser boot test these semantics with fake backends only;
    this supplies no executable/device provenance, streaming output bound,
    physical SMART authority or product startup. Implement the separately
    reviewed fixed command boundary and trusted provider next. A separate
    Linux single-use capture primitive now retains fixed code/regular-stdin
    descriptors, copies options, observes bounded before/after drift digests,
    stream-bounds stdout/stderr and distinguishes real ordinary exits/signals.
    Its operation budget now starts before admission and includes post-capture hashes:
    cooperative hash-read/final cancellation fences preserve zero results,
    while observed drift remains review rather than a cancellation shortcut.
    Constructor hashing and blocking filesystem/fixture calls are not given
    a hard interruption guarantee. The capture owner can now require an
    independently supplied executable SHA-256 before retaining the input or
    starting the process. The fixed generic replay pins its producer and the
    native test confirms successful capture and refusal of a wrong digest.
    The tagged ARMv5 test binary also compiles. Trusted transport and physical
    command qualification remain open.
    Host lifecycle tests and a test-only adapter in the existing ARM926 producer
    boot pass seven genuine generic-producer projections and fake-source-change
    refusal. This closes neither authenticated/isolated runtime nor device
    provenance, ioctl, standby or physical qualification; no product startup
    uses the primitive. Debug-free guest tests fit the existing copied image;
    injected bytes are verified before boot even if debugfs reports success.
    An additional private sysfs census reuses the complete schema-v2 collector
    and topology validator, not import/mount eligibility. Its non-virtual whole
    leaf view retains mounted disks, active MD members, removable/read-only
    flags and missing/invalid/ambiguous VPD states. Whole-inventory comparison
    includes private VPD evidence, unrelated nodes and topology; invalid or
    forged partial views are refused. Native race tests and the existing ARMv5
    smoke pass, including the mounted root and two active disposable MD members.
    This point-in-time observation is not `SourceAdmitted`, a census token,
    retained device binding, SMART-capable transport or command authority.
    Product startup, broker operations and HTTP remain unchanged.
    A separate Linux-only [descriptor witness](src/phantowd-api/internal/smartdevice/README.md)
    retains a supplied read-only block FD with CLOEXEC duplication protected
    against caller-close/reuse. It rechecks type/access, major/minor and the
    kernel's BLKGETDISKSEQ, refusing value copies/concurrent operations and
    retaining permanent review after failed observation. Native race/refusal/
    no-leak tests and actual generation checks on the existing temporary QEMU
    MD members pass. Closing the caller FD leaves the independent pin usable;
    an intentionally changed expected tuple tests sticky review, not hotplug.
    It opens no path, reads no disk content, exposes no FD and admits no SMART
    command. This is neither report attribution nor a provider/capture lease;
    complete census reconciliation, fixed opener, transport/runtime authority
    and physical qualification remain separate. No product/broker wiring changes.
    The private Linux complete-census witness set now requires one borrowed
    O_RDONLY source for every whole leaf and retains independent descriptors
    all-or-error. It observes the entire inventory before/after all witness
    checks; failures keep review and pins until explicit Close, with no command
    or child ownership. Retention uses the complete census that the caller used
    for discovery and source selection. A change to an unrelated virtual device
    invalidates the handoff even when the whole-disk descriptor set is identical.
    Native race/refusal tests and the existing actual ARMv5
    MD fixture pass for all seven virtual leaves, reordered sources, partial
    rollback, caller-close independence and injected reader failure; the
    standard smoke and two-boot overlay pass. The complete native ReadLinkFS
    regression catches a missing Lstat method without weakening the collector.
    The observation remains point-in-time, not report attribution, source
    admission, stable identity, transport/wake qualification or product wiring.
    Complete cached local package/image/legal/SBOM integration and all existing
    guest lanes subsequently pass on35ae558, with seven exported hashes and
    image/export/target API equality verified. Independent clean reproduction,
    hosted qualification, command authority and product wiring remain open.
    The private handoff now checks the discovery census before the fixed
    read-only opener and after its descriptors have been opened. It closes
    every original descriptor before returning the retained set. The ARMv5
    fixture also checks cleanup when the post-open census fails and after
    explicit release. Standby-safe opening on physical drives remains open.
    Do not add
    history/UI by treating this transient tuple as a stable media identity.
  - **M8.5c — Wake policy.** Specify exact no-check/device-detection behavior per
    tool and transport. Low-power skip must have explicit evidence; exit bit 1
    alone is ambiguous. Do not parse tool prose to claim standby. Verify that
    scheduled checks/autodetection do not wake supported drives on sacrificial
    hardware, with cooling and recovery gates satisfied. Unknown power state
    cannot authorize a heavy check or force SMART enablement.
  - **M8.5d — Bounded history.** Store versioned observations by trusted stable
    identity plus generation, with collection age/scope and explicit unknown,
    partial, stale and unavailable states. Cap records/retention/writes; do not
    join unrelated disks after a bay move or identity collision. Treat vendor
    raw counters and units as model-dependent; no universal Seagate counter or
    power-on-time interpretation. Test boot-clock changes and disk replacement.
  - **M8.5e — Self-test jobs.** Separate observation from authorized short/extended
    test mutations. Plan exact disk/generation, thermal/load limits and interaction
    with active arrays/clients before consent. Record intent/progress and terminal
    observations; interruption or uncertain effect requires review, not automatic
    retry/restart. Cancellation must have supported observed semantics. Never use
    production media to qualify the first mutation path.
  - **M8.5f — Alerts and panel.** Show reported status, collection reliability,
    current vs historical flags, observation age, scope and next safe action.
    Keep SMART, filesystem, RAID and backup assessments separate. Deduplicate
    alerts by stable event identity with bounded history; redact raw tool output,
    serials/WWNs, paths and secrets. LED/display alerts depend on M7 qualification.
  - **M8.5g — Acceptance.** Cover pass with historical warnings, explicit fail
    during partial collection, unsupported/disabled/low-power ambiguity,
    missing/truncated/oversized/duplicate fields, status contradictions, signals,
    timeouts, races, vendor units and stale observations. Qualify actual tool
    reports and standby/self-test behavior independently of synthetic parser
    fixtures. Measure CPU/RAM, idle writes/wakeups and mixed-load thermal behavior.
- **M8.6 — Backup/restore and stock return.** Define verifiable data/configuration
  backup and restore paths, and constraints on returning to stock after metadata
  changes. Removing disks protects them during diskless tests; it is not a
  replacement for migration backups or proven future readability.
  The combined share/LUN verifier can require different backing block devices
  for the destination and all backup inputs. The Linux check follows partition
  parents and stacked block devices, then rechecks the observed topology before
  emitting the result. Physical storage independence and stock return still
  require their own qualification. See the
  [shared-volume verification procedure](STORAGE-COMPATIBILITY.md#verify-a-restored-share-and-luns-on-the-same-volume).
  The [storage compatibility record](STORAGE-COMPATIBILITY.md#backup-and-restore-qualification)
  specifies the data, configuration, LUN and stock-return evidence.
  A generated Linux share now exercises backup and restoration through GNU tar
  with an independent comparison of bytes, ownership, modes, timestamps,
  POSIX ACLs, user xattrs, sparse allocation and link relationships. Fault
  controls detect successful extraction with missing metadata and later
  changes. The offline manifest command uses the same collector on a
  quiesced snapshot and a restored tree. It checks sparse ranges and
  hard-link relationships, including hard-linked symbolic links. It refuses
  incomplete hard-link groups, nested mounts, special files and changes
  observed during collection. A second metadata walk catches changes to files
  already read before a later directory was inspected. The restore fixture
  reproduces that write against a disposable tree and requires refusal.
  The offline backup preflight verifies the separately recorded archive and
  source manifest digests before restoration. Exact and remapped restore
  reports can retain the archive digest and byte count with the manifest
  comparison. They refuse a changed or replaced archive during verification.
  [Backup verification procedure](STORAGE-COMPATIBILITY.md#verify-the-recorded-backup-before-restoring)
  The collector reads each regular file inode once across all hard links
  and stops hashing at the observed length plus an EOF probe. The Linux
  restore test checks reuse across three links and refuses concurrent growth.
  A [space estimate](STORAGE-COMPATIBILITY.md#estimate-space-from-a-pinned-share-manifest)
  checks the pinned manifest and counts regular file data once per inode.
  It reports dense and sparse-preserving copies rounded to destination
  blocks. The dense estimate and an explicit allowance can feed the
  existing offline ext space-counter review.
  The standalone ext, image-set and RAID1 inspectors can verify the exact
  estimate against its independently retained SHA-256 before opening an
  image. A revised estimate that reduces a valid inode budget is refused
  when the caller provides the original digest. Synthetic GPT/ext4 evidence
  verifies the digest and both counters, while the filesystem review remains
  required for an unsupported feature.
  The Linux host LUN verifier compares a quiesced regular file against the
  independently recorded size and SHA-256 and checks for filesystem-reported
  holes. It refuses changes to the opened file and its pathname during the
  check. The synthetic ext4 rehearsal checks both the command and filesystem
  recovery. [Backup and restore evidence](STORAGE-COMPATIBILITY.md#backup-and-restore-qualification)
  For a preallocated RC0 LUN, the host verifier can also apply the runtime
  ext4 extent check to the same pinned read-only file after hashing. Reserved
  unwritten blocks pass the extent check and holes fail it.
  The pinned LUN manifest can also qualify a set of raw backup files before
  a restore. The combined check verifies the backups before opening the
  restored set, rejects shared inodes and rechecks both sets before reporting
  success. The Linux rehearsal passes with sparse raw backups and restored
  ext4 files checked by the RC0 extent verifier. It refuses a damaged backup
  and a byte-identical backup replacement during restore verification.
  [Raw LUN backup and restore checks](STORAGE-COMPATIBILITY.md#verify-lun-data-and-configuration)
  The same pinned manifest can produce a destination budget for fully
  allocated LUNs. It rounds each LUN to the selected ext block size and
  reserves an inode for each file. A synthetic GPT/ext4 replay passed the
  pinned comparison and separately detected a byte shortage, an inode
  shortage and mismatched block geometry. The filesystem review still
  applies when the counters meet both requirements.
  [LUN restore budget](STORAGE-COMPATIBILITY.md#estimate-space-for-a-lun-restore)
  For a share and a LUN targeting one ext filesystem, the host inspectors
  can verify both pinned estimates and compare the combined byte and inode
  requirements against that filesystem. Synthetic coverage exercises
  exact fits and separate shortfalls, including combined shortfalls on
  compared MD v1.0 and v1.2 RAID1 extents.
  [Combined restore budget](STORAGE-COMPATIBILITY.md#check-a-combined-share-and-lun-restore-budget)
  A shared-volume rehearsal restores the original share metadata and an ext4
  LUN to sibling directories, then verifies them against the pinned backups
  on the same destination mount. It checks application data in the LUN and
  refuses a changed ACL-bearing file, a damaged backup, unexpected mount
  identities and byte-identical LUN replacement during the share check.
  [Shared-volume restore evidence](STORAGE-COMPATIBILITY.md#verify-a-restored-share-and-luns-on-the-same-volume)
  The ARMv5 SMB fixture also publishes a synthetic share restored from a
  GNU tar archive. The previously built RC0 image denied the permitted
  read with Samba built without ACL support. RC0 now selects the Buildroot
  ACL package. The test requires the authenticated client to read exact bytes
  through one restored ACL and receive a file-specific denial through another
  ACL with the same numeric mode and ownership. Both independent clean ARMv5
  builds of `ba79adf` verified that behavior. The fixture also requires the
  same read and denial on new files that inherit default ACLs after restore.
  [Clean build pair](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46239076232)
  The normal RC0 NFSv3 fixture also checks the restored named ACL through the
  running export. The permitted peer, mapped to its configured anonymous
  identity, reads exact bytes from one restored file and receives an access
  denial on a counterpart with the same owner, group and mode.
  An archived NFS rollback rehearsal keeps the same disposable state and data
  disks across the previous image, candidate and previous image again. It
  checks the original policy, earlier file contents and anonymous ownership
  before a separate fsynced write on each boot.
  [NFS rollback rehearsal](board/wd/ex4/HOST-REHEARSAL.md#rehearse-nfs-across-a-return-to-the-previous-image)
  The offline NAS backup review validates two private exports, preserves the
  exact candidate bytes through the existing restore decoder, checks retained
  NFS sources, and records the input and rebased policy hashes for review.
  The RC0 QEMU restore fixture also exercises authenticated preview and save,
  a stale save refusal, clean shutdown, stale boot confirmation refusal and
  exact configuration readback after rebooting with the same disposable disk.
  A third boot reproduces the layout left after the policy rename and before
  the local receipt. Boot admission refuses the incomplete operation. A
  stopped operator can confirm the exact policy from a separate approved
  copy. The fixture checks that stale and same-file approvals are refused,
  pending evidence is retained, and receipt recovery preserves the original
  policy inode. The ordinary init hook then restores authenticated HTTPS at
  the saved revision. An independent Linux test kills the real policy writer
  after rename and verifies the same recovery with its retained evidence.
  A separate synthetic LUN restore checks exact size, SHA-256,
  continuous allocation, ext4 identity and application readback. It refuses
  truncated, altered and hash-equal sparse copies. Exact-model LUN migration,
  configuration restore and stock-return trials remain open.

  The archived iSCSI rollback rehearsal checks an original leading block and
  the preceding write on each of two retained LUNs across three image boots.
  The client flushes and reads back its next writes. The server verifies the
  retained policy, CHAP access and complete restored backing bytes.
  The interruption mode keeps the candidate session open after both writes
  have been flushed, syncs the two disposable filesystems, and requires
  actual SIGKILL exits from both guests before starting the fallback.
  [iSCSI rollback rehearsal](board/wd/ex4/HOST-REHEARSAL.md#rehearse-iscsi-across-a-return-to-the-previous-image)

**Acceptance:** disposable healthy media cover supported layouts, reorder/bay
moves, missing members, full storage, interrupted import/rebuild and restore.
Compare file contents, ownership, modes/ACLs and metadata before/after. Publish
support per tested combination; refuse untested combinations without mutation.

## M9: iSCSI targets and LUN lifecycle

**State:** desired-model prototype; target backend/lifecycle planned.
**Depends on:** M1/M2/M3/M5/M7/M8.

- **M9.1 — Backend decision.** Evaluate the kernel/userspace target implementation
  for this kernel, ARMv5 and resource budget. Record package/license choices.
  Do not assume legacy WD target configuration is directly portable.
  **M9.1a — isolated LIO prerequisite and target fixture (local research):** a pinned-archive,
  fresh-tmpfs ARMv5 kernel helper enables built-in LIO/FILEIO for a separate
  research profile, not the standard QEMU or EX4 defconfig. Six Windows/Linux
  profile test groups and ShellCheck pass; the actual kernel compile succeeds.
  A separate actual ARM926 guest with pinned libiscsi now verifies good CHAP,
  exact wrong/missing/foreign login refusals, capacity/512-byte blocks, effective
  RO/RW, retained backing through replace/unlink and closed/missing descriptor
  refusal without recreation. Session observation, forced TPG disable, revoked
  I/O/new-login refusal, re-enable data and complete teardown pass locally.
  Initialized virtual entropy is required; no fixed seed/auth bypass is used.
  This does not implement a product mutation-refusal or authority owner. FILEIO's
  O_CREAT/RW and control delimiters prohibit blindly using a desired pathname;
  credential configfs attributes require a separate privileged/redacted owner.
  One bounded local wrapper supports fresh tmpfs compile and a small verified
  candidate for fast feedback, without new Docker images/volumes. Pure host CI
  must not be confused with actual target qualification.
  **Expanded M9.1a local evidence:** actual reciprocal CHAP accepts distinct
  synthetic credentials and refuses exact wrong inbound/target response/name;
  inactive-session credential rotation rejects old login and preserves data.
  Two explicit ACL peers are concurrently observed with independent credentials,
  primary RW and secondary RO; cross-peer credentials fail and one logout leaves
  the other session/data usable. Missing/duplicate/unknown/contradictory consumer
  markers refuse (native RED/GREEN). This remains one LUN/pinned-client QEMU,
  not product credential/session ownership, Windows or interrupted rotation.
  **Required-mutual gate:** unmodified pinned LIO permits one-way login even with mutual
  credentials configured; source and actual guest agree. Do not label that
  setting enforced mutual authentication. A product policy requiring both
  directions must refuse admission until a separately reviewed enforcement
  solution is qualified; an explicitly approved weaker policy would be distinct.
  **Research subset now verified:** an opt-in default-off kernel option rejects
  missing initiator challenges only when outbound credentials are configured.
  Separate fresh strict/default actual ARM926 guests pass exact refusal versus
  upstream acceptance, reciprocal exchange, rotation, two-peer RO/RW, retained
  data and teardown. Seven profile/seven result groups, wrapper strict-cached
  refusal and host-only workflow selection pass. This patch applies only in
  disposable research tmpfs, not product/standard QEMU/EX4 kernels. Independent
  security review, product backend selection/integration and credential admission
  remain open; a target cannot prove an untrusted client checked its response.
  **Multi-LUN/block-size research subset:** fresh strict/default actual ARM926
  guests now verify 32 MiB/512-byte and 8 MiB/4096-byte retained FILEIO objects,
  exact ACL LUN sets primary0/1 RW/RO versus peer0/3 RO/RW, capacity, distinct
  seeds, readback/peer-write visibility, denied writes and exact ungranted-LUN
  SCSI refusal, then full teardown. Clients are sequential; the existing
  single-LUN concurrent-session test remains. A RED/GREEN native C matcher
  regression fixes an invalid sorted-REPORT-LUNS assumption without weakening
  exact cardinality/uniqueness/membership. Host-only gates now include7 profile/
  8 result groups and512 finite matcher vectors; they are not target execution.
  Multiple-target/other-client and production allocation/use/session admission
  remain open; this is not a product 4096-byte backing qualifier.
  **Next M9.1b:** typed internal backend admission/observation contract: retained
  backing identity and writable authority; bounded credentials with reserved
  configfs-value refusal; redacted session observations; no automatic creation
  or recovery. Qualify required-mutual enforcement, durable/live-session
  credential rotation and exact active-session mutation refusal before any
  product owner; extend multiple-LUN/client compatibility separately.
  Add crash, full/backing-loss and uncertain teardown campaigns separately.
  See the [research contract and source boundaries](support/ISCSI-LIO-RESEARCH.md).
  **M9.1b metadata prerequisite (internal prototype):** `internal/backingpin`
  borrows an actual qualified Root and retains existing single-link regular
  parent/file O_PATH references, with exact expected size and no data access.
  Unique mount identity/flags, inode/size/mode/UID/GID/link drift or unresolved
  names quarantine permanently; restoration cannot revive the pin. Explicit
  serialized close releases its references, not the borrowed Root. No raw
  descriptor or JSON observation is exported. This is neither writable authority
  nor a tracked mount-owner lease, allocation/global-use admission or target
  adapter. Metadata I/O is not guaranteed nonblocking. Native lifecycle tests
  require unique mount IDs; the mandatory actual ARMv5 ext-root fixture covers
  missing/unsafe objects, replace/unlink/truncate/mode/hardlink/parent restoration,
  O_PATH read/write refusal, concurrent/uncertain close, nested/leaf binds,
  private read-only transitions and Root loss. Finish the remaining writable
  lifetime, coherent desired/registry qualification, allocation/access/use/session
  and credential gates above; do not mark M9.1b complete for this prerequisite.
  **Writable-reference lifecycle prototype:** private constructor binds an
  already-open exact RW descriptor to the metadata Pin and an immutable trusted
  backend. Successful construction exclusively owns all three; failure does
  not consume caller references. Start/observation bracket readiness with
  identity checks; drift/exit/uncertainty stops once before release. Active or
  uncertain resources block direct Pin close; stop uncertainty preserves RW
  and metadata references in review, never automatic retry/restart. Native
  lifecycle seams are not descriptor admission. Require actual ARMv5 real-Root
  descriptor/unsafe-flag refusal, inherited FD writes by a UID1000 child,
  verified stop/reap before release, unchanged replacement, unexpected exit,
  concurrent stop and uncertain retention. Test-only disposal after independent
  reap is not product recovery. No exported owner constructor, product opener,
  LIO backend, tracked mount-owner/use/session/allocation admission or activation
  follows; qualify those remaining capabilities rather than widening this fixture.
  **Writable prototype local acceptance:** native state-machine race/count3
  and actual ARMv5 real-Root descriptor/duplicate-claim/stop-lifetime cases pass,
  with the existing full two-boot lane. A fixed static UID/GID1000 consumer
  replaces the reproduced BusyBox setuid second-exec readiness race; all32
  post-write credential observations remain required. No guard is relaxed.
  This adds neither a qualified writable opener nor a LIO adapter. Next compose
  protected coherent policy/use admission with the retained mount lifetime below;
  do not promote the existing advisory overlap review into that authority.
  **Retained mounted-roster prototype:** metadata-only `OpenFromMountedLease`
  privately pins one member of an existing complete roster. Whole-roster rechecks
  retain canonical locking; returned directory references are independently
  owned, not double-closed Owner-tracked handles. Direct group close stays busy
  through live/uncertain consumers; metadata/RW closure precedes root-pin release.
  Uncertain closure retains the claim without retry or implicit unmount. Native
  race/count3 covers unselected-member drift, drain/generation/identity failure,
  concurrent release and uncertain-close retention. Actual ARMv5 proves fixed
  mounted-owner composition, failed-admission cleanup, constant FD count across32
  checks and normal/replace/exit/uncertain writer lifetime. Separate actual
  same-filesystem overmount proves metadata-only root loss retains independent
  FD/group claims until release. Additional actual same-filesystem overmount
  cases now prove a live inherited-RW UID1000 consumer quarantines: confirmed
  stop/reap precedes release, deliberately uncertain stop retains the live
  child and RW/metadata/mount claims, and exact bind restoration cannot revive
  the owner, retry stop or issue a new lease. Independent fixture teardown
  must complete before success; a cleanup error cannot masquerade as expected
  review. The fixed consumer writes once then holds its FD; physical I/O failure,
  mid-transfer interruption, target sessions, autonomous supervision and durable
  recovery remain separate. Old two-boot state acceptance remains required and
  passes. No product writable opener,
  LIO adapter, roster startup, coherent admission or persistent recovery follows.
  **Local acceptance:** Windows preflight/cross-compile, pinned whole Linux
  tagged vet/race, focused race count3, storage contracts and smoke ShellCheck
  pass. Native positive syscall cases skip explicitly on unsupported unique
  mount IDs; actual ARMv5 Linux6.18.54 qualifies the real-root fixture including
  UID/GID drift and the existing two-boot state lane. Cache-reusing API overlay,
  not clean Buildroot reproducibility, hosted feature or physical qualification.
  **Explicit supervision prerequisite (internal host/QEMU):** a blocking
  operation exclusively owns one already-active policy/mount/backing consumer.
  Scan immediately, then after a fixed one-second idle period; no overlap,
  catch-up, start/restart or detached goroutine. Accepted cancellation uses a
  fresh five-second operation context and requires verified stop/reap plus
  successful reference closure before policy release. Drift/exit/uncertainty
  remains review without retry; unaccepted canceled requests have no effects.
  Native race/count3 covers exclusion, policy fencing, cancellation during scan,
  source/exit/close faults. Actual ARMv5 four supervised policy cases and both
  existing real overmount-loss cases pass with the complete standard/two-boot
  lane. Join test supervision before independent disposal; no extra guest boot
  or product startup. This is not universal I/O interruption or a qualified
  hardware polling/resource budget. Full backend/code/access/allocation/global-
  use/session/credential composition and durable recovery remain prerequisites.
- **M9.1c — protected credential lifetime prerequisite.** The first-release
  decision permits root-owned recoverable plaintext (`0700` directory/`0600`
  document); encryption at rest is later work with an explicit key/recovery
  design, not an implied property. Internal root-only reader reuses revision
  store locks/checks/watch/claims, resolves all policy SecretRefs, rejects missing
  and identical byte values and backend-reserved names, and binds a fixed trusted
  consumer at acquisition. No document read API or provisioning/rotation writer.
  Private backing lifecycle retains its own credential/policy/mount/RW claims
  through uncertain preparation/stop/closure, without retry. Root-native and
  disposable actual mounted QEMU tests pass locally; buffers deny JSON/text
  disclosure and invalidate borrowed handles only after verified teardown.
  This is not complete LIO/target-wide admission. **Next:** qualify typed LIO
  credential install/readback and exact borrower teardown, compose target-wide
  multi-LUN/code/access/allocation/use/session/network ownership, design random
  generation/import provenance and protected provisioning/rotation recovery,
  then product startup and UI. Length checks are not entropy qualification;
  CHAP and root-only files provide neither transport nor at-rest encryption.
- **M9.1d — complete-target resource lifetime (internal prototype).** One
  private constructor now retains the exact selected target's existing Pin/RW
  roster, one coherent policy revision and one credential bundle through the
  existing lifecycle/supervisor. Refuse incomplete/extra/foreign/duplicate
  members and observed inode/device aliases across bind views. Order by explicit
  LUN number, not input position. Each member must match desired VolumeID/path/
  capacity and pass real descriptor/root checks; provisional claims roll back
  without closing caller references or preparing a backend on failed admission.
  The fixed backend borrows a defensive complete roster. Confirmed teardown of
  **every** process/session/kernel borrower precedes all data closure; all data
  closes precede any Pin release; complete metadata/mount closure precedes shared
  policy/credential release. Later-member drift or partial start/stop/closure
  remains terminal review without retry. Uncertain stop retains all sources;
  partial close retains remaining resources/global claims without reopening.
  Native race and actual disposable mounted ARMv5 LUN0/LUN7 two-file cases,
  512/4096-byte metadata, failed second-file rollback, later-file replacement
  and uncertain stop pass with the complete standard/two-boot lane. This is
  resource ownership, not LIO authentication/access enforcement or product
  eligibility. **Next:** implement a typed LIO adapter with complete-roster
  credential installation, redacted readback and verified borrower teardown;
  qualify actual retained-descriptor binding, idle/session refusal and safe
  rollback under fault injection before joining code, media, allocation,
  access/global-use/network owners. Do not expose target operations or promote
  desired enable/access to authority. Provisioning, durable uncertainty recovery,
  product startup, UI and physical/recovery qualification remain separate gates.
- **M9.1e — typed credential install/readback (private prerequisite).** The
  fixed Linux configfs sink borrows backend-owned TPG/auth directories, requires
  root-owned writable configfs and rechecks confined named-ACL topology against
  supplied descriptors. Complete peer matching precedes a single attempt;
  fixed leaves receive opaque buffers directly, exact bounded readback accounts
  for show/store newline differences and wipes transient scratch. CHAP unsets
  stale outbound fields. Partial I/O, observed drift or uncertainty permanently
  enters review without retry/rotation. Native race/refusal tests and actual
  fresh-source default ARMv5 zero-data-LUN CHAP/reciprocal protocol cases pass,
  including foreign same-configfs ACL refusal and object teardown before claim
  release. All old protocol/session/data assertions remain. **Following M9.1f**
  composes the sink inside the fixed complete-target backend, not a per-operation
  callback. **Next:** qualify retained code/network and exclusive writer authority,
  complete access/session observations and partial-install faults,
  writer exclusion, non-forcing session refusal and retained-file control binding
  with actual multi-LUN I/O. Only after these gates may product lifecycle,
  durable recovery, startup and authenticated UI transactions be composed.
  Disabled snapshots are not atomic/continuous history proof; configured mutual
  credentials are not required-mutual enforcement or kernel memory erasure.
- **M9.1f — retained-storage LIO composition (private prerequisite).**
  The disposable target path retains the confirmed ordered NAS policy Owner;
  valid updates stay busy during use, with receipt verification after teardown.
  Product state admission and complete interruption qualification remain open.
  Capture a validated immutable target definition; independently retain root-only
  configfs directories and every exact admitted LUN descriptor. Create NEW
  objects only and witness each directory/link before use/removal. Bind data
  through integer-only proc-FD values, never desired paths. Fixed typed CHAP
  installation/readback stays inside this backend; refuse unsupported mutual
  enforcement before effects. Separate partial-start state from readiness.
  Recheck enabled state, credentials, authentication flags, exact storage
  properties and each ACL mapping's access attributes. Require the optional
  non-forcing idle-disable primitive before any portal/data binding. One stop
  attempts verified disabled/session-idle state and owned-object teardown
  before the containing Owner releases any source; uncertainty retains all
  remaining references in terminal review, never force/retry/reopen.
  **Locally tested:** native/cross-compile contracts, actual guarded ARMv5
  complete target with LUN0/7,512/4096-byte RW data and real qualified mount;
  original-file readback, changed second member/mapping quarantine, injected
  uncertain-stop retention/no-retry and independent fixture disposal. Actual
  write-only configfs refusal/acceptance and native RED/GREEN protect control
  open modes. Old separate protocol gates plus standard/two-boot tests pass.
  **Next acceptance packets, before product composition:**
  1. M9.1g below now proves this adapter's per-initiator RO/RW and ungranted-LUN
     denials through real clients, not the separate manually configured fixture.
  2. M9.1g now proves established-session stop refusal, SAME-client fresh I/O,
     retained resources and terminal review after logout. Pending-login
     side effects, admission fencing and exclusive portal/configfs mutation
     authority remain open; established-session proof is not those guarantees.
  3. M9.1h below proves early/later setup collisions and referenced-storage
     partial teardown. Still fault every store/readback/close/delete boundary, including later
     members; qualify one-attempt cleanup, remaining-reference retention and
     bounded resources. No partial success, adopted foreign object or force.
  4. Compose retained runtime-code/network and protected registry/storage/
     allocation/global-use authority under documented lock order. Desired
     policy, this loopback prototype and point-in-time snapshots supply none.
  5. Only then add durable lifecycle/recovery, root-only secret provisioning/
     rotation, product startup and authenticated UI transactions. Keep physical
     media/NAS installation behind independent hardware/recovery gates.
- **M9.1g — adapter access/session proof (locally tested prerequisite).**
  Two CHAP peers with distinct credentials: exact primary LUN0/7 RW, peer
  LUN0 RO roster, precise write-protected/ungranted-LUN SCSI refusals, crossed
  credentials/foreign IQN denied, independently preserved original data.
  A separate real Owner stop with one established libiscsi context refuses;
  that SAME context performs fresh reads and writes on BOTH LUNs afterward.
  All sources remain held in terminal review; logout never restores authority,
  and lifecycle calls never retry. Independent QEMU-only idle/disposal checks
  remove witnessed objects before fixture source release without resetting
  backend/Owner state. Native RED/GREEN consumer contracts require separate
  exact access/session markers. Final native, actual guarded ARMv5, old protocol
  gates and standard/two-boot tests pass; no product startup/HTTP/NAS operation.
  **Next:** M9.1h adds three real fault cases; still fault every
  mutation/readback/close/delete boundary, including later
  members; prove residual resource retention and no foreign-object adoption.
  Qualify exclusive writer/portal authority and pending-login behavior before
  composing code/network/registry/storage/allocation/global-use ownership.
  Define durable recovery and new-login fencing explicitly: refused active
  teardown keeps the target enabled and resources live, not fully revoked.
- **M9.1h — bounded configfs faults (locally tested prerequisite).**
  Actual guarded ARMv5 exercises an existing target before effects, an existing
  second storage after first-LUN setup, and a separate test-owned LUN holding
  the first storage through partial teardown. Foreign identity/data remain
  preserved; successful cleanup precedes source release, while uncertain
  teardown keeps complete descriptor/Pin/mount/policy/secret claims in terminal
  review without retry. Independent witnessed fixture disposal is not product
  recovery and never resets lifecycle state. Mandatory exact result evidence,
  native contracts/race, actual old protocol gates and standard/two-boot pass.
  The initially invalid double-link trigger is diagnosed and retained as an
  exact kernel EEXIST/no-created-link regression; no retention assertion is
  weakened. **Next:** complete store/readback/close/delete fault and resource-
  bound campaigns; qualify writer/portal/pending-login authority, then retained
  code/network/registry/storage/allocation/global-use and durable recovery.
  No product activation, HTTP, hardware/NAS action or exhaustive-coverage claim.
- **M9.1i — exact owned-target topology (locally tested prerequisite).**
  Generate immutable expected directory names from captured policy and pinned
  kernel defaults, not observations. Census target/TPG, ACLs/LUNs/portals,
  per-peer mappings and owned LUN/mapping/portal directories. Accept at most
  64 entries per directory, detect overflow/partial/error results, reopen
  confined `.` with an independent offset, bracket original configfs identity
  and owned-entry checks. Check before/after enable and around active attribute/
  credential observations. Never census unrelated targets as though this Owner
  owned the global fabric. Actual foreign-ACL RED precedes implementation;
  final guarded ARMv5 foreign ACL/LUN/mapping refusal preserves foreign objects,
  retains complete sources on uncertain stop and keeps no-retry review.
  Native/14 marker contracts/all old actual gates/standard two-boot pass.
  **Next:** M9.1j adds bounded portal/extra-TPG cases; still qualify concurrent
  shared-portal and link/name-change cases, max-policy
  resource/FD campaigns, complete write/readback/close faults and independent
  writer/portal/pending-login admission. Snapshots cannot detect a mutation
  restored between scans or supply atomic enable/writer exclusion. Then compose
  protected code/network/registry/storage/allocation/global-use and durable
  activation/recovery. No HTTP/startup/physical device authority is added.
- **M9.1j — bounded foreign endpoints (locally tested prerequisite).**
  Actual guarded ARMv5 adds a NEW guest-loopback portal under the owned TPG
  and a separate NEW default-disabled sibling TPG with no portal. Observation
  refuses both; one stop preserves foreign identity and complete claims in
  terminal no-retry review. Prove the distinct partial outcomes: foreign
  portal leaves the owned TPG disabled but retained; sibling TPG blocks target
  removal after owned TPG teardown. Independent witnessed fixture disposal
  releases sources without resetting lifecycle state. Fifteen mandatory result
  contracts, native vet/race/repetitions, fresh guarded guest/all old gates and
  standard two-boot pass. Product backend behavior/privileges remain unchanged.
  **Next:** shared-portal/concurrent writer/pending-login admission, max-policy
  FD/resource and complete write/readback/close fault campaigns; compose actual
  code/network/registry/storage/allocation/global-use ownership and durable
  activation/recovery. These bounded cases are not global writer exclusion,
  foreign session fencing, a recovery API or hardware qualification.
- **M9.1k — declared backing exposure admission (private prerequisite).**
  Check the selected target's ENTIRE roster against validated canonical SMB/NFS
  paths on the same logical VolumeID. Equal/ancestor/descendant/root overlap
  refuses even for RO grants or desired disabled targets. Check before resource
  transfer, credential preparation and LIO configfs effects; close singleton
  policy-bound bypasses. Desired saves and advisory previews remain possible.
  Native tests cover component boundaries, RO/RW, logical-volume separation,
  unchanged input and no partial output. Mandatory standard ARMv5 fixtures use
  actual mounted Pins/RW files and retained policy/CHAP owners: a later-member-only
  conflict must reject without backend effects or retained claims, preserving
  caller resources and original data. Native vet/race/repetitions, actual
  standard ARMv5/two-boot regression and fresh guarded LIO/all old gates pass
  locally; cached overlays do not establish clean-build or EX4 qualification.
  **Next:** qualify actual object aliases across paths/logical volumes, shared
  protocol/global-use ownership and concurrent activation/foreign consumers under
  explicit lock order. Passing lexical isolation is NOT global-use/writable
  admission. Keep runtime/network/allocation, durable recovery and hardware gates.
- **M9.1l — cooperative actual backing-object ownership (private prerequisite).**
  Require the SAME internal authority at every writable constructor, including
  older singleton paths. Observe each actual RW descriptor against its held Pin
  before an atomic whole-roster reservation keyed by device/inode, not path,
  VolumeID, mount ID, target label or open-description identity. Bound the roster
  and complete authority; reject uninitialized/closed/reviewed authorities.
  A later collision must reserve no earlier prefix and consume no caller file
  or Pin. Keep reservations until verified whole-backend stop, all data and Pin
  closures and source release; uncertainty stays terminal review without retry.
  Lock order is lifecycle → individual Pin, separately lifecycle → authority;
  the authority never calls consumers/sources or performs I/O under its lock.
  **Tests:** actual independent-open ARMv5 tracer RED/GREEN; actual mounted
  later-member-only target refusal and singleton reuse; mandatory ARMv5
  concurrent admissions with exactly one winner and verified whole-stop reuse;
  full tagged vet/race, old LIO gates and standard/two-boot regression.
  Native actual-object positive cases SKIP on the local WSL 6.6 kernel without
  unique mount IDs; aggregate success is not positive syscall qualification.
  Existing tests pass locally, including fresh guarded LIO/all old gates and
  actual standard/two-boot regression. No serialized use claims or recovery
  reset, product opening/activation, HTTP, NAS or physical disk operations.
  The mandatory real mounted ARMv5 concurrency/reuse fixture now passes locally:
  join both independent admissions before release, require one winner and one
  conflict with caller handles intact, run/reap the actual first child, verify
  every member closure, then reuse the losing original handles through the
  SAME authority and require a fresh child write/verified stop. Standard and
  complete two-boot regression pass; this replaces the missing local native
  positive evidence, not the native unique-mount guard or clean-build CI.
  A mandatory actual later-FD-close fault also passes: the earlier data FD
  closes, but all metadata/source/whole-object claims remain in terminal review;
  fresh independent earlier-object admission refuses and lifecycle calls never
  retry or launch. This prepared-only fault deliberately closes a caller-owned
  descriptor first; it is not active-LIO recovery, media I/O or ECC evidence.
  Actual mounted capacity qualification also passes: 63 distinct prepared
  singleton objects leave one slot; a two-file target refuses without publishing
  a prefix, the unused first input admits as object64 and another refuses;
  verified closure frees two slots for a complete target through the SAME book.
  No injected inode/map identity or backend start; standard/two-boot pass.
  Kernel-independent native JSON/reconstruction refusal and empty-close tests
  execute under race count3, independently of the skipped statx-positive cases.
  **Next:** integrate this authority into a qualified product composition and
  separately fence external/cross-protocol access, foreign target/session use,
  allocation and retained storage/network lifetimes. Distinct authorities do
  not coordinate; success is NOT complete global-use/writer exclusion.
- **M9.1m — Cooperative configfs writer ownership (private prerequisite).**
  Acquire a nonblocking flock on the actual configfs target subsystem inode
  before mutation. Pin its named mount, FILEIO and fabric roles, and the
  calling mount and network namespaces. Check the fixed global roster and
  owned object names before transitions and release after verified teardown.
  The guarded guest requires refusal of preexisting foreign targets and
  storage, lock contention through independent opens and a real bind alias,
  original client reads and writes, and clean reacquisition. Product
  activation also needs exclusive control over privileged processes that can
  bypass flock, endpoint admission, shared storage and recovery.
- **M9.1n — Guarded Ethernet portal lifetime.** The network backend stages a
  TCP/3260 ingress filter before adding an IPv4 portal. It binds one retained
  interface and up to sixteen explicit initiator addresses. It checks the
  original kernel listener and publishes after verifying the target and ACLs.
  A drain fence rejects new SYNs while the original streams finish. Teardown
  checks both TCP families, the accept queue and the guarded kernel session
  transition, then verifies removal of the listener before releasing the filter.
  An isolated ARMv5 Ethernet pair exercises CHAP, source rejection, continued
  established I/O during drain and listener/filter removal. RC0 startup and
  persisted site-specific endpoint approval remain separate integration work.
- **M9.1o — Preallocated ext4 backing admission.** The guarded portal
  requires each LUN to use an existing private file selected through the
  retained mounted volume. Open the pinned inode and verify continuous
  allocated byte coverage with FIEMAP, including ext4 unwritten extents.
  Reject same-size holes, unknown mappings and incomplete scans. Repeat the
  check before preparing the target and retain the original data descriptor
  through teardown. Disable and verify both SCSI deallocation modes on every
  preallocated LUN. The paired guest checks coverage after authenticated writes
  and refusal after punching a hole in a separate same-size control. Startup
  policy, allocation creation, external writer exclusion and recovery remain
  separate integration work.
- **M9.1p — Guarded target in the RC0 kernel.** The reproducible ARMv5 RC0
  profile builds FILEIO and the non-forcing iSCSI disable attribute into its
  kernel. The image audit requires this exact backend and excludes unused
  target backends and kernel initiators. The ordinary boot smoke requires
  TCP/3260 to stay closed and verifies the attribute on a disabled disposable
  portal group with no network portal or LUN. The default common QEMU and
  compile-only EX4 profiles keep their separate kernel settings. An approved
  normal-init iSCSI lifetime remains an integration gate.
- **M9.1q — Retrying drain through the target owner.** An active initiator keeps
  its session and backing claims while the target owner fences new connections
  and reports busy. Another drain request checks the same lifetime and may
  proceed after logout. The Ethernet pair requires two busy observations,
  continued authenticated I/O and verified teardown after the drain succeeds.
- **M9.1r — Owned configfs platform for an approved network lifetime.** Attach
  a protected configfs mount to the original sysfs directory and retain a
  platform claim. Hold the target-subsystem lock while creating the fixed
  iSCSI and FILEIO roles. Refuse an occupied anchor or foreign global
  target topology. The Ethernet pair requires those refusals, authenticated
  I/O through the owned roles, and restoration of the original sysfs
  directory after verified teardown.
- **M9.1s — Opt-in RC0 startup and root stop.** The digest-bound storage
  grant selects an enabled target, the CHAP revision, one IPv4 endpoint and
  an explicit client allowlist. Normal init admits the original mounted
  files, retains the confirmed policy and credential vault and starts the
  guarded target before acknowledging readiness. The stop socket reports
  busy until both TCP and the original ACL session views are clear. It
  preserves management and established I/O during the drain and releases
  the platform and storage after verified stop. A separate paired ARMv5
  fixture exercises the installed launcher. Board qualification remains open.
- **M9.1t — Interrupted RC0 iSCSI lifetime.** The ARMv5 pair terminates the
  original supervisor through its process descriptor while the initiator is
  connected. The exiting supervisor must quarantine new and established
  traffic, preserve both backing files and the original mounts, and leave the
  boot grant in review. Restart, stop and grant withdrawal must refuse that
  interrupted lifetime. The test uses ordinary signal handling in the
  disposable guest. An independent watchdog remains a separate requirement.
- **M9.2 — Target model.** Stable target/LUN identity, backing volume/object,
  capacity/allocation policy, initiator access and protected authentication
  secrets. Secrets are not returned by read APIs or exposed in diagnostics.
  RC0 initial CHAP provisioning uses the admitted state and independently
  confirmed NAS policy descriptors. The launcher verifies the complete
  credential reference set and publishes the root-private role atomically.
  Normal management retains the role if present and rechecks it at shutdown.
  A stopped operator can complete an interrupted initial publication using
  the exact approved revision-1 credential input and independently confirmed
  policy. Recovery publishes the original staged inode and permits a retry
  after a lost reply. The ARMv5 test verifies retained incomplete evidence,
  refusal of different values and refusal while a boot grant is published.
  Offline rotation uses the same policy confirmation and a matching vault
  revision after verified service stop and grant withdrawal. The ARMv5 test
  refuses a live client, an outstanding grant, a stale revision and retained
  publication intent. It then uses a new approval for revision 2 and checks
  actual CHAP rejection of the old secret and readback of both original LUNs
  with the replacement. Physical qualification remains open.
  An explicit offline recovery command finishes a rotation whose replacement
  already reached the current filename. It checks the independently supplied
  replacement against the exact published bytes, requires the staging name
  to be absent and syncs the current file and directory before clearing the
  empty intent. The transaction test kills the writer after rename. The ARMv5
  pair verifies recovery of that role layout before authenticating to the
  original LUNs with the replacement.
  The stopped console can publish a complete interrupted stage using distinct
  approved copies of both vault revisions and the confirmed NAS policy.
  It preserves the staged inode and keeps the original intent active until
  the separate post-publication confirmation.
  The stopped RC0 console can review the current revision and distinguish a
  retained replacement stage from an intent awaiting completion. The report
  omits CHAP references and values and requires the boot grant to be withdrawn.
  The local ARMv5 rehearsal verifies refusal before rename, completion after
  rename while retaining the same credential inode, authenticated HTTPS on
  the next start and review refusal while the grant is active.
  The clean-build comparison requires both lanes to retain and replay this
  record with the state-media and IPv4 recovery boots. The replay checks the
  exact results and the ordered root, state mount and shutdown evidence.
  [State recovery replay](support/REPRODUCIBILITY.md#check-the-state-recovery-records)
  The release comparison also checks the separate iSCSI server and client
  logs from both lanes. They prove ordered stage publication, authentication
  with the replacement CHAP credential and readback of both original LUNs.
  [Paired iSCSI replay](support/REPRODUCIBILITY.md#recheck-staged-iscsi-credential-recovery)
  **Desired preview:** authenticated caller-only projection, exact decimals and advisory path overlaps; no state access or target activation.
  Manual dashboard review preserves original input bytes and retires stale results.
  A guided disabled-target/LUN0 draft preserves existing definitions and validates
  original and candidate under one deadline; unsafe browser integers refuse.
  The form can explicitly load the existing NAS snapshot, validating full
  definitions and browser-safe integers before replacing its draft; failed or
  retired reads preserve input, while session loss clears private text.
  Guided additions can enter the existing full NAS diff/explicit save with a
  matching original baseline, retired stale views and uncertain-save reconciliation.
  An additional-LUN mode targets an existing disabled target and existing peer
  by exact IQN, retaining authentication/definitions and adding only that grant.
  It reuses strict preview and explicit save; it does not provision or activate.
  Scoped desired-state/LUN-access/existing-grant edits reuse that same review
  and save, preserving unrelated definitions/authentication. Access edits require
  desired-disabled state; reducing a LUN never silently rewrites rw grants.
  General editing/removal, credential provisioning and runtime activation remain open.
  **M9.2a — internal desired file-LUN model (locally tested prototype):**
  `internal/iscsipolicy` uses shared VolumeIDs and their exact desired revision,
  independent typed target/LUN/backing IDs, explicit capacity/block size,
  allocation, target state and per-peer LUN grants. Each backing has one owner;
  equal/ancestor same-volume paths, orphan backings, repeated LUN identities/
  numbers, cross-target grants and read-only escalation refuse. The initial
  canonical ASCII IQN/CHAP profile has explicit bounds and distinct symbolic
  credential references, not secret resolution or worldwide name uniqueness.
  Strict JSON requires a LUN number even when zero; every failure returns zero
  and a constant redacted error. Windows preflight, pinned whole Linux tagged
  vet/race, 2048 fixed malformed-input cases and the pure standard ARMv5
  same-boot fixture pass locally; the existing two-boot state tests also pass.
  This is a cache-reusing source overlay, not a full new Buildroot image, target
  authentication/session test, hosted feature or physical qualification. There is
  no HTTP/store, listener, backend config, secret/file open or product activation.
  **Next:** decide/qualify backend naming, LUN-addressing and allocation modes;
  bind protected credential references and storage/global-use/network authority;
  define coherent persistent policy ownership rather than independently saving
  this document alongside SMB/NFS. Extend legacy names/auth only through explicit
  compatibility decisions. Do not turn syntactic `enabled` into startup behavior.
  **M9.2b — internal registered-volume/backing review (prototype):** compare
  the desired file-LUN policy with the protected registry, complete mounted-ext
  census and coherent SMB/NFS policy inside one shared read/recheck bracket.
  Preserve independent iSCSI/volume/registry revisions, unknown/conflicting/
  missing/clone states and unresolved physical evidence. Unknown logical IDs
  cannot bind by UUID; only an exact single scoped observation carries actual
  physical/MD topology counts. Count distinct referenced registry IDs and
  same-volume root/equal/ancestor SMB/NFS path exposures (including RO) per
  stable BackingID. Exposure remains advisory, not admission or activation.
  Raw observations reject JSON; invalid whole evidence or final drift yields
  zero composite, even with no desired LUNs. No backing/credential file is read.
  **Acceptance:** bounded 64-backing/multi-target tests, alias/clone/unknown/
  conflict/unresolved cases, volume-scoped path boundaries, no shared mutable
  result, whole-census/registry-ABA/cancel refusal, plus actual ARMv5 disposable
  MD census reconciliation and restoration during final checks. Preserve the
  old whole-scope tests and require the new guest assertion in standard smoke.
  **Next:** do not use this diagnostic as an opener token. M9.1b must separately
  obtain retained qualified file/mount authority, prove capacity/allocation,
  guard symlink/hardlink aliasing and global-use/session races, and bind protected
  credentials. Coherent durable all-protocol policy ownership, network listeners,
  product startup, UI and legacy import remain separate work. No physical test
  or persistent registration/activation is authorized by this prototype.
  The existing SMB/NFS editor now projects this same NAS authority, preserves
  iSCSI on explicit CAS save and checks all retained volume references in restore
  previews. This does not provide service activation or product boot admission.
  **M9.2c — coherent all-protocol desired state (internal prototype):** one new
  `phantowd-nas-service-config` schema1 envelope contains the existing strict
  file-service and iSCSI formats. All seven revision/binding values agree;
  registry/device generations remain separate. Bounded raw-envelope validation
  retains nested bytes for independent strict decoders and child limits, with
  zero/redacted failure. Linux adapter reuses the single-document revision engine
  under a lifetime private-directory lock, fixed0600 files and one rename/sync.
  No old-format automatic import, pending promotion or empty-corruption fallback.
  **Acceptance achieved locally:** Windows strict-model/API/cross-compile; pinned
  whole Linux tagged vet/race and focused count3; existing/new seven-boundary
  SIGKILL old/new nonempty whole-policy campaigns count3; actual ARMv5 standard
  smoke and clean generated-disk two-boot nonempty SMB/NFS/iSCSI persistence,
  pending/corrupt preservation, stale/mixed refusal and later coherent reopen.
  **Coherent edit model:** internal file-service/iSCSI replacements preserve the
  other view at one next revision with independent nested values. Retained NFS
  sources and iSCSI-referenced volumes cannot silently change. Synthetic tests
  cover refusals, empty collections, exact counters and bounded allocations;
  publication, complete web editing and service activation remain separate.
  **Next:** protected single state owner, explicit legacy format migration,
  filesystem-qualified power-loss recovery and runtime freshness/claim ownership.
  Never configure old/new stores as independent authoritative writers. No new
  HTTP, product startup, credential/backing opening or target activation. Coherent
  desired state is necessary but not admission; retain the M9.1b use/access/session
  and backend gates. See the [contract](src/phantowd-api/internal/naspolicy/README.md).
- **M9.2d — Retained coherent desired-policy owner (internal prerequisite).**
  Reuse the revision engine behind a private initialized-state owner, not a
  second parser/writer. Bounded opaque all-protocol revision claims fence both
  publication and Close. Fresh defensive values are not authority; a service
  owner must retain its claim until independently confirmed consumer teardown.
  Bracket fixed-name reads with metadata and mutation epochs; refuse restored
  ABA, cross-mount/symlink reads and loss/overflow/uncertainty without retry.
  Preserve claims/flock in review; never implicitly stop/release a consumer.
  Explicit no-claim commits start a verified new epoch. Exercise native race,
  bounded/no-leak/forgery/cancellation and six publication-failure boundaries;
  keep the existing ARMv5 two-boot nonempty policy lane and require claim fences,
  coherent epoch advancement and permanent restored-mutation quarantine.
  These tests/implementation do not install a product service owner or establish
  power-loss recovery, session/global-use/credential admission. Next privately
  compose policy claims with qualified service, identity and mount ownership,
  define exclusive product state placement/format migration, then qualify
  supervision/controlled activation and durable operator recovery. No new HTTP,
  extra guest boot, backing open or NAS operation follows from this prerequisite.
  **Local acceptance:** Windows/API/ARMv5 cross-compilation, whole pinned Linux
  tagged vet/race, focused owner/store count3, shell/storage contracts, actual
  ARMv5 standard smoke and the complete two-boot state fixture pass with the
  mandatory owner marker. Acquisition/Commit/Close races and restored mutation
  during decode are covered. Cached overlay, not a clean hosted/physical test.
- **M9.2e — Privately compose policy and backing lifetime.** Implemented as an
  internal host/QEMU prototype, not product activation. Acquire an Owner-private
  revision claim, match BackingID to mounted VolumeID/path/size, reuse descriptor
  admission and bracket kernel/readiness observations with policy verification.
  Release only after verified stop/reap and successful data/metadata/mount-root
  closure; uncertainty retains claims and prevents publication/Close without
  retry. Failed admission consumes no caller resources. Desired target state
  and symbolic credentials are not execution, access or allocation authority.
  **Local acceptance:** whole pinned Linux tagged vet/race and focused count3,
  Windows preflight/cross-compilation, shell/storage contracts, actual ARMv5
  standard smoke and complete two-boot state pass. Three policy lifecycle cases
  plus both actual mounted-loss cases retain the private claim. Native close
  faults and pre/post-start mutation remain distinct from real guest admission.
  Next compose qualified code/backend, registry/media identity, access and
  allocation, global-use/session and protected credentials, then product
  supervision/recovery. No extra guest boot, HTTP surface or NAS operation.
- **M9.3 — Guard mutations.** Create/enable/disable/grow/remove operations check
  real initiator/session ownership and backing-volume state. Prevent local
  filesystem mounting while an initiator owns the LUN; prohibit unsafe shrink.
  Session presence and disconnect races need observed pre/postconditions.
  **M9.3a — research-only idle-disable prerequisite:** pinned ordinary configfs
  disable is forced. An optional default-off research patch uses a distinct
  idle transition under the TPG access mutex; a guarded QEMU fixture requires
  an established session to survive refusal with fresh I/O, then verifies idle
  disable, coherent core enabled state, exact RTPI reuse, new-login refusal and
  explicit data-preserving re-enable. Fresh combined strict/guarded and unpatched
  default actual ARM926 guests pass locally on 2026-10-05; the four-way option
  matrix is native-contract coverage, not four guest builds. The original
  prototype's omitted core bookkeeping has a preserved actual RED/GREEN gate.
  A second guest case parks a CHAP exchange after the target selects its TPG.
  The guarded write must refuse while negotiation holds the login semaphore.
  The same socket must then authenticate and complete verified reads. The idle
  transition also checks the session roster without resetting portal threads.
  TCP accepted before target selection, shared portal lifetime, ingress fencing
  and product transactions still need qualification.
  See the [research-only contract](support/ISCSI-LIO-RESEARCH.md#optional-non-forcing-disable-research-profile).
- **M9.4 — Import and failure.** Recognize supported old backing objects without
  modifying them during discovery. Full backing storage, loss/reappearance,
  abrupt initiator disconnect, target restart and interrupted mutations preserve
  data and report uncertainty instead of recreating a LUN.
  The normal RC0 iSCSI QEMU pair restores two synthetic backings before start.
  The authenticated initiator verifies their capacity, block size and distinct
  restored first blocks before writing. After logout and target teardown, the
  server compares both complete backings and the original backup bytes.
  Legacy backing discovery and application recovery on exact WD layouts
  remain dedicated-hardware work.

**Acceptance:** disposable QEMU initiators verify authentication, isolation,
stable identity/data across restart, active-session refusal and backing failure.
Then qualify the selected backend and migration objects on expendable EX4 media.

## M10: Signed installer, upgrades and recovery

**State:** host verifier exists; target installer absent.
**Depends on:** M1/M7/M8 and explicit boot/storage design approval.

### G8: Qualifying M10 while preserving the only EX4

**Owner-selected option B (2026-10-22): defer target qualification until a
second, sacrificial EX4 exists.** This is an explicit choice, not a default.
The only available EX4 must be preserved; no option authorizes a write to it.

| Option | What it establishes | Remaining prerequisite or risk |
| --- | --- | --- |
| A. QEMU only, documented physical risk | Software verification and synthetic state/refusal tests | Does not qualify EX4 NAND/ECC, bootloader, rescue or power loss; cannot establish a safe installation. |
| B. Defer target qualification | Host/software development continues while the only unit is preserved | A second exact-model unit is necessary, then recovery, interruption and identity-preservation drills must still pass. |
| C. Stock recovery path first | A reviewed recovery design grounded in stock readers, producer and boot selection | Requires M7.6b body-format reconciliation and demonstrated exact-model restoration; two readers and a plausible offset are insufficient. |

**Reason:** neither backups nor green QEMU components restore an unproven boot
chain. Static bit28 / `0x10108` observations do not authorize a register write;
`mtd_check` is not diagnostic. Legacy XOR/CRC is not cryptographic authenticity.

**Unblocked now:** a host-only, verify-only installer interface: signed release,
model/payload/version verification, explicit boot/state-layout review and dry-run
planning. Plans describe logical destinations and required evidence, never
executable write commands. Missing or ambiguous layout/recovery evidence must
produce refusal. No NAND/MTD/device writer, flash backend or vendor execution
is added; passing this interface does not make an artifact installable.

**Parked:** target installation, physical M10 qualification and an installable
release. No A/B layout is assumed and no M7/M8/M10 acceptance is waived.
Thermal qualification under M7.3 remains required for an installable release.

**Evidence to reconsider:** an available sacrificial exact-model EX4, reviewed
M7.6b producer/body/reader agreement, demonstrated recovery entry and restoration
under interruption, and reviewed layout/per-unit identity preservation. A new
route needs an explicit owner decision; coverage or QEMU timings are insufficient.

**Stop conditions:** any path that can alter the only EX4, its boot environment,
NAND/MTD/registers or valuable disks; any attempt to treat unknown body/layout
fields as verified. This written decision closes neither M7.6b nor M10.

- **M10.1 — Installation layout decision.** Document space, wear, bootloader and
  rescue constraints, state/data separation and device identity preservation.
  A/B slots are a candidate, not an assumed fit or implementation. Static
  analysis of the final stock updater confirms legacy XOR/CRC checks rather
  than cryptographic authenticity, destructive writes to the kernel/ramdisk/
  rootfs MTD targets, and optional rescue/front-controller paths. The packed
  rootfs stream is bad-block-aware and omits OOB; it is not a flat raw-NAND
  image. Stock rescue and error recovery have not been demonstrated at runtime,
  so none is an installer or rollback plan. No production layout is selected:
  it must preserve user data and per-unit identity, tolerate data disks being
  absent/replaced, and have bootloader-readable rollback proven on sacrificial
  exact-model hardware before a writer is implemented. See the
  [EX4 board research status](board/wd/ex4/README.md) and the
  [installation layout review](board/wd/ex4/INSTALLATION-DESIGN.md). The latter
  records candidate tradeoffs, capacity/wear, state/identity and trust contracts;
  it is not design approval or M10.1 closure. GPL parser precedence also means
  the board's fallback partition table cannot be taken as the installation map.
  The [offline range comparison](board/wd/ex4/INSTALLATION-DESIGN.md#compare-observed-physical-ranges-offline)
  checks separately recorded bootloader and Linux maps for alignment, chip
  bounds, overlap and exact agreement by role. It preserves the input digests
  and identifies differences for review on a dedicated unit.
  An offline packed-stream budget rounds the verified stream's byte length up
  to whole erase blocks and checks it against a bound repeat capture, packed
  projection and explicit reserve. Layout approval still requires physical
  provenance, consumer behavior and recovery evidence.
  [Packed-stream capacity check](board/wd/ex4/NAND-RECOVERY-RESEARCH.md#compare-a-stream-with-the-observed-packed-capacity)
  The EX4 offline inspector checks the exact observed LT4A selector along with
  container integrity. The final EX2 and EX4 vendor packages share a release
  string, with distinct tags, selectors and complete-file hashes. Record the
  package and physical identities independently in the installation evidence.
  [Stock package comparison](board/wd/ex4/HARDWARE-QUALIFICATION.md#identify-the-product-and-stock-package)
- **M10.2 — Trust and release discovery.** Retrieve immutable GitHub Release
  metadata/assets; verify signatures against pinned trust roots, exact model/
  revision/channel, hashes and version policy before writes. HTTPS alone is
  insufficient. Define signing-key rotation, compromise/recovery, offline use,
  rate-limit/network failure and owner-authorized rollback policy.
  The host verifier can require the signed source commit to match the exact
  checkout commit in an independent build record. Local and GitHub
  verification refuse a mismatch before artifact inspection or transfer.
  A matched declaration and independent build provenance remain distinct
  pieces of evidence.
  The host-only GitHub reader now handles opaque signed query parameters on
  the exact HTTPS release-asset CDN without treating them as authenticity.
  Real local HTTP/TLS redirect fixtures preserve signature-before-payload and
  hash checks; public transport errors redact signed URLs while retaining
  programmatic cancellation/cause checks. API metadata URLs remain query-free.
  This is a tested transport primitive, not device trust-root provisioning,
  target installation or a published firmware qualification.
  **M10.2a — host installer prerequisite (partial; host-integrated):** optional
  `--installer-version` uses the existing bounded SemVer comparison against the
  authenticated `minimum_installer`. It runs after signature/schema/exact-target/
  channel checks (and immutable signed tag matching for GitHub), before payload
  I/O or staging. Equal/newer versions pass this prerequisite; older versions
  refuse, including a prerelease below a stable minimum. Invalid supplied syntax
  fails before HTTP. Omission preserves integrity-only behavior, without an
  installer assessment. Windows complete host vet/unit and pinned Linux whole
  host-tool vet/race pass; generated HTTP fixtures assert request boundaries.
  The module tree remains identical after rebasing onto qualified PR #75.
  This caller-supplied version is not device attestation, installation permission,
  persistent anti-rollback, or a target transaction. No signing/schema/trust-root
  change, firmware build, physical operation or release qualification follows.
  PR #76 subsequently passes its own exact `f247139` host check and integrates
  as `bb9802e` with expected/checked/integrated complete tree `238dbd00`.
  **M10.2b — strict host manifest/payload boundary (partial; locally tested):**
  signed schema1 root/artifact fields require exact decoded spellings and all
  required non-null fields/types, bounded lists and well-formed encoding.
  Case aliases/duplicates, unknown fields, surrogate repair, wrong shapes and
  unbounded nesting cannot produce a VerifiedManifest. The previous signed
  root/artifact case-alias acceptance reproduces twice before the fix. Actual
  HTTP fixtures refuse malformed signed metadata before any payload request.
  Payload hashing consumes at most signed size plus one byte, rejects changed
  opened size and retains size/hash/metadata checks. Whole Windows host vet/unit
  and pinned Linux whole host vet/race pass. No signature bypass, schema/CLI/
  trust-root change, firmware build, physical operation or installer is claimed.
  **M10.2c — unsigned metadata production (partial; host-tested):** prepare
  deterministic schema1 JSON from explicit names/roles, caller declarations
  and a raw public key; measure fingerprint/sizes/SHA-256, sort copied lists,
  reuse existing validators/read bounds and refuse incomplete results.
  Whole-set size and encoded-manifest admission precede payload hash reads.
  New host CLI has no private-key/signing/staging/install/publish action.
  CLI missing-command regression, exact-byte fixture signing/verifier roundtrip,
  invalid declarations/no-output, payload substitutions, Linux FIFO/symlink and
  kernel-observed before-open size refusal pass. Complete Windows/pinned Linux
  host vet/tests and producer/CLI race3 pass. Declarations remain unproven
  source/model/version input, not build provenance or qualified compatibility;
  observed files are not retained immutable staging. Next qualify provenance,
  signing-key authorization/rotation and authenticated runtime roster delivery
  with the release/installer owner; no product trust or target transaction.
  **M10.2d — unambiguous GitHub API metadata (partial; host-tested):** before
  any asset request, require exact decoded consumed-field names, unique release/
  asset fields, required non-null scalar types and the bounded asset list.
  Missing publication flags are not false observations. Additional GitHub
  fields remain supported; their nested contents are not application metadata.
  Actual local HTTP regression reproduces duplicate `immutable` and missing/null
  `draft` acceptance before correction. Request counters prove refusal before
  all assets; positive escaped-name/extension controls preserve full signature/
  hash verification. Complete Windows toolkit vet/tests, pinned Linux whole
  toolkit vet/tests/race3 and 10,000 structural fuzz executions pass. No CLI,
  signature/trust-root/schema change, target installer, firmware build or device
  operation; release and recovery qualification remain separate.
  **M10.2e — host body-read diagnostic redaction (partial; locally tested):**
  response headers do not end the transport-error boundary. Manifest/signature
  reads and payload streaming now redact reader errors using the existing
  request wrapper, preserving programmatic cause/cancellation without exposing
  signed URLs in public messages. Real local HTTP/TLS plus an external-reader
  one-byte fault reproduces manifest and payload disclosure twice each before
  their separate fixes. All three asset stages refuse without later downloads,
  retry or positive verification, close once and clean temporary staging.
  Whole Windows toolkit vet/tests and pinned Go1.26.8 Linux whole toolkit
  vet/tests/race plus reader race-count3 pass. This is synthetic error-injection
  evidence, not an observed public GitHub credential leak. No API/schema/CLI,
  trust root, redirect, byte/timeout limit, firmware build or device change.
  The host GitHub check now verifies signed sizes and SHA-256 while streaming
  payloads. The published research tag's 13 signed payloads produced the
  retained offline report with an unusable temporary path. [Host rehearsal](board/wd/ex4/HOST-REHEARSAL.md#verify-the-published-release-directly-on-github)
  **M10.2f — opt-in host strict-upgrade prerequisite (partial; host-tested):**
  `--require-upgrade` requires valid caller-supplied `--current-version` and
  refuses equal/older authenticated releases before payload I/O/staging.
  Existing advisory-only mode and exit status remain unchanged. Keep separate
  metadata-only `upgrade_prerequisite` evidence, never weaken the full-payload
  `update_policy` contract. Preserve signature/schema/model/revision/channel,
  signed GitHub tag and minimum-installer gates; a newer version still requires
  complete size/hash verification. Acceptance: CLI failure before implementation,
  immutable/nil/zero metadata boundaries, version/pre-release limits, missing/
  invalid input before HTTP/files, local unavailable-payload refusal, HTTP request
  counts, staging failure sentinel with positive control, preceding-gate and
  corrupt-payload refusals, legacy advisory behavior and whole host vet/race/fuzz.
  This is not installed-state attestation, durable anti-rollback, owner-approved
  downgrade recovery, signing/trust provisioning or target installation.
  **M10.2g — Host verify-only installation preview (partial).** Reuse signed
  target/channel, minimum-installer, strict-upgrade and payload verification.
  Require a valid installer version; absent installed version stays unknown.
  Verified logical payloads have no physical destination and no write operations.
  Always refuse installation under G8 B, unknown recovery and unapproved layout;
  list space/wear, boot/rescue, state/data, device identity, interruption/rollback
  and payload-format review. No executor, target operation or installable artifact.
  Acceptance: invalid inputs fail before I/O; rejected bundles produce no plan;
  valid synthetic bundles remain refused and input bytes unchanged.
  **M10.2h — Temporary staging rehearsal (partial; host).** The opt-in
  `plan-install --verify-staging` reuses all metadata admission, copies
  the bounded signed payloads to private scratch, syncs and closes each
  file, and verifies the result by reading it back. Temporary copies are
  removed before returning the preview. Linux and macOS check the block
  allocation of each payload and reported file entries on the scratch
  filesystem. Windows checks the available bytes. Both signed sets are
  checked before opening either one. Test multi-payload success,
  corrupted and truncated inputs, and unavailable scratch before and
  after admission. Retained device staging and installation remain G8 work.
  The host upgrade rehearsal can also require a separately selected signed
  fallback. It checks the exact previously recorded fallback manifest digest,
  version, target and installer minimum before reading either payload set.
  It checks the staged fallback before reading the newer candidate, retains
  both on the same host filesystem and reads the fallback back again before
  removing both copies. See the
  [paired host rehearsal](board/wd/ex4/HOST-REHEARSAL.md#rehearse-a-candidate-and-its-signed-fallback-together).
  For a planned signing-key rotation the same rehearsal accepts a separately
  approved fallback key only with its independent fingerprint and exact
  manifest digest. If verification with the selected fallback key fails,
  the rehearsal stops before reading either payload set. When a full RC0
  comparison receipt is supplied for the fallback, the host requires that
  receipt's commit and complete checksum roster before staging either set.
  The preview records both receipt digests. With independent digest inputs,
  it admits the exact candidate and fallback receipts before either signed
  manifest opens. The archived native XZ pair passes with both approved
  digests. A different fallback attempt with identical signed payloads is
  refused when the original digest is supplied.
  The QEMU archive recovery rehearsal can check those two digests and source
  commits against a locally verified paired release preview before launching
  either guest. It retains the preview with the guest logs and boot-file hashes.
  A successful paired RC0 preview records the candidate and fallback boot-set
  digests used by journal review. The archive runner recomputes them from
  the two receipts before booting.
  The `trial-interruption` mode uses that same pair for the durable update
  journal. It confirms the candidate and fallback boot-set digests and uses
  the management binary from the verified fallback to check the retained record.
  The signed bundle remains scoped to the nightly QEMU research target.
  The archive runner accepts combined image and source receipts for either
  role. The paired preview checks the entire signed roster and the locked
  component versions. The runner rechecks the embedded image comparison
  and stages only its verified kernel, device tree and root filesystem.
  New receipt-bound manifests for the nightly QEMU target include the exact
  receipt digest in the bytes covered by the signature. Local inspection,
  staging and GitHub inspection require the same receipt before accessing any
  payload, even when a different build attempt recorded identical images.
  Existing schema 1 bundles remain verifiable.
- **M10.3 — Target transaction.** Explicit preflight, staged, verified, installing,
  boot-pending, health-confirmed and recovery states. Journal durable boundaries;
  check space/power prerequisites. An ambiguous state must not restart installation
  or claim success automatically.
- **M10.4 — Health and rollback.** Define boot health using required storage,
  identity, controller/cooling and management readiness. Retain the ability to
  diagnose/recover a failed trial. Schema migration must not make the fallback OS
  unable to read state without a documented recovery route.
  The [logical trial record](src/phantowd-api/internal/updatetrial/README.md)
  binds candidate and fallback digests to one trial. Local health
  confirmation requires fresh evidence for the same observed boot. The
  Linux journal checks the live boot ID and elapsed time before attempting
  the transition. Ready health copied from a previous boot cannot confirm
  the trial. Each management, storage, identity and cooling check must carry
  current-boot evidence within the freshness bound. A stale check keeps the
  trial pending, and a fresh failed check requires review. The owner can
  persist a deadline measured from the candidate kernel boot. A late boot
  observation or confirmation records terminal deadline review. The read-only
  diagnostic can identify an expired observation without advancing the journal.
  The physical boot path still needs its own recovery deadline. A disposable Linux
  process-exit/reopen test exercises the bounded record
  and terminal review. After a reviewed candidate boot, the same journal
  can confirm the independently verified fallback using a distinct kernel
  boot and fresh readiness checks. It retains the original review reason and
  candidate observation. Both fallback confirmation calls recheck the boot
  and readiness after syncing the replacement and before retiring its intent.
  An ARMv5 QEMU ext4 run confirmed that a fresh boundary sample passes and
  that an expired sample, changed boot, regressed clock or unavailable clock
  keeps the confirmation in review across reopen. An owner who retains an
  independent approval can reconcile the attempted publication with fresh
  evidence from that fallback boot. Product boot observation, storage placement,
  layout and rollback behavior require their own qualification.
  The journal can also bind preparation to the running kernel boot. If the
  candidate stops before recording its boot, the recovery owner can retain
  interruption review and confirm the exact fallback from a distinct boot
  with fresh readiness checks. The record preserves the absence of a candidate
  observation. On a later kernel boot, the diagnostic reports the missed
  first-observation deadline while preserving the pending journal. The
  recovery owner can then record an interruption using the running clock
  and confirm the independently verified fallback.
  The boot path still needs its own fallback selection and
  dedicated-unit qualification.
  The authenticated dashboard and sanitized support report distinguish that
  review from interrupted journal publication. They also distinguish an
  observed candidate that missed its confirmation deadline from a fallback
  confirmed on an earlier boot. A reboot leaves the earlier confirmation
  historical and requires review. The root console exposes the
  presence of a candidate observation while keeping boot and image identities
  private. QEMU verifies the status on the normal management path.
  The archived management rehearsal now boots the fallback, candidate and
  fallback on one disposable ARMv5 ext4 state disk. The original administrator
  authenticates over HTTPS on every boot and the policy is retained. The candidate
  retains the original certificate before rotation, and the fallback
  presents the separately observed replacement afterward.
  [Management rollback rehearsal](board/wd/ex4/HOST-REHEARSAL.md#rehearse-management-access-after-a-return-to-the-previous-image)
- **M10.5 — Interruption campaign.** Inject corrupt/truncated/wrong-model payloads,
  bad signatures, stale versions, unavailable state, full media and process exits
  in simulation. Physical power interruption at durable boundaries is a separate
  dedicated-hardware campaign after reviewed recovery.
  The Linux trial journal requires a pristine directory for the first record
  and retains an interrupted stage for review. Opening, reading and advancing
  the trial refuse pending evidence. A child short-write test and a disposable
  ARMv5 ext4 test exercise publication failure while preserving the current
  record. A synced publication intent remains until the replaced record is
  durable. If a fallback confirmation stops before rename, its independently
  retained approval can identify the exact previous candidate review. Host
  and ARMv5 ext4 tests preserve a partial stage, a synced stage and intent,
  and a stage already moved before its intent. In every case the review
  keeps its original revision and a new confirmation uses fresh health.
  The stopped RC0 console can retain this evidence using a private approval
  descriptor and its independently recorded SHA-256. The ARMv5 maintenance
  rehearsal refuses the operation with the grant active, a wrong hash or
  the stage itself as the approval. After withdrawal it retains the stage
  and intent and preserves the original review across a repeated request.
  A process killed just after rename leaves review evidence, even
  when the pending file is gone. The trial journal preserves the intent and
  record for recovery. An explicit same-boot rehearsal now retains the exact
  approval outside the journal before publishing a fallback confirmation.
  On ARMv5, stopping the writer just after rename keeps review until a new
  observer verifies the original approved bytes, running fallback and fresh
  readiness. Recovery retires the intent and keeps the original inode,
  revision and candidate review. The previous approval cannot be reused on
  a different kernel boot. The stopped console can instead restore the exact
  prior candidate review while an intent still fences the attempted fallback.
  ARMv5 ext4 tests preserve interrupted restoration evidence, refuse to
  revert a completed fallback and require fresh health on a later boot.
  The QEMU reboot rehearsal now also stops separate confirmation writers
  immediately before and immediately after rename. The first case preserves
  the synced stage and intent. The second restores the original review from
  the independently retained approval. Both cases confirm the fallback only
  after collecting fresh observations and preserve the original approvals.
  The dedicated unit still needs a qualified place to retain the approval
  and an independent physical recovery route.
  An unfamiliar entry alongside
  a valid record also blocks reopening, reads and updates while preserving
  both items for review. A two-boot ARMv5 test also kills the guest after
  publishing a boot observation and reopens the same disposable ext4 disk.
  The kernel's new boot ID refuses health confirmation and preserves the
  original trial, both image digests and the observed boot in review.
  The fallback guest also kills a confirmation writer after its rename and
  before syncing the directory. On the same boot and after a read-only reboot,
  the retained intent takes precedence over the replacement record and keeps
  its original candidate review available.
  The read-only owner diagnostic can compare the current kernel boot with
  the retained ID before any trial transition and check the retained image
  binding against an independently verified candidate and fallback pair.
  The authenticated dashboard's supervisor status also projects the
  read-only trial result from the optional trusted state role. It reports
  interrupted publication, required review, or a retained confirmation for
  the current boot without returning image identifiers or journal contents.
  The archived management interruption case stops the candidate VM after
  authenticated HTTPS presents the replacement certificate and the state
  filesystem sync succeeds. The fallback replays that ext4 journal and
  authenticates the original administrator using the replacement certificate.
  [Management interruption rehearsal](board/wd/ex4/HOST-REHEARSAL.md#rehearse-management-access-after-a-return-to-the-previous-image)
  A second archived test interrupts the VM with a synced, unpublished
  certificate staged on ext4. The fallback's packaged review command
  identifies both leaf fingerprints. Normal startup and an incorrect
  approval are refused. Explicit resumption and retry keep the same staged
  inode, and HTTPS authenticates with the resumed certificate.
  [Staged certificate rehearsal](board/wd/ex4/HOST-REHEARSAL.md#rehearse-management-access-after-a-return-to-the-previous-image)
  The incomplete case keeps a certificate without its private key across
  the interruption. The fallback rejects publication and retains the
  incomplete file only after confirming the old fingerprint. The file's
  inode, mode and bytes survive a retry, and the previous certificate
  serves authenticated HTTPS again.
  The QEMU fixture can also
  switch between distinct verified RC0 archives while retaining the same
  ext4 journal. Each guest checks its witness for the original kernel, DTB
  and root filesystem and reports the digest for its role.
  The separate Samba interruption rehearsal syncs disposable guest filesystems,
  terminates the running ARMv5 guest with its SMB session open, then selects the
  older package and checks the account and share data on the same disks. With
  two distinct verified RC0 roots using Samba 4.25.1, the clean rollback and
  abrupt-stop rehearsals both recovered the same account and two distinct
  writes and verified a third authenticated write. The abrupt stop replayed
  both ext4 journals on the fallback boot.
  [Samba rehearsal](support/DEPENDENCY-REVIEW.md#rehearse-preserved-samba-state-in-armv5-qemu)
  The NFS interruption rehearsal keeps the client mounted after a synced write
  and terminates both QEMU guests while the export is active. The fallback
  must verify both previous writes, anonymous ownership and ACL behavior
  on the same state and data disks before completing its own write.
  [NFS rehearsal](board/wd/ex4/HOST-REHEARSAL.md#rehearse-nfs-across-a-return-to-the-previous-image)
  A host wrapper runs these service rehearsals on private boot-file copies
  checked against two full comparison receipts. Its success record binds
  the two inputs and the guest logs by SHA-256 after rechecking the boot
  copies. The record covers the selected QEMU rehearsal.
  [Record the verified rehearsal](board/wd/ex4/HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images)
  The campaign checker binds the four management TLS modes, the update
  journal interruption and the three service interruptions to one approved
  release preview and the same pair of independently compared images.
  The service rehearsals record the exact original boot set before launching
  each pair of guests. The strict replay checks the fallback, candidate and
  fallback digests in order against the two verified archives. It emits a
  combined QEMU receipt after all eight pinned inventories and their log
  contracts pass.
  [Review the campaign](board/wd/ex4/HOST-REHEARSAL.md#review-the-interruption-results-for-one-image-pair)
  The signed native XZ rehearsal binds the candidate SquashFS and previous
  ext2 boot sets in the preview. It records a trial on read-only SquashFS,
  resets QEMU after journal persistence and checks fallback confirmation
  on two ext2 boots, with read-only audit media on the last boot.
  The native service rehearsals use the same signed boot-set pairing. They
  stop the SMB, NFS or iSCSI guest pair after its synced checkpoint on
  read-only SquashFS and check that the ext2 fallback can recover the same
  state and data disks and complete a new write.
  [Native archive rehearsal](board/wd/ex4/HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images)
  A native campaign receipt binds the journal, both management modes and all
  three service interruptions to one approved signed pair. It records both
  manifest digests, the preview and XZ comparison digests, and six independently
  pinned evidence inventories. The first complete replay used the `bd793fe`
  native candidate and `ad8c2db` ext2 fallback.
  A renewed journal test used that same signed pair and the current fixture.
  It verified an expired first-observation deadline after the reset, retained
  the absence of a candidate observation, confirmed the ext2 fallback and
  checked the durable result on another read-only journal boot. The strict
  native replay requires this sequence and binds it to the five retained
  management and service records for the same pair.
  A new journal run on the same signed pair also recovered the published
  fallback record from its separately retained approval and verified that
  another kernel boot could not reuse it. The campaign replay now supports
  requiring those proofs in sequence alongside the first-boot deadline.
  The QEMU journal fixture also supports a separately verified native
  SquashFS fallback. It records both exact boot-set digests and requires
  four read-only SquashFS boots. An interrupted update from `180984e5`
  verified fallback confirmation and read-only journal audit on `117c789`.
  The host preview matches both SquashFS roots to independently pinned
  signed comparison receipts, stages both signed bundles and checks the
  boot-set binding and journal evidence in the retained four-boot log.
  The archive runner and offline reviewer bind the full QEMU rehearsal
  to both approved native comparisons and the detached release signatures.
  The same native pair recovered management after an interrupted TLS
  certificate replacement. The fallback replayed the same ext4 journal
  and authenticated over HTTPS with the replacement certificate.
  The NFS rehearsal with this pair also retains both ext4 disks and the
  original share ownership and permissions after stopping the candidate
  at a synced write checkpoint.
  The SMB rehearsal on the same pair recovered both ext4 journals after
  the synced candidate write was interrupted. The fallback authenticated
  with the original Samba account, checked the saved data and completed
  another write. Offline review matched both detached signatures and
  rejected rehearsals with a changed state UUID, missing data journal
  recovery or a different fallback root filesystem.
  The iSCSI rehearsal on the same pair recovered both ext4 journals,
  kept the saved target policy and CHAP credentials, verified both
  checkpoints on LUNs 0 and 7 and flushed another write. Offline review
  matched both detached signatures and refused altered records without
  the retained CHAP credentials, saved blocks or recovered data journal.
  The native fallback campaign verifies these five rehearsals together
  under one preview and both detached signatures. The independent replay
  checks the signed boot sets, the journal fallback approval and the
  service interruptions against five separately retained inventories.
  It rejected missing evidence, a different fallback comparison pin and
  a changed fallback signature.
  The source-inclusive campaign can also require the two independent
  hosted replay reports. It binds the candidate and fallback build,
  corresponding source, SPDX schema and both SBOM lanes to the exact
  signed receipts used in the five rehearsals. Swapped build reports,
  a different attempt or schema and a missing SBOM record each refuse.
  The offline campaign also accepts the exported archive inventories.
  It matches both digests to the independently pinned reports and checks
  the attempt, archive counts and paired guest evidence.
  That source-inclusive pair now also covers administrator password recovery.
  All three boots used read-only native SquashFS and the same ext4 state
  disk. The older build recovered the journal after the confirmed HTTPS
  rotation and session revocation, rejected the previous password and
  authenticated the replacement with the original certificate and NAS
  policy. Offline review passed all six independently pinned rehearsals
  with both detached signatures and hosted source and SBOM records.
  The six-mode review refused a missing password rehearsal. The existing
  five-mode review reproduced its receipt byte for byte.
  The same source-inclusive pair now covers interruption during complete
  and incomplete TLS publication. The older native fallback replayed the
  ext4 journal and resumed the complete stage after separate approval.
  With an incomplete stage it retained the original directory and served
  the original certificate. Both boots restored authenticated HTTPS.
  Offline review checked all eight independently pinned records, both
  detached signatures and hosted source and SBOM evidence. The earlier
  five- and six-mode reviews reproduced their receipts byte for byte.
  [Native fallback journal fixture](board/wd/ex4/HOST-REHEARSAL.md#rehearse-a-return-from-the-native-xz-image)
  [Native campaign replay](board/wd/ex4/HOST-REHEARSAL.md#review-the-signed-native-xz-campaign)
  A separate password interruption mode binds the same read-only boot order
  to the signed archives. It requires a confirmed HTTPS password change and
  revocation of a separate live session on the XZ candidate. After the
  interruption, the ext2 fallback must replay the state journal, reject the
  previous password and authenticate the new one using the original TLS
  certificate and NAS policy.
  The native replay can now require the password interruption as its seventh
  independently pinned record. It checks the same signed preview, manifests
  and boot-set receipts for this record as for the journal, TLS and service
  rehearsals.
  [Password rollback rehearsal](board/wd/ex4/HOST-REHEARSAL.md#rehearse-administrator-access-after-a-native-xz-rollback)
  Two further signed native rehearsals interrupt TLS publication before the
  replacement becomes active. Both verify the same ext4 state UUID across a
  clean ext2 seed, an interrupted read-only SquashFS candidate and a clean ext2
  fallback. The fallback resumes the complete stage after matching the
  approval, and retains the original HTTPS certificate when the replacement
  is incomplete. Both inventories were replayed with the seven prior records
  as one signed-pair campaign.
  The offline replay also rechecks both detached signatures against
  independently approved keys and the exact comparison receipts for the pair.
  The nine archived records passed with the original test signatures. A
  changed fallback signature and a mismatched candidate key fingerprint
  each refused without producing a campaign receipt.
  [Native campaign replay](board/wd/ex4/HOST-REHEARSAL.md#review-the-signed-native-xz-campaign)
- **M10.6 — User instructions.** Exact compatibility, backup, installation,
  verification, upgrade, rollback and unbrick steps; explicit unsupported cases.
  Do not publish plausible-looking flash commands before they are demonstrated.
  The [host rehearsal](board/wd/ex4/HOST-REHEARSAL.md) documents the signed
  research example, private staged readback, same-version refusal and synthetic
  data restore. Physical installation and recovery instructions remain tied to
  the dedicated-unit campaign.

**Start in:** `tools/phantowd-lab/githubrelease/`, `releaseverify/`,
vendor format research and board definitions. Reuse tested verification rules;
do not design a new signing scheme.

**Acceptance:** independent reproduction of installation and recovery from the
published instructions on every advertised revision, preserved identities/data,
and failed-update recovery demonstrated beyond merely reaching a boot prompt.

## M11: Performance, security and public release

**State:** planned; prerequisite for an installable beta.
**Depends on:** all first-release capability gates M0–M10.

- **M11.1 — Declare budgets before qualification.** Image/state size, idle/peak RSS,
  CPU, startup/readiness time, management latency, transfer concurrency, open-file
  limits, probe frequency and log retention. Establish physical measurements and
  justified headroom within the EX4 resource envelope; do not invent targets from
  QEMU timing or advertise unmeasured savings over WD.
  The [root filesystem size experiment](board/wd/ex4/INSTALLATION-DESIGN.md#rc0-root-filesystem-size-experiment)
  saves 16 MiB on an offline ext2 copy of the exact RC0 image and retains the
  QEMU boot, Samba reboot and concurrent SMB/NFS/iSCSI results.
  The [read-only root filesystem experiment](board/wd/ex4/INSTALLATION-DESIGN.md#read-only-root-filesystem-candidates)
  measures three repeatable SquashFS variants on the verified RC0 file tree.
  Each reaches the normal ARMv5 QEMU login and passes the isolated Samba
  reboot with separate state and the two-guest SMB/NFS/iSCSI workload. The
  production filesystem and physical resource budgets remain open.
- **M11.2 — Mixed-load campaign.** Declare client count, protocols, dataset, duration,
  disk/network setup and pass criteria. Measure sustained SMB/NFS/iSCSI I/O with
  management/health activity, thermal safety, error handling and post-run data
  integrity. Test full storage and realistic memory pressure.
  The RC0 ARMv5 fixture now holds simultaneous SMB3, NFSv3/TCP and CHAP
  iSCSI sessions on one normal boot. It runs two rounds of concurrent
  transfers on the same sessions with distinct file payloads and changed
  LUN blocks. It checks the authenticated HTTPS system view and original
  backing bytes in both rounds and requires explicit drain before shutdown.
  Between rounds the guest now fills the disposable data volume. The NFS
  client must receive `ENOSPC` on a new write. The original SMB and NFS files
  stay readable, and HTTPS stays authenticated. While ext4 still reports
  zero available blocks, the original iSCSI session writes, flushes and
  rereads both preallocated LUNs. The client waits for whole-LUN cache
  synchronization with a successful SCSI status and zero transfer residual
  for each LUN. The server checks both backing files.
  The same three sessions must write again after releasing
  disk space while the server guest holds 128 MiB of resident anonymous
  memory. The authenticated system view must show at least 96 MiB less
  available memory during those writes and at least 96 MiB recovered after
  releasing the pages. The QEMU runner verifies the recorded samples and the
  same backing data through both rounds. Before reporting success, each
  freshly booted guest must read a zero Linux OOM kill count after the
  workload and service drain. The mixed evidence records both observations.
  The disposable campaign covers concurrent service behavior with small transfers. Sustained
  workload, resource limits and thermal acceptance remain physical tests.
  The peer guest starts after the normal-init server opens the fixture's
  rendezvous listener. This avoids competing with server provisioning and
  service admission on a busy runner. Both guests still share the original
  pair deadline, and the fixture verifies simultaneous sessions and I/O.
  The isolated server reproduced NFS preflight and export publication
  deadlines before the peer started. RC0 keeps the complete combined
  admission and revalidates the original Unix identity evidence, policy and
  mounted roots throughout the NFS lifetime. Live Samba passdb checks remain
  part of SMB verification. NFS stage and caller deadlines are unchanged.
  Both independent clean ARMv5 builds of `6a2c287` verified concurrent
  client writes, authenticated management and explicit drain. A local audit
  of both retained lanes confirmed their source identity, reproduced the CI
  receipt and matched all 12 allowlisted paths byte for byte.
  [Clean build pair and comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46236634057)
  The fixture tolerates a bounded `transitioning` reading from an approved
  owner while another operation holds its lock. Success still requires one
  authenticated snapshot with all three services admitted, and a review or
  incomplete response fails immediately. A mismatch reports the three
  lifecycle labels for diagnosis.
  The mixed server serial log also records the normal init hook duration,
  the window from the first write signal to the post-transfer memory sample,
  the slower of the two authenticated system requests, and available guest
  memory before the first signal and for each round. Aggregate guest CPU
  samples from before and after the transfer record active and total ticks.
  The pair runner requires evidence of both rounds and one complete
  observation with consistent memory and CPU counters.
  Each successful clean CI lane retains its report, the two guest logs and
  the image inventory for 30 days. The comparison job checks both lane
  identities and image inventories and reconstructs both reports from their
  logs before uploading the full receipt. This check can be replayed after
  the image archive expires.
  [Recheck a mixed-load record](support/REPRODUCIBILITY.md#keep-the-mixed-load-measurements)
  [Linux CPU counter reference](https://docs.kernel.org/filesystems/proc.html)
  These are bounded samples from two 256 MiB Versatile PB guests with synthetic data.
  The [dedicated EX4 performance campaign](board/wd/ex4/HARDWARE-QUALIFICATION.md#measure-performance-on-the-dedicated-ex4)
  specifies repeated startup and sustained workloads, resource sampling,
  recovery and integrity checks. Its physical baseline results establish the
  budgets for the subsequent release acceptance run.
- **M11.3 — Security review.** Inventory exposed listeners, privileged boundaries,
  enrollment/recovery, updates, sessions, secrets, application execution and data
  access. Review dependency advisories and document mitigation/response ownership.
  No known unresolved critical data-loss, authentication or cooling issue ships.
  The cooling-hold QEMU fixture checks the IPv4 and IPv6 TCP and UDP socket
  tables before startup, with all three data services held, and after stop.
  Only authenticated HTTPS on IPv4 loopback may listen during the hold.
  The surrounding snapshots require zero TCP listeners and zero bound UDP sockets.
  This evidence covers the isolated cooling-hold boot grant and its shutdown.
  The normal mixed QEMU case also requires zero TCP listeners and zero bound
  UDP sockets before startup and after closing the fixture rendezvous and
  draining all three data services. The RC0 boot profile pins the four
  kernel NLM sockets to port 20049. The NFS owner includes that port in its
  ingress policy and checks the sockets before publishing exports and
  after stopping NFSD. The [NFS owner record](src/phantowd-api/internal/nfsowner/README.md)
  documents the port-assignment evidence and remaining client-locking
  qualification.

  The same authenticated status reports the supervisor's cooling startup
  decision separately from the service states. The dashboard can show the
  hold with no configured data services. The cooling-hold fixture checks
  the reported gate over HTTPS through the normal unprivileged management
  process. Physical cooling qualification remains part of M7.3.
  **Build-only hardening increment:** existing QEMU and EX4 B2/B3 resolved-config
  auditors refuse unused `CONFIG_CRYPTO_USER_API*` builtin/module interfaces.
  Internal kernel crypto remains available; no AF_ALG hash backend or kernel
  change is introduced. Windows/Linux mutation tests, lint, actual QEMU6.18.55
  config audit and workflow contracts pass. B3 config6.18.54 is historical
  audit evidence only, not a current build. Current upstream
  [AF_ALG guidance](https://www.kernel.org/doc/html/latest/crypto/userspace-if.html)
  supports avoiding this interface; no specific-CVE or complete-security
  disposition, performance improvement or hosted-timeout fix is established.
  The [RC0 Go review](support/DEPENDENCY-REVIEW.md#rc0-go-security-maintenance-2026-11-29)
  records why Go 1.26.11 replaces 1.26.8, the before-and-after ARMv5
  source scan and the exact cached-recipe admission. Complete target
  and build dependency review remains open.
  The [Samba review](support/DEPENDENCY-REVIEW.md#samba-4251-source-preflight-2026-11-29)
  records signed 4.25.1 sources, exact Buildroot patch admission, Ceph VFS
  exclusions, the x86 guest census and scoped session logoff, and two clean
  RC0 ARMv5 boots with mixed service traffic and restored ACL access checks.
  The [preserved-state ARMv5 upgrade rehearsal](support/DEPENDENCY-REVIEW.md#rehearse-preserved-samba-state-in-armv5-qemu)
  also passed with Samba 4.22.11 and 4.25.1 using the same account database
  and share disks. Its rollback mode boots the older package again and
  verifies the data written by both preceding boots. Physical rollback
  and interrupted upgrades remain open.
- **M11.4 — Reproducible release.** Two independent clean builds compare a declared
  allowlist. Publish exact source commit/configuration, payload hashes, signed
  metadata, SBOM, license/legal material, support matrix, release notes, limitations
  and qualification evidence. Fast-overlay artifacts are never releases.
  A bounded build collector now supplements upstream `legal-info` with the
  authenticated original Buildroot archive, preserves upstream warnings and
  refuses conflicting existing output. This closes one source-input omission,
  not complete corresponding-source review or public source publication; exact
  project/modified Buildroot/config/toolchain coverage remains a release gate.
  The RC0 workflow checks the upstream legal-info manifest and compares the
  augmented source and license inventory between its clean builds. An opt-in
  manual run can retain one provisional source bundle for inspection. The
  bundle contains the exact project Git archive, pinned Buildroot archive,
  generated target and host legal-info, and resolved build configurations.
  The collector verifies the commit and tree in the clean checkout and
  generates the Git archive there before writing the bundle. The retained
  source verifier checks the Git archive, kernel configuration, Buildroot
  pin and legal-info files against independent checkout and image evidence
  without extracting the package.
  The verifier can first bind that image archive to the full same-attempt
  receipt and records its SHA-256 with the verified source archive.
  See the [combined check](support/REPRODUCIBILITY.md#check-the-retained-source-bundle-with-the-build-receipt).
  The comparison job keeps a small per-attempt receipt with the exact commit,
  tree and compared hashes after both builds pass. Each archive carries
  its own lane, run ID and attempt. The receipt checks both records against
  the checked-out Git tree and hard-coded lane order. The comparison rejects
  any shared file object across the two artifact sets. The pre-boot hash
  fallback also requires separate manifest files and keeps qualification false.
  These records are build metadata from the workflow. One retained
  lane can subsequently be [rechecked against the full receipt](support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build).
  The recheck covers the packaged SBOM and license records as well as
  the image bytes. Image and source bundle retention remains one day.
  The host verifier can also require the signed artifact names and hashes
  to match the [independently retained build checksums](support/REPRODUCIBILITY.md#match-signed-metadata-to-the-retained-build)
  before any payload reads, staging or GitHub asset downloads.
  The opt-in source export also retains a combined research release receipt.
  It embeds the full image comparison and adds the verified source archive
  and SPDX schema hashes. The same receipt supplies the commit and all 12
  payload hashes for unsigned manifest preparation and signed inspection.
  The current receipt also carries the Buildroot and kernel versions from
  the compared configurations, checked against the exact checkout locks.
  Signed local and GitHub inspection refuses a version mismatch before
  staging, reading or downloading payloads.
  The native XZ receipt also binds the byte counts of the SquashFS image and
  its comparison file. Manifest preparation checks both lengths before hashing;
  signed inspection and the offline preview enforce the same receipt lengths.
  Both retained lanes of the integration candidate at tree `462290a`
  matched the full version 2 receipt and all 12 allowlisted paths. Their
  serial logs record mixed protocol I/O, restored SMB ACL access and
  persisted NAS configuration after a clean reboot.
  [Integrated RC0 build comparison](https://github.com/PhantoNull/phantowd-ex4/actions/runs/46240094221)
  Both clean lanes check that the authenticated legal inventory includes
  the package source archives and declared license copies. The check covers
  extra downloads, the local API source repack and the Go source archive.
  The collected package patch bytes and ordered series must also agree with
  the applied-patch records from that lane. Offline source replay checks
  Buildroot's nested inventory and matches the archived series to the
  retained patch files. The wider corresponding-source and distribution
  review remains open.
  See the [licensing policy](LICENSE-POLICY.md#development-source-collection).
  The shared QEMU and RC0 CycloneDX step now matches the image API to the
  installed Buildroot executable and checks the linked Go module identities
  and versions from that binary. An unreviewed module or disagreement between
  the executables stops SBOM generation. Both the build and archived verifier
  require all other components to declare a Buildroot role. Only the API
  and its compiled Go modules may declare dependency edges to those modules.
  RC0 checks the Buildroot package graph, target and host license manifests
  and CycloneDX records together before exporting artifacts. The check
  distinguishes host and target copies and records Buildroot in-tree
  components that have no separate source download. It compares every
  declared license term with the exported SBOM and checks SPDX identifier
  or name classification against the pinned schema.
  The RC0 check also compares the exported Buildroot dependency edges with
  the package graph, including provider substitutions for virtual packages
  and the project component's direct dependencies.
  The offline build replay can check both packaged APIs and both license
  inventories against the SPDX schema pinned by the exact build checkout.
  The hosted replay also selects the required archives from a successful
  run attempt, checks their GitHub sizes and digests before extraction,
  and runs the same exact-checkout verification in a temporary directory.
  Run `47120013359` at `ce786e6` reproduced both comparison receipts and
  passed this check for each lane.
  [Independent build replay](support/REPRODUCIBILITY.md#recheck-a-retained-rc0-build)
  A [download cache replay](support/REPRODUCIBILITY.md#replay-the-buildroot-download-cache-without-network-access)
  reconstructed the RC0 graph from a verified source export. The retained
  bundle yielded 54 cache entries. With the separately pinned Go binary SDK,
  Buildroot completed `make source` without network access and all 55 cache
  entries still matched their recorded hashes. The result covers the download
  phase for the matched SDK and package graph. The subsequent clean offline
  build of `7c8dc8d` matched the three hosted boot images, both resolved
  configurations and the package graph byte for byte, and passed the normal
  ARMv5 QEMU boot. A host check now regenerates the download plan and
  verifies the exact staged cache before an offline run. It checks the
  separately supplied Go SDK against the prepared recipe after matching
  the recipe's Go source pin to the retained source evidence. The
  corresponding-source distribution review and full
  product qualification remain open.
  A clean offline replay of `7dc6c1a` verified 60 download inputs and
  reproduced the kernel, DTB, ext2 and native SquashFS/XZ images from the
  hosted comparison. Both read-only QEMU profile boots passed. The replay
  used the hosted output path shape to match the ELF runpath padding.
  [Offline build replay](support/REPRODUCIBILITY.md#replay-the-buildroot-download-cache-without-network-access)
- **M11.5 — Staged publication.** Contributor builds → qualified limited beta →
  stable release after issue triage and recovery drills. Drafting a GitHub Release
  or passing CI does not advance a gate. Installation documentation must match
  the exact published assets.

**Done when:** an independent owner can determine compatibility, install, manage,
upgrade and recover using the published instructions without private operator
knowledge. Existing disk support is limited to the qualified matrix.

## After the first core release

These features are separate scope, not shortcuts around core acceptance:

- **Signed lightweight applications:** curated native packages with declared
  model/ABI, resource budgets, filesystem/network privileges, service identity,
  install/upgrade/rollback/uninstall and state retention. Transmission-like
  download clients or database services are candidates, not bundled promises.
  No arbitrary vendor APKG compatibility or unreviewed install scripts.
- **Additional backup integrations:** scheduled jobs, credential isolation,
  retention and independently verified restore; do not describe RAID as backup.
- **Remote access:** explicit threat model and owner-controlled exposure; no
  mandatory cloud account or default internet management port.
- **Mobile:** qualify the responsive web UI/PWA first; a native companion must
  reuse authenticated APIs without creating a second privilege boundary.
- **Additional NAS models:** separate evidence, configs, signed compatibility
  metadata and recovery qualification. No universal autodetected flash image.

## Decisions that must not be guessed

| Decision | Required evidence / milestone owner |
| --- | --- |
| Product state medium and filesystem | Capacity/wear/durability/recovery review, M1 + M7 |
| Complete ownership inventory and legacy ID policy | Read-only corpus and offline-volume policy, M2 + M8 |
| Samba credential adapter and active-session revocation | Native source/runtime/failure tests, M2; account-scoped disable/revoke is QEMU-verified, product integration/handle semantics remain open |
| Supported new/legacy filesystems and RAID modes | Corpus plus empty-media validation, M3 + M8 |
| First-enrollment/reset presence and certificate trust | Threat model and recovery UX, M5 |
| Dual-port modes and safe network rollback | Isolated policy tests + exact-device evidence, M6 + M7 |
| Fan/watchdog/power-control commands | Verified controller protocol and thermal instrumentation, M7 |
| Target backend and LUN migration | ARMv5/runtime ownership tests, M9 |
| Flash layout, A/B feasibility, trust-key recovery | NAND/boot/rescue evidence and review, M10 |
| Performance targets and qualification duration | Baseline hardware measurements and declared protocol, M11 |

## Next bounded work packets

The [M4.5 server-open integration packet](support/SMB-SERVER-OBSERVATION-PLAN.md)
now specifies fixed build closure, a separate server descriptor handoff, live
capture, containing authority, fault/lifetime controls and regression ordering.
The dedicated VFS/bootstrap boundary is now approved for host/disposable QEMU
only, with retained original references, no added privileges or generic-launcher
widening. A partial S1 loader prerequisite uses Samba's actual canonical loader
and registry; the module refuses CONNECT until trusted handoff/capture exists.
An optional partial S2 context probe now verifies a separate fixed bootstrap,
original endpoint handoff, root/FD/capability boundary and original-reference
checks after verified child/group settlement. Actual endpoint-loss and leaked-FD
mutations refuse. It does not launch smbd or supply containing execution authority.
A separate optional daemon fixture now qualifies actual pinned smbd startup,
the original executable/sender FD3, fixed guest-loopback SMB3.02 NEGOTIATE,
twelve constructor refusals, single-use startup review and verified stop before
descriptor release. No authentication/file OPEN or active VFS sample occurs.
Complete SDK/runtime closure and containing Owner composition, active producer,
lifetime binding and faults remain open: neither S1/S2 nor the server bridge is
complete. Next bind the retained code/channel authority, then qualify a bounded
still-open worker capture; no WRITE experiment is admitted by these prerequisites.
The same dedicated adapter now has a qualified discrete original-endpoint drift
check and actual smbd stop/retention/restoration-refusal case (partial S5 only).
Continuous supervision and complete module/configuration/worker/closure faults
remain required, alongside the containing authority work above.
A separate code-input prerequisite now retains the complete declared tree and
original fixed-path/unique-mount binding. Actual ARM rejects an identical copy
covering that path even while the original census still passes; caller-close,
foreign-root refusal and sticky review after restoration are checked. This
pre-startup probe is not yet joined to daemon containment and does not complete
SDK/module/bootstrap retention or S2/S4. Next compose those original authorities;
do not interpret the probe as live service activation or a pending-WRITE lease.
Client-launcher approval alone is not server approval. This does not waive the
failed full-integration/hosted gates or authorize product/NAS startup.

Dedicated observer composition now connects the declared immutable code and
independently built static bootstrap, fixed rendered configuration, original
state/share roots, both channel endpoints and fixed daemon adapter under one
private single-use lifecycle. Actual ARM receiver-option drift and live code
cover stop real smbd and retain originals/review; restoration cannot restart.
Parent FD equality, canceled cleanup, host close-uncertainty/copy refusals and
strict2+61 pass within original bounds. This advances partial S2/S5, not the
active worker bridge: complete module/SDK/producer closure, construction races,
continuous supervision, all worker/frame bindings and S3–S6 remain required.
No product startup, NAS or pending-WRITE admission follows from this experiment.

M4.5 TCP wire prerequisite (2026-10-11): a private QEMU-only decoder and
[focused check](support/test-pending-tcp-wire.ps1) now qualify fixed IPv4
ESTABLISHED framing/identity/bounds, interrupted/foreign/duplicate refusal and
copied completion-only rows. The kernel query exists only in tests: real
reciprocal loopback identities independently match descriptor Fstat/SO_COOKIE/
address/unbound-device observations and vanish after closure. Same-UID
connections to the same server endpoint remain distinct across 32 concurrent
queries; closing one pair preserves the other. Success/refusal preserve FD
counts, including cancellation immediately after the real request. Tagged
Linux vet/unit/race3, 10,000 fuzz executions and eleven
actual ARM926 cases repeated three times pass, source/base unchanged. No
default pipeline/campaign, launcher, Owner or product wiring is altered.
The later focused `pending` guest now composes original client/worker proc,
namespace and TCP binding with healthy closure (details in M4.5 above). Composed
adversarial fault controls and opaque SMB handle/request/extent/cache/journal
proofs remain required before WRITE/fault admission. Wire completion is not atomicity or
process/socket authority; the hosted timing gate remains unwaived.

The subsequent copied-pair comparison adds four cases to that same optional
runner (fifteen total, each repeated three times). It admits only two distinct
observed inode/cookie identities with reciprocal fixed loopback1445 endpoints,
refusing missing/cross-pair/reversed/duplicate/foreign/malformed/over-bound input
and canceled publication. Full copied UID/cookie/endpoint identities expose
continuity changes. Actual host/ARM two-connection descriptor oracles and
closure/peer preservation pass, along with tagged vet/race3/Windows preflight;
1323 source inputs/base unchanged. It is not connected to the Owner and does
not qualify the supplied inode census, principals, namespaces or actual SMB
handle/request. The original-process binding and all later gates remain open;
the default ten-campaign lane and deadlines are unchanged.

Local efficiency increment (2026-10-07): code inspection/preparation reuses
one 32 KiB scratch buffer per pass, with every original hash/metadata/identity
fence retained. Host digest allocation/chunk/cancellation/reuse regressions,
tagged race-count3/module vet and Windows/ARMv5 cross-compilation pass. The
114-digest host microbenchmark reduces allocated bytes from 3,739,200 to 36,416;
this is not appliance RAM, EX4 throughput or a demonstrated lifecycle-timeout
fix. Static Owner/service/native pass locally; the unchanged lifecycle guest
times out at180 seconds. A Go-source-identical shell timing diagnostic completes
preliminary work in about16 seconds, so that prefix alone does not explain the
failure. Resolve and requalify the original all-three union before a full image
or integration; earlier926-source proof does not cover the changed inspector.

Current priority (2026-10-06): **M4.4 separate Samba-specific service Owner
→ M3 production roster/qualification
+ M4 durable activation Owner**. Keep local-first validation and exact-head
integration serialized; do not restart a heavy qualifier for each intermediate
checkpoint. The actual cooperative target concurrency/reuse fixture passes
locally, but native positive tests skip on the unsupported local kernel.
Separate Samba Owner host/disposable-QEMU development is approved. Its first
owned-group prerequisite does not complete retained dynamic code/configuration,
identity/storage authority or product activation. Keep the static/non-root Owner
unchanged, qualify the separate bootstrap boundary and retain all inputs until
verified complete-group stop. NAS/disks and persistent operations remain excluded.

M4.4's owned-group prerequisite is now locally host/ARMv5 qualified: fixed
guarded bootstrap entry, pinned helper, real distinct-account write/read/denial
checks, unchanged capability/namespace/root boundaries and verified whole stop.
It is not the retained-input service Owner. Complete the remaining packet in
this order, preserving the [full contract](support/SAMBA-RUNTIME-PROFILE.md#samba-specific-owner-integration-packet-hostqemu-scope-approved):

1. Retain independently validated code-only tree descriptors and original
   identities; keep the exact census separate from the composed service root.
   The private shared preparation helper now passes local native and actual
   ARMv5 checks, including caller closure, cancellation, complete release and
   unchanged generic dynamic/root refusal. Static lifecycle/drift/forced-stop
   checks are requalified. This prerequisite releases its Samba inputs before
   service construction: live dynamic retention is still required, not complete.
   The fixture now also qualifies separate code-only/service roots, unchanged
   exact census after configuration exists, and same-object read-only code views.
   A byte/mode-identical copied catalog is refused in an actual private ARMv5
   view. These observation descriptors close before launch; this does not
   complete a race-qualified constructor or live input ownership.
   The next QEMU-only composition now retains that closure across actual Samba
   execution, normal stop, live mode drift and forced stop of a frozen group.
   Caller closure, actual executed-object identity, permanent review after mode
   restoration, retained references and explicit verified release all pass.
   Generic static/non-root admission is unchanged. This closes the disposable
   code-lifetime tracer, not trusted product manifest/construction or the config,
   identity, state and storage authority requirements in steps2/3 below.
   Fix the expected closure/ABI and trusted manifest source, not self-measured
   dependency candidates. Qualify same-byte file/directory/alias replacement,
   caller closure, constructor failure and cancellation before launch.
2. Bind protected bounded configuration/NSS inputs, identity-authority passdb
   revision and descriptor-bound storage grants at construction. Mutable Samba
   state has an explicit protected roster and legitimate-mutation contract,
   separate from immutable code/configuration. No per-call backend/path changes,
   automatic account creation, mount/import or product listener.
   The guarded Samba fixture now qualifies the immutable configuration part:
   seven independently expected config/NSS files are retained with exact census,
   hashes and original identities through actual child execution. Config views
   are read-only/nosuid/nodev/noexec, separate from executable code and writable
   state. Caller closure, live mode drift/stop, retained review, restoration
   refusal and verified release pass locally on ARMv5. The regression also
   qualifies recomposition of config after the nonrecursive service-root bind.
   This does not qualify a product renderer/identity revision, mutable passdb,
   state ownership or descriptor-bound storage; those are still the next inputs.
   The existing Plan now also derives bounded, granted-only native NSS
   candidates under the identity/mounted-roster locks, with independent Unix
   parsing, exact UID/GID-census refusal, private groups, desired-state drift
   and unchanged journal/passdb identity checks in a disposable ARMv5 fixture.
   These documents are not installed in the daemon. The internal identity
   consumer now re-observes the exact expected fingerprint, retains Owner
   authority across caller work and refuses Owner close until explicit release.
   Drift/uncertain admitted observation is sticky review; credential changes
   and revocation remain available. Local native lifetime/mutation/copy/race
   tests pass. The actual ARMv5 credential fixture also qualifies unchanged
   evidence, busy Owner close, real disable/new-login denial, re-enable without
   review revival, stale acquisition and release without identity mutation.
   Complete API overlay smoke and separate two-boot tests pass; the probe
   launches no descendant and is not the daemon's service Owner.
   Next compose that token into actual same-object NSS/passdb/state/storage handoff;
   do not replace that requirement with another candidate/snapshot check.
   A separate native enrollment lookup now breaks the bootstrap dependency:
   confirmed desired-disabled Unix identities can produce lookup-only documents
   before passdb enrollment, without loosening the enabled-service Plan. The
   non-recovering Owner reader and bounded renderer run under the identity lock;
   cancelled/incomplete/drift/review inputs refuse atomically, credential backends
   are not queried and JSON is blocked. Native tagged vet/race, host preflight,
   actual ARMv5 API overlay smoke and the separate two-boot state suite pass.
   Missing/duplicate/altered lookup evidence is refused. The same frozen source
   also passes complete cached local integration on `fa4f25a`, including every
   later Samba/SMART lane; all 862 packaged API files, the embedded/installed/
   exported API and seven artifact hashes independently agree. Hosted and
   independent clean-build qualification remain separate; the documents are
   not installed in a daemon or qualified through native libc.
   The separate fixed campaign now also qualifies actual ARMv5 libc consumption
   of two real Owner-created private identities, in a new read-only tmpfs root
   with private mount/network namespaces, nobody/zero capabilities and no
   shadow/state/data grants. Actual changed-UID, extra supplementary-group and
   foreign-user documents refuse; a fresh restored lookup passes. Owner state
   remains unchanged and every capture verifies group absence. All 29 Linux
   driver tests, tagged vet and focused ARMv5 old/new Samba gates pass locally.
   This is not retained identity/configuration authority or daemon installation;
   its test-only source increment is not included in the earlier full image.
   The independent native tracer now derives an exact three-file protected
   configuration plan from the opaque Owner candidate, retains original
   descriptors during actual libc lookup, closes temporary callers before
   execution and verifies group absence before release. A real mode change
   refuses; restoring permissions does not match the admitted generation.
   Final actual ARMv5, all 30 Linux driver tests/lint and focused native race
   repetitions pass with unchanged base and no descriptor leak. This is not
   a retained identity lease, sticky service review or descriptor-bound product
   root construction; the fixed guest-only writable fault anchor is not a
   product shortcut. A fixed read-only QEMU worker now receives four duplicated
   original configuration objects (root plus three files), with role/parent
   checks and late mount/metadata/byte fencing. Its bootstrap clones originals
   before namespace change, poisons the source pathname and attaches the same
   objects; the actual libc probe verifies escape FDs are absent after exec.
   Seven admission refusals preserve callers/FD counts, and late mode drift
   refuses before launch with capture review surviving restoration. All 31
   driver tests and old/new ARMv5 gates pass within the same guest budget.
   This is read-only worker handoff, not retained identity/service authority,
   descriptor-bound product code/root construction or credential backend.
   A separate credential-only QEMU composition now fixes its backend at
   `identityowner.OpenWithSMBBackend` and retains the complete code roster,
   independently expected native configuration and original writable state.
   Twelve-object worker handoff masks both source paths, attaches original
   objects and closes inherited escape FDs. Actual two-account disabled-first,
   sealed-stdin password and separate enable cycles preserve each SID; verified
   settlement/close restores the initial FD count. All 33 driver tests and older
   ARMv5 gates pass within unchanged 60/180-second fixture/guest budgets. Complete
   checks bracket each worker; duplicate pre-admission hashing is eliminated,
   not replaced by cached launch authorization. This is not a daemon, continuous
   identity lease or durable product quarantine/recovery. The factory/fixture
   remain trusted test-only composition; product ownership is not established.
   The same runtime also passes complete cached local integration on `8b1f9ec`,
   including every later lane; all 874 packaged/source-archive API files,
   installed/embedded/exported API bytes and seven artifact hashes agree.
   This does not qualify independent clean builds, release licensing or EX4
   operation, and does not close any of the following composition gates.
   A newer QEMU-only native daemon now uses the SAME retained code/config/state
   as those Owner-enrolled credential workers. Actual two-account authentication,
   wrong-password denial, all114 original code views, restricted root/caps,
   verified group stop/reap and no-FD-leak pass in the official local wrapper:
   all35 driver/seven loader tests, both complete campaigns, base unchanged.
   This does not borrow the earlier fixture's revocation or identity lease.
   Next qualify live-session revocation in this restricted profile, continuous
   identity/storage authority and protected product construction. Session-control
   workers need an explicitly qualified PID-generation/revocation boundary;
   do not grant an unrestricted `/proc` or infer session absence from exit0.
   The same frozen runtime passes complete cached local integration on8cb0b86:
   all877 packaged/archive API sources, installed/embedded/exported API bytes
   and seven artifact hashes agree. Every later guest lane also passes. Own
   hosted/independent clean-build qualification remains pending; this is not
   product construction or physical EX4 evidence.
   The next local tracer now passes Owner-bound **idle** disable against that
   same daemon: same-SID disabled journal, two complete stable-absence
   inventories, refused new login and unaffected second-account login. All36
   driver/seven loader tests, both actual ARMv5 campaigns and focused native
   race-count3 pass. Single-use start/check/stop avoids recursive runtime gates;
   complete code/config/state and live daemon checks bracket workers once each,
   without increasing status/revocation budgets or granting `/proc`.
   This newer tracer has no deliberately open session and is not included in
   the earlier full image. Next hold two fixed actual client sessions under
   owned groups; require complete qualified-generation observations before
   dispatch, one target-only logoff, target absence and continued peer access,
   failed fresh target login, uncertainty/no-retry refusal and verified whole
   client/daemon teardown. Do not infer live revocation from an empty inventory.
   This active-session tracer now passes the official local ARMv5 wrapper:
   all37 driver/seven loader tests and both campaigns, two complete qualified
   session records before dispatch, one Owner-bound target-only logoff, two
   complete absence observations and the SAME peer session/server generation.
   Fresh target login is denied; peer login, whole-group stop/reap, final FD
   equality and unchanged base are mandatory. The backend-bound private witness
   rejects JSON and host/race-count3 tests refuse partial, foreign or replaced
   evidence. Initial native fixture status/revocation budgets were fixed4/10;
   the phase-accounted M0.3 fixture profile supersedes them with status4,
   control4 and aggregate20 seconds; ordinary commands remain status2/total5.
   Separate startup20/idle20/session45 phases
   avoid sharing an already-consumed deadline; enrollment60/guest180 remain.
   No guard or privilege is relaxed. Frozen57ee527 now also passes complete
   cached local integration, including all later guest lanes; all880 API
   source/package/regular archive files, installed/image/exported API bytes and
   seven payload hashes agree. Own hosted and independent clean-build/release
   qualification remain separate. Next qualify continuous identity/storage
   authority and protected product construction. An additional internal
   `RetainSMBFileServiceSnapshot` now retains only the exact pointer adapter
   fixed at Owner startup; foreign adapters refuse even with identical evidence.
   Root/race tests and an actual ARMv5 native-backend read-only probe qualify
   lifetime, close refusal and unchanged release before daemon startup. Generic
   snapshot leases still assert no SMB binding, and the new token is not a
   continuously composed runtime handoff: their full evidence includes mutable
   Samba journals, and Verify calls passdb under the Owner lock. Never recurse
   into that lease from a worker/runtime gate or silently refresh its review.
   A confirmed account transition needs an explicitly qualified successor/fence;
   unknown drift, wrong Owner/backend, uncertain stop or partial evidence refuse.
   The separate internal `SMB(id).DisableForFileService` now qualifies only an
   explicit single-account disable under the Owner lock: complete before/after
   evidence must preserve every other journal/identity/passdb row and all census
   reservations. It atomically transfers the existing bounded slot to a NEW
   token, never refreshes the old token, and keeps review/retention on uncertainty
   without retry. Root tests cover capacity16, concurrent Close, census drift,
   wrong/stale/unbound tokens and cancellation after intent. Actual ARMv5
   qualifies the SAME peer session and successor retained until verified whole
   stop. Preparation20 is distinct from live45; enrollment60/guest180 remain.
   A combined45-second attempt expired at login verification, while an
   instrumentation-only control passed; this is not a deterministic timing or
   older hosted-census fix. No admission or privilege is relaxed.
   This fixture acquires AFTER daemon startup; do not mark the complete Owner
   done. Next packet, still host/disposable QEMU only:

   Complete cached local integration of `cd9b2a5` passes the full existing lane,
   including both ARMv5 Samba campaigns and synthetic SMART replay/capture.
   Independent source/package/archive comparison covers all 883 tracked API
   files; installed/image/exported API and seven artifact hashes agree. This
   does not qualify clean reproducibility, release licensing or physical EX4.

   Teardown prerequisite: `identityowner.Close` now closes its fixed backend
   before releasing stores. Root-isolated real-lock regression proves retained
   root/registry/native/Samba authority after a modeled external close error,
   sticky redacted review and no retry. Normal teardown retains the journal
   during backend close and is idempotent. Qualify failed-Open cleanup and
   low-level close faults separately; process exit is not product recovery.

   The QEMU native runtime's own terminal teardown now preserves first errors
   from Owner/auth/helper release, stops later resources and retains observable
   review across repeated Close. Current real-file bookkeeping RED/GREEN and
   tagged module vet/three-count planner/runtime/coordinator race tests pass;
   normal-repeat control stays idempotent. This imports only the previously
   isolated wrapper contract, not its older ARM/image qualification. Requalify
   original all-campaign normal lifecycle and the combined image, then fault
   live worker/session teardown and durable recovery separately. No new
   constructor, callback, HTTP surface or device privilege is added.

   The first `NativeIdentityServiceQEMU` normal-lifecycle trace now passes:
   complete startup eligibility brackets exact-backend identity retention;
   identity verification brackets actual daemon start; one exclusive timed
   supervisor serializes complete scans and stops on accepted cancellation.
   Atomic redacted status stays readable but grants no authority. Full runtime
   closure precedes identity release, and uncertainty keeps review without retry.
   Actual ARMv5 proves pre-/post-start close fences, canceled/duplicate refusals,
   manual/timed scans, competing-observation refusal, accepted cancellation,
   retention after stop, closure-before-release and final FD equality. Both
   campaigns/40-driver/seven-loader/all old guards pass. This is NORMAL ONLY;
   do not borrow the static Owner's fault qualification for this coordinator.

   A subsequent actual ARMv5 trace now qualifies one state-directory alias
   replacement on guest tmpfs. Valid original descriptors survive capture
   construction; complete admission refuses before the worker runs. Independent
   read-only witnesses prove owned daemon/client stop and an unconsumed pending
   capture, while code/config/state and busy identity authority stay retained.
   Restoration and repeated Close do not revive it. Child process exit after
   those witnesses is fixture disposal, not recovery; clients were not active
   in this fault trace. Mode drift refuses earlier and is not that pending branch.
   The final 42-driver/seven-loader lane uses one compilation/base and three
   fresh service/native/lifecycle guests, each180, with all old guards and equal
   code census. Cached full/hosted/clean/hardware qualification remains separate;
   the remaining fault variants, product command and storage gates below stay open.

   Explicit target-only `Disable` is now routed through this retained
   coordinator's gate and SAME Owner/backend. Actual ARMv5 proves two held
   sessions, qualified stale/canceled refusal, the verified atomic successor,
   SAME peer session/generation, target-login denial, Owner Close refusal,
   serialized mutation and retention until complete closure. All42/seven tests
   and three campaigns pass with original guards/guest180. Added live45 and
   post-observation20 phases are independently bounded; no new guest/privilege
   or automatic retry is introduced. Frozen `42d77be` also passes complete
   cached local integration: all 894 tracked API files match the compiled
   package/source archive, configured target stripping reproduces the installed/
   embedded/exported API, and seven artifact hashes verify. Hosted/clean
   qualification and broader faults remain separate.

   - Construct against one startup-fixed runtime/backend, retain identity BEFORE
     any descendant starts, and refuse a foreign runtime even with equal bytes.
   - Serialize external coordination without Owner/runtime gate recursion;
     observe complete identity/code/config/state under bounded supervision.
     Unapproved identity changes and uncertain observations must stop, preserve
     review and never automatically restart or mint a replacement lease.
   - Qualify drift/exit/cancellation and partial/uncertain stop/close. Current
     pins must remain held until whole descendant stop and closure are verified;
     a repeated nil Close is not proof that an earlier uncertain close recovered.
     Use disposable subprocesses for deliberately quarantined references; verify
     actual whole-group stop independently before those subprocesses exit.
     Test unexpected Unix/passdb changes, same-bytes configuration/state
     replacement and mode drift, a real daemon exit, cancellation inside a
     retained worker, pending-capture uncertainty and failed closure. Require
     sticky review, no restart/lease replacement, busy identity Close and no
     repeated uncertain teardown. Restore inputs only to prove non-revival;
     restoration is not recovery. Never release/force-close a private FD merely
     to make a fixture's descriptor census pass.
   - Preserve the locally qualified explicit target-only Disable and verified
     successor under coordinator serialization. Do not accept a caller-selected
     backend/runtime or refresh a stale token. Extend native fault proofs for
     uncertain intent/transition and simultaneous cancellation. Product
     supervision needs a
     separately qualified command/coordinator contract; the initial exclusive
     loop intentionally refuses concurrent operations and supplies no HTTP API.
   - Compose the trusted retained-storage roster and descriptor-bound grants
     with the SAME service Owner, including real effective-access/refusal cases.
     A complete immutable isolated candidate now binds NSS/grants/root requests
     and the six-field Plan freshness tuple. Host/race tests qualify immutability,
     refusals and matching; a focused ARMv5 service campaign qualifies exact
     declaration checks against actual mounted pins, seven mismatch refusals and
     sticky source-loss review. This is a prerequisite, not full composition:
     a positive candidate derived with `BuildFromOwners` against the SAME actual
     native identity Owner/backend and mounted handoff now passes complete
     cached local integration. Bounded Plan-derived configuration rendering also
     passes host/Linux and focused ARMv5 lifecycle tests, including granted-only
     lookup and byte-identical output after complete evidence recompilation.
     Next stage that exact configuration and descriptor grant set for the SAME
     identity/backend/native service Owner, retaining complete management lookup
     separately from granted-only daemon lookup without copying passdb or changing
     the backend. Rendering and candidate admission are not daemon consumption.
     A subsequent fixed two-share input-preparation prerequisite now passes
     Linux tagged/race tests and the complete three-campaign ARMv5 union. Both
     full configuration expectations are independently matched; credential
     workers retain management lookup while the data tuple duplicates the five
     service-config/seven state/two original RO/RW inputs. Actual fresh Plan/
     caller-close/busy-authority/runtime-close-before-release checks pass. No
     planned daemon starts and the inert-role startup refusal remains. Native
     owns the independent libc/config/handoff probes once; lifecycle still
     performs its OWN real bootstrap/enrollment and every original union proof
     and deadline remains required. Next qualify actual paired-role daemon
     consumption, complete same-service supervision and uncertain constructor/
     teardown paths; do not treat tuple preparation as a service Owner.
     Recompile
     complete storage/identity evidence at admission and supervision; a declaration
     match or candidate fingerprint is not a retained service lease. Preserve
     explicit stop/copy-close-before-pin-release and uncertain-close quarantine.
   - Only then wire product authorization/startup and user management; keep
     HTTP/service activation, real disks and durable recovery as separate gates.

   It does not
   establish data-handle semantics or qualify hardware/migration/recovery.
   Never bootstrap by
   fabricating enabled journals/SIDs, copying TDBs or
   passing enrollment lookup as active-service evidence. Closing/reopening an
   identity Owner is new admission, not continuous retained authority.
   The guarded Samba Owner now also retains its original writable tmpfs state
   root and six fixed root-only role directories. Actual ARMv5 verifies matching
   child objects and writable/nosuid/nodev/noexec views; normal TDB/log changes
   are allowed, live directory-mode drift stops the group, review survives
   restoration and verified teardown releases code/config/state together.
   Native tests cover same-mode replacement, real kernel ACLs and incomplete/
   unprotected directories. This is not a passdb-file or persistent-state
   authority. The guarded state-source handoff now retains seven read-only FDs,
   clones their mounts before namespace isolation and attaches them inside the
   private child. Actual ARMv5 masks the old source pathname, verifies real SMB
   readiness/same objects/protected writable views, checks input-FD closure
   before exec and steady-state counts after normal/config/state stop cases.
   The failed cross-namespace legacy bind is not a pass; no source-path fallback
   or generic extra-input API is added. Actual ARMv5 now also qualifies five
   late-input constructor refusals with partial-pin cleanup, closure of every
   temporary caller input, copied argv/credentials and forced-stop state review
   with retained code/config/state and explicit verified release. The parent
   constructor refuses repeated objects/mixed filesystems before publication;
   no generic launch option or new privilege is added. Next attach the SAME
   actual identity authority/NSS/passdb and
   storage leases. A first fixed observation worker now runs actual ARMv5
   `pdbedit` against the daemon's same retained state-directory objects inside
   the restricted root, despite masking the source pathname. It accepts empty
   regular stdin only, checks duplicate late-input refusal and caller closure,
   keeps bounded listing bytes private and verifies single-use/group absence/
   release with no FD leak. Its mandatory evidence passes with all old guards;
   the closure adds only that fixed tool. This synthetic-account tracer is not
   real Owner enrollment/revocation or a complete credential backend. Next bind
   the existing identity Owner and Owner-derived NSS to this actual state view,
   then qualify credential changes and revoke against the running daemon;
   no passdb copy, unrelated token or arbitrary tool/argv injection.
   This worker increment's own combined source `c4ed376` also passes complete
   cached local Buildroot/QEMU integration, including the new mandatory worker
   evidence, all prior Samba gates and final SMART lanes. All 857 tracked API
   files independently match compiled and collected source; image/installed/
   exported API and seven distinct expected artifact hashes agree. This does
   not borrow ancestor qualification or establish clean/hosted/product/EX4 proof.
   A subsequent fixture-only ARMv5 campaign also qualifies worker cancellation
   before admission, late protected-directory mode loss before launch, sticky
   review after restoration, complete input retention and verified leak-free
   release. Native tagged vet/race-count3 and strict evidence checks pass. No
   production API changes; focused qualification does not replace a new full
   packet or clean/hosted validation. Same real Owner/NSS/state/storage remains
   the next composition requirement, not another synthetic account authority.
   Whole-root/code/config/data construction, durable review and
   product lifecycle/HTTP remain open.
   The complete combined source on336c29f now also passes ONE cached full local
   Buildroot/QEMU integration, with independently verified seven exported
   hashes, embedded/installed/exported API and all853 compiled/archive source
   files. Hosted checks must still qualify their own exact PR head; no clean
   reproduction, product authority, release compliance or EX4 gate is inferred.
   The combined descriptor-handoff/admission/forced-stop source `303adae` also
   passes complete cached local integration with all 854 independently matched
   compiled/archive files, matching image API and seven hashes. This is the
   packet's own full result, not inherited ancestor qualification. Hosted checks
   must qualify their own exact PR head; product and hardware gates remain open.
   The fixture now requires the already-supported virtual entropy provider,
   backed by host kernel randomness rather than a fixed seed. This removes the
   measured initial enrollment wait without extending its180-second deadline;
   missing-provider execution fails before staging/authentication. A previous
   complete local timeout stays failed. Renewed complete cached local
   integration on `faf1c88` passes all old/new guest lanes and independently
   verifies embedded API and collected source contents. It does not substitute
   for this increment's own clean CI or qualify product activation/hardware.
3. Integrate serial revalidation and lifecycle supervision: drift/source loss or
   unexpected exit stops the known group before any input release; uncertain or
   forced stop retains authorities in review. Test restoration/no-restart,
   incomplete cleanup, repeated Close and complete-group absence, not just PID
   exit. Only afterward compose durable activation/recovery and authenticated
   web management with the production storage/identity Owners.

The packets below retain earlier dependency context, not current PR status.
See [current gaps and acceptance sequence](IMPLEMENTATION-STATUS.md#next-implementation-sequence).

1. **M0.1:** exact-head integration of router/race correction and Samba
   boundary characterization is complete in merged PR #40. Continue tracking
   the unrelated intermittent two-boot QEMU state-volume `EBUSY` issue; a
   passing run does not prove its cause or resolution.
2. **M3.1b:** finish trusted discovery without adding a public storage-selection
   API or automatic mount/import. PR #41 adds duplicate valid SCSI VPD serial/NAA
   WWN reporting, redaction, schema-v2 partition-parent topology, metadata and
   generation rechecks, and the fixed-path opener/source-set primitives. Its
   exact-head host and ARMv5 QEMU checks pass. PR #42 now includes a fixed,
   requestless,
   peer-authenticated broker service; API remains non-root, and the broker
   accepts no caller paths, names, commands or partial selections, owns/closes
   descriptors and returns only bounded, redacted observations. QEMU
   SysV/mdev setup grants only `0440` to whole-disk nodes `sd[a-g]` for its six
   eligible fixture disks plus the mounted root device; the separate
   provisional udev rule covers `sd[a-d]`. The
   broker requires `no_new_privs`, has no effective/permitted/inheritable
   capabilities and no supplementary groups beyond the read-only device group.
   `support/test-api.ps1` passes, including host tests, `go vet` and ARMv5
   cross-compilation. Exact-head host workflow `36364383665` and ARMv5 QEMU
   workflow `36364383677` passed on `7254555`; PR #42 was merged to `develop` as
   `059fa24`. The QEMU smoke verifies API/broker separation, whole-disk `0440`
   permissions and hotplug recheck, and emits only redacted ambiguity status.
   This is fixture evidence only: the broker observes its own mount namespace,
   does not read disk content, and this does not prove global consumer
   exclusivity or authorize probing, mounting, import or mutation. Keep
   production init, EX4 SATA/device naming, bay mapping, stable identity and
   compatibility explicitly unresolved.
3. **M3.3 / M8.1:** Keep image inspection offline and generic until exact WD
   layouts have attributable evidence. The host toolkit now compares raw MD
   v1.0 component sets; the focused ARMv5 QEMU fixture exercises that command
   with two mdadm-authored 32 MiB tmpfs components and requires checksum,
   identity and complete-role agreement. Host tests, vet and the focused QEMU
   wrapper pass locally; the wrapper reuses existing caches and creates no
   persistent container or volume. The result still says
   `wd_compatibility=unqualified` and grants no mount/import authority. Next,
   build a sanitized, versioned corpus for actual EX4 data-volume layouts by
   reconciling stock firmware parsing logic with a separately approved,
   read-only data-volume observation when expendable media is available. Never
   infer an allowlist from synthetic or unrelated-model samples. Then define
   persistent logical volume identity separately from bay location and specify
   safe adoption/recovery semantics; mounting remains gated on those proofs.
4. **M2.4 / M2.5:** M2.4's trusted backend is bound once to `identityowner.Owner`;
   enrollment and explicit enable/disable use that backend, and invalid/missing
   Samba configuration is rejected before Owner state creation. PRs #47 and #48
   are merged to `develop`; host checks and exact-tree ARMv5 QEMU checks pass.
   The earlier PID-only characterization and Buildroot `--without-json`
   limitation are historical. Local Buildroot enables Jansson JSON without
   AD-DC; the account-scoped logoff is sent at most once and complete session
   inventories verify target absence, while a stale-generation control is
   ignored. The fixture confirms active target sessions are revoked, new
   authentication is denied and a same-IP peer remains usable. Host/race/fuzz
   tests plus full local ARMv5 QEMU and two-boot checks passed on 2026-09-29.
   Product startup/config, HTTP authorization, review/recovery UX, open-handle
   and durable-reconnect semantics remain unqualified; no HTTP endpoint exists
   and enable is never automatic. Disabling may interrupt active transfers.
5. **M1.3 / M5 follow-on:** only after the owner/revocation contract is stable,
   connect the internal credential channel to a production-owned listener and
   explicitly authorized operator workflow. Add review reconciliation around
   qualified primitives; preserve uncertainty and never persist or replay secrets.
6. **M4.1:** identity and storage evidence now compose in local QEMU through a
   lock-coherent fixed-roster collector and non-serializable planner adapter.
   Next, derive the production roster from complete M3.3 discovery plus an
   evidence-backed layout/compatibility qualifier, persist and supervise the
   M3.4 owners, then add native candidate validation. Do not mark M4.1 done or
   activate services until physical inventory completeness, compatibility,
   storage/identity freshness and transactional configuration replacement are
   owned together.
7. **M5:** expose completed backend outcomes incrementally, with disabled controls
   and honest unavailable/review states for capabilities not yet implemented.

M0.2 reliability work and passive M7 evidence preparation can advance alongside
these software packets. Any step requiring real disk writes, controller commands
or firmware boot must stop at its hardware authorization gate.

## Keeping this plan current

Every behavior-changing PR updates the affected task status, component contract
and README capability summary, with exact-commit validation evidence. Keep
experiments and command transcripts out of the README. Mark superseded decisions
explicitly; never turn one passing sample into a universal qualification claim.

If a task becomes too broad for one coherent review, split it under its existing
ID (for example M3.2a/M3.2b), retaining dependencies and acceptance checks.
Do not mark an entire milestone complete because a parser, mock, screen or library
exists. A public release is gated by demonstrated product behavior, not estimated
percentage, lines of code or number of merged branches.
