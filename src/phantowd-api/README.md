# Development diagnostics API

The iSCSI form can explicitly load the configured NAS Owner snapshot into its
draft. Whole-document validation and exact browser integers precede replacing
input; edits/cancellation/session loss fence late replies. Unknown saves block
loading through the shared operation gate. This is not backing provisioning or
target activation, and original-byte backup/manual review keeps its full range.

The same form can append a numbered LUN/backing to an existing disabled target,
matched by its exact IQN and one existing initiator IQN. Only that peer receives
the grant; all authentication and other definitions remain unchanged. Numbers
must be unused integers 0..65535; target/backing/LUN limits and the shared review,
explicit save and uncertain-response handling still apply. No target is enabled.

The iSCSI form can stage one disabled target, LUN0, backing and initiator in
supplied whole-policy JSON. Original bytes must pass strict server validation
before the candidate; only a verified candidate replaces the text. CHAP and
mutual-CHAP use symbolic SecretRefs, never passwords. Both requests share one
10-second deadline. Edit, clear or session loss retires pending work and clears
private input when appropriate. Guided editing refuses unsafe browser integers;
manual review remains lossless. When the optional NAS-policy channel is configured,
staged additions can enter the existing complete-configuration review/explicit PUT.
The original baseline must still match; candidate definitions are checked against
the staged draft, and edits retire save eligibility. Uncertain saves use the same
manual comparison without retry. No new state writer, backing open or activation.

A scoped editor matches exact target ID/IQN and existing LUN/initiator identity.
It changes desired target state, one LUN access or one existing grant; access
edits require desired-disabled state. Grants are never changed automatically.
Original/candidate validation and complete redacted projection binding precede
staging; the existing original-baseline review/explicit save remains required.
Edits, timeout, session loss or changed input retire results. This is not runtime
start/stop/revocation, credential provisioning, resize or data deletion.

This is the first product-owned Go package, not a complete management plane.
It is included only in the non-flashable QEMU development configuration and
contains an embedded browser dashboard with read-only diagnostics and a
non-mutating desired file-share preview form.

Overview reports capacity across mounted data volumes and recent CPU and
memory usage. Storage shows each volume and its space for new files.
Shared folders lists saved SMB shares and NFS exports with their access rules.
The service panel reports which protocols are running. Select Edit on a folder
to open its existing definition, or Add folder to start a draft. The volume
picker fills in the filesystem identity for registered volumes. A change still
requires explicit review and save. File access shows the saved SMB folders
and permissions for each file user alongside their recorded account status.
Settings contains administrator credentials and NAS backups.

To add a folder with SMB access or grant access to another file user, choose
an enabled user in the editor. Review reads the account registry again and
uses its exact ID and login. A missing registry, disabled account or conflicting
saved reference prevents a new grant. Removing an old grant remains possible
when its account is unavailable. NFS rules apply to clients independently.
The standalone form can still validate a hypothetical proposal.

The dashboard sequences NAS configuration and status reads within each
browser tab because those routes share a single request slot. Waiting uses
the original request deadline. A read canceled while waiting never
reaches the server. Saves still require a separate explicit action.

The account list reads the saved folder policy separately from the account
journals. An ID or login mismatch is shown for review. A failed policy read
leaves account status and the disable workflow available. These observations
describe saved permissions only. Check the service and client for live access.

The [share configuration package](shareconfig/README.md) validates the first
desired-policy schema for volumes, file-service users and share grants. It is
exercised with synthetic fixtures in the QEMU self-test and accepted by the
authenticated [file-service preview API](fileservice/README.md). A separate,
explicitly enabled development-only HTTP save is described below; no service
activation is implemented. The Linux-only
[share store](sharestore/README.md) adds validated revision transactions and
failure handling, exercised in temporary host directories and across two
independent QEMU boots using a generated disk. An authenticated read endpoint
can return that stored desired share policy from an explicitly configured
Linux store; it does not load NFS policy or claim running-service state. The
firmware does not yet provision persistent product configuration storage.

The separate [atomic file-service store](fileservicestore/README.md) now keeps
SMB and NFS desired policy in one strictly coherent revision. It shares the
tested transaction engine with the original store but has a distinct format
and filenames, no implicit migration, and no service activation.

## Local network observation

**Check network counts** requests one observation from the administrator
dashboard. The API projects the existing private kernel inventory into
interface, address, route, rule and next-hop object counts. It also reports
how many route, rule and next-hop entries have unresolved semantics.
The response scope is `local-kernel-network`.

The endpoint accepts an authenticated, same-origin GET with empty input and
allows one active collection. The collector has a five-second budget and
requires matching complete observations. Incomplete evidence returns an
unavailable result. Session changes clear any displayed counts and retire
requests in flight. Hardware identity, link reachability and applying
network policy are separate from this observation.

## RC0 service runtime status

The authenticated dashboard can check the boot supervisor's retained state for
SMB, NFSv3 and iSCSI. The same read is available at
`GET /api/v1/nas-services/runtime-status`. The result contains schema version
1, scope `supervisor-lifecycle`, and the three service states under `services`.
The supervised RC0 response also reports an enumerated `update_trial` status.
The supervisor checks the retained `update-trial` directory, when available
under its trusted state root, using the read-only journal observer. A confirmed
candidate or fallback requires the same running kernel boot. A retained
publication intent reports `publication_interrupted`. A retained interruption
with a recorded preparation boot and no candidate observation reports
`candidate_boot_unrecorded`. The overdue first observation on a later boot
uses the same label. An observed candidate whose confirmation deadline passed
reports `candidate_confirmation_expired`. A retained fallback confirmation for a
different kernel boot reports `fallback_confirmation_historical`. The dashboard
and sanitized support report show these as review conditions. A missing journal
or an unavailable observation reports `unavailable`. The dashboard displays these labels without paths,
image or boot identifiers, or a recovery action.
The `state_media` label comes from the supervisor's retained management
state filesystem. It reports available allocation, no blocks outside the
filesystem reserve, no free inodes, a read-only mount, or an unavailable
observation. Available allocation describes the kernel counters at the
time of the check. Individual operations still check their own admission.
The dashboard displays this in the requested supervisor status. The same
observation may include `state_media_usage`, with decimal strings for
`available_bytes` outside the filesystem reserve and `free_inodes`. Both
counters describe the retained management-state volume. A read-only
observation may still report free space. If the counters cannot be measured,
the supervisor returns the status label.
When the policy is still confirmed, a save checks the retained filesystem
before creating its first stage. It returns HTTP 503 with
`nas_configuration_read_only`, `nas_configuration_no_free_inodes` or
`nas_configuration_no_available_blocks` for the corresponding condition.
The current policy and authenticated management remain available. Once the
volume is writable and can allocate files outside the filesystem reserve,
reload the saved configuration and submit the change explicitly. A failure
during transaction publication still requires reconciliation.
The `state-media` QEMU management fixture verifies inode exhaustion and a
read-only ext4 remount through the normal authenticated endpoint. With no
free inodes or blocks available outside the reserve, both save routes refuse
without leaving a policy stage or interrupting status and readback. The fixture
also starts each save with some blocks available and too few to write the
first stage. The resulting write failure requests reconciliation and closes
the private policy channel. The console
reports `state=review-required` with reason `policy-reconciliation-required`.
HTTPS authentication and the original console stop authority stay available. After
space is freed, the console can stop management, withdraw the boot grant and
retain the unpublished base stage with the original policy approval. The
fixture repeats the failed save after management restarts. It checks both
original stage inodes and their retained bytes, then reopens the same approved
policy and TLS identity. The fixture submits an explicit file-service save
with writable media after both recoveries.
If the browser abandons a NAS policy, runtime status, data volume space, account review or IPv4 offer read after
it reaches the private supervisor stream, the API consumes and validates the
reply within the existing wire deadline. The canceled caller receives no
observation. A complete valid reply allows the next authenticated read to
use the same stream. A transport failure, malformed reply or uncertain
transaction still requires review.

The dashboard's **Data volume space** check uses an authenticated,
same-origin `GET /api/v1/nas-services/volume-capacity` with no input. Schema
version 1 uses scope `admitted-data-volumes` and lists the currently admitted
data volumes in logical ID order. Each row provides a `volume_id`,
allocation `state`, `available_bytes` outside the filesystem reserve and
`free_inodes`. When the filesystem provides representable sizes, it also
includes `total_bytes` and `used_bytes` from the same observation. All
counters are decimal strings. The supervisor reads
the retained mount descriptors and checks the full admitted set before and
after measurement. An unverifiable set returns HTTP 503. An admitted empty
set returns an empty list. The values describe the time of measurement and
are cleared when the dashboard refreshes or the session changes.
The dashboard keeps keyboard focus on the check button and announces how
many volumes were checked and whether any need attention.
The overview reads the same endpoint when it loads or the user refreshes it.
It adds the sizes of the distinct admitted filesystems, counting each logical
RAID volume once. The total includes the filesystem reserve. The available
figure excludes the reserve. Storage shows the individual volume rows.
The live CPU and memory charts use separate system samples.
A successful authenticated system snapshot enables live readings and page
loads even when the browser reports no Internet connection. An offline
event cancels sampling and clears current readings. Automatic reads pause
until an online event or a successful manual refresh. A fresh CPU percentage
requires two comparable samples after the interruption.

The dashboard's **File service accounts** panel uses an authenticated,
same-origin `GET /api/v1/nas-services/account-review` with no input. Schema
version 1 uses scope `stored-account-journals`. The admitted identity Owner
reads the registry and its Unix and Samba journals under its operation lock.
Each row contains the account ID and login name, desired state, and
the last recorded Unix and Samba status. Registry and Samba journal
revisions are decimal strings. **Review required** identifies an interrupted
or already quarantined operation. **No journal** identifies an account
without a Samba journal. An empty list means the admitted registry is
empty. An unavailable or inconsistent authority returns HTTP 503.

The view reports persisted state. Check supervisor status and client access
separately for the effective service. The route performs no passdb queries,
account changes or recovery. It omits local numeric identity assignments,
Samba SIDs and credential data. The dashboard clears the table on refresh
and session change. Account names are excluded from the support report.

When ordinary RC0 startup finds an unresolved Samba journal and can verify
the native identities, authenticated HTTPS can still show the stored account
review. The data services requested for that boot remain withheld before
storage admission. Runtime status reports `samba_journal_unresolved` for
those services. The dashboard reads the stored journal without retrying
the operation or contacting the Samba credential database.

For an account already marked for review, the stopped root console accepts
`--configure-rc0-samba-account=review-passdb` with
`--rc0-samba-identity-id` and `--expected-samba-revision`. Stop management
and withdraw the boot grant first. The command reports whether the entry
with the journal's recorded identity is currently enabled, disabled or
absent. A present entry without the same recorded SID is refused. The
report omits the SID, Unix identifiers and credentials. The command
preserves the account journal and the passdb setting. An observation
alone leaves the review open.

For an original entry still observed as enabled, the stopped root console
accepts `--configure-rc0-samba-account=disable-reviewed-account` with the
account ID and current journal revision. It checks the recorded SID,
blocks authentication and confirms the same entry is disabled. A matching
already-disabled entry needs no further change. Review remains open until
the credential is explicitly recovered.

For the same entry already verified as disabled, the stopped root console
accepts `--configure-rc0-samba-account=reset-reviewed-password` with that
account ID and journal revision. Supply a new password on private stdin.
The operation checks the recorded SID and disabled state before committing
password intent, then confirms the same entry is still disabled. It leaves
ambiguous outcomes in review. Re-enabling access requires a separate
explicit operation.

The [RC0 maintenance console](SMB-CREDENTIAL-LIFECYCLE.md#rc0-maintenance-console)
provides a masked, confirmed password prompt for interactive Samba recovery.
The stdin-based flags remain available to trusted automation.

**Check recorded Samba sessions** uses an authenticated, same-origin
`GET /api/v1/nas-services/samba-session-counts` with no input. Schema
version 1 uses scope `recorded-samba-sessions` and returns the admitted
registry revision and a count for each account ID. The supervisor uses the
same isolated status worker as graceful Samba shutdown. Each record must
match the admitted Unix identity and have a qualified server generation.
An inactive service, a partial census or an unrecognized row returns
HTTP 503. Usernames, numeric Unix identities, session identifiers and
connection details stay inside the supervisor. Counts may include
disconnected records and describe one observation. Verifying revocation or
stopped I/O requires its own lifecycle checks.

The optional `control_verified` field records a reply to a bounded
Samba messaging probe. The supervisor obtains the destination from the
original daemon's private socket and generation lock, then confirms the
same lock ownership, generation and socket around the probe. The
isolated worker emits a single read-only ping. The API response omits
the process identity and reports a successful check only when the
original daemon replies. Session counts remain useful if the control
probe is unavailable.

When Samba is admitted, the dashboard offers **Disable Samba access** for
an enabled account after the administrator reviews and confirms the action.
The same-origin, CSRF-protected `POST /api/v1/nas-services/samba-disable`
requires the account ID and the observed registry and Samba journal
revisions, each revision as a decimal string. The supervisor records intent,
disables the retained passdb entry, confirms that change, then disconnects
the account's existing sessions and verifies two complete observations
without them. Existing transfers for that account may be interrupted.
The reply confirms the new journal revision after these checks. A stale
revision or unknown account is refused. After an uncertain reply, use
**Load accounts** to review the journal before taking another action.
The dashboard sends one request per confirmation. The account's desired
Unix identity and the saved share grants are preserved.

The root console can disconnect the existing Samba sessions of one
account using `--logoff-rc0-samba-account` with the account ID and
`--expected-samba-registry-revision` with the current revision from
account review. The admitted supervisor resolves the ID and directs one
logoff to the generation-qualified Samba daemon. Success requires two
complete observations with no records for the account. In-flight file
operations may be interrupted. The account and its credentials are
preserved, so future authentication remains available. On a review
result, check the current census before deciding on another operation.

The `cooling_gate` label reflects the supervisor's current admission basis.
`verification_required` means no cooling basis was admitted at startup.
`admission_lost` means the supervisor lost that basis during the current boot.
The recorded loss persists if the observation returns or the request that
observed it is canceled. Both conditions remain visible with all services inactive.
The exact Versatile PB research profile reports `qemu_research` while its
board evidence remains available.
The status message announces which service, firmware update, management
state or cooling gate requires review and shows when the browser received
the observation.
The fixed states are `inactive`, `starting`, `admitted`, `transitioning`,
`review_required` and `stopped`.
When the supervisor enters review because an approved storage source could
no longer be verified, the optional `review_reasons` object records
`storage_unverified` for that service. The dashboard displays that reason
alongside the service state.

When there is no qualified cooling provider, RC0 withholds data storage and
service startup. An authenticated administrator can still check management
and see `cooling_unverified` beside each requested service. The exact
Versatile PB research profile continues to support the isolated QEMU
rehearsals. The cooling hold leaves saved policy and the boot grant intact.
The supervisor checks cooling before opening the volume registry, before
creating service binds and again after validating the mounted set. A missing
owner or observer cannot authorize storage. If cooling fails during setup,
the storage owner rolls back the service binds and releases the registry
before reporting failure. An incomplete rollback requires review. This
failure stops that startup attempt. A management-only boot with no volume
approval does not need a data-service owner.

During a rehearsal, the SMB, NFS and iSCSI owners recheck the same admission
basis. Loss latches `cooling_unverified` for the lifetime and the owners
quarantine their original ingress. HTTPS remains available for review.
Restoring the board observation leaves that quarantine in place. The
root-console cooling command still prints the current kernel observation.

Admitted means the boot supervisor still holds that service claim. Direct
client reachability can change during a drain. The check uses the original
root peer over the retained local channel, exposes only enumerated states and
reasons, and performs no storage or network probes. A provider failure returns an
unavailable result. The dashboard clears previous values on a fresh check
and on session teardown. The check button retains keyboard focus during the
request. If the supervisor rejects authentication, the dashboard clears the
previous diagnostics and policy data before rechecking the session. A valid
session then receives a fresh snapshot through the standard refresh flow.
The first authentication refusal during a refresh retires the whole snapshot
and cancels its other reads immediately. The same session handling clears
prior observations and drafts when a protected panel refuses authentication.
One automatic session recheck can start a fresh read-only snapshot. A
second refusal leaves the sign-in check available for an explicit retry.

## Sanitized browser diagnostic report

After an authenticated dashboard snapshot load, explicitly download
`phantowd-sanitized-support-v1.json`. This browser-created report contains a
versioned, at-most 4 KiB allowlist of runtime/memory values and aggregate sysfs,
MD-health and visible-mount counts. After an explicit supervisor check in the
same snapshot cycle, `observations.service_runtime` records the enumerated SMB,
NFSv3 and iSCSI states and any storage or cooling review reasons. The firmware
trial, management state filesystem and cooling startup labels appear in
`observations.update_trial`, `observations.state_media` and
`observations.cooling_gate` when reported by the supervisor. A measured
management-state observation also carries its available bytes and free inodes.
These observations share the supervisor reply's browser receipt time.
An absent, failed or retired supervisor check omits them.
An explicit **Check volume space** adds `observations.data_volume_space`
with counts of admitted data volumes by allocation state and the reply's
browser receipt time. The report omits volume IDs and individual counters.
The dashboard Overview adds up used and total space across admitted data
volumes. Its available space for new files includes only writable volumes
with free blocks outside the filesystem reserve and free file entries.
A verified empty set reports zero counts. A new check, snapshot refresh
or session change clears the previous result, and a delayed reply cannot
restore it after cancellation.
An explicit **Check network counts** adds `observations.network` with the
eight aggregate kernel counts and that response's browser receipt time.
A new check, snapshot refresh, session change or submitted IPv4 trial action
retires the prior network observation.
The report omits unknown fields, names, paths, raw identifiers, addresses,
configuration, logs and credentials. Kernel build
labels are stripped; filesystem types outside the fixed list become `other`.
Absent, invalid, partial and unsupported sections stay explicit without stale
fallback values. Browser receipt/export times and age are included; a regressed
clock makes age unknown. Counts and runtime details remain potentially sensitive:
review the file before sharing it.

Export makes no new API/authentication request, device query, state write or
file-content read. Refresh, sign-out, credential changes and unavailable auth
retire the retained sanitized projection; late responses cannot restore a
retired session's report. A browser offline event also clears the displayed
diagnostic samples and withdraws the support report immediately. It cancels
pending diagnostic reads and prompts the operator to refresh the snapshot
explicitly. Download anchors and Blob URLs are disposed. Source
objects are not retained or serialized. The report is not trusted device
attestation, an atomic inventory, a health/migration decision, an operation audit,
SMART history, a configuration backup or a substitute for data backups.
The host HTTP and ARM HTTP/HTTPS checks cover the static asset. Projection and
DOM checks cover privacy, bounds, clocks, lifecycle and unavailable domains.
The Chromium fixture in `support/test-dashboard-browser.mjs` also downloads
the browser-generated file after signing in through the ordinary HTTPS API.
It checks the accessible button name, keyboard focus, the current report,
prompt withdrawal on a browser offline event, and an unavailable report after
an explicit disconnected refresh. Other browsers,
assistive-technology output and product deployment still need qualification.

## M9.1b existing backing metadata prerequisite

The additional [root-only CHAP reader](internal/iscsicredentials/README.md)
retains private credential claims for a fixed trusted consumer. Desired policy
continues to contain refs only; root-owned plaintext storage is the accepted
first-release boundary, with encryption at rest deferred. The private backing
lifecycle now retains credentials until verified teardown/reference closure;
uncertainty retains review without retry. This is synthetic host/QEMU lifetime
work, not a credential-store writer, complete LIO adapter, HTTP or product activation.

An additional private fixed LIO credential sink now installs opaque buffers
through allowlisted configfs leaves and performs redacted exact readback below
the retained disabled TPG's named ACLs. Native and separate actual zero-data-LUN
ARMv5 loopback protocol fixtures cover CHAP/reciprocal exchange and teardown
before credential release. Same-configfs foreign ACLs refuse; observed restored
drift cannot revive the sink. No complete target backend, active-state/session
authority, provisioning writer or product activation follows.

The private complete-target resource owner now retains every selected LUN's
existing Pin/RW descriptor with that policy and credential bundle. It refuses
incomplete/foreign/duplicate or observed inode-alias rosters, uses explicit LUN
numbers rather than input order, and rolls back provisional admission without
closing caller files. Confirmed whole-backend stop precedes all data/metadata
closure and credential release. Later-member drift or uncertainty enters review
without retry. Native races and actual disposable two-file ARMv5 fixtures pass;
this is resource lifetime proof, not LIO activation or qualified access control.

The Linux-only [internal file pin](internal/backingpin/README.md) retains
metadata-only parent/file references below a caller-owned qualified Root,
rejects unsafe objects and exact-size mismatches, and quarantines observed
identity/mount drift permanently. It exports neither descriptors nor JSON.
Only disposable QEMU calls the public constructor; production qualification,
writable handoff, mount-owner/global-use/session/credential authority and a
target adapter remain absent. This prerequisite does not complete M9.1b.

The same package now has a private writable-reference lifecycle prototype:
an already-open exact RW file and fixed backend are owned together with the
metadata Pin; confirmed consumer stop/reap precedes release, and uncertainty
retains references without retry/restart. It is tested with real descriptors
and a fixed UID/GID1000 static consumer in disposable ARMv5 QEMU. No exported
writable constructor, production opener, LIO adapter, use/session
authority or product activation follows. See the component contract for the
native-test seam, actual-guest scope and remaining admission gates.

`OpenFromMountedLease` now retains an existing complete mounted-roster lease
through private root-pin ownership and independently closed directory handles.
Direct group close remains busy through a live or uncertain consumer. Whole-roster
rechecks are serialized; no raw Root or data descriptor is exported. Disposable
ARMv5 fixtures cover retained mount lifetime and constant descriptor use, with
a separate metadata-only actual overmount test. Production mount qualification,
coherent policy/use/permission admission and target activation remain absent.

## M9.2a desired iSCSI policy

The internal [coherent NAS policy](internal/naspolicy/README.md) additionally
stores desired SMB/NFS/iSCSI as one strict revision through the existing Linux
transaction engine. Native interruption tests and an actual ARMv5 two-boot
nonempty fixture pass. This distinct opt-in format performs no implicit import,
does not replace the old development HTTP store, and supplies no credential,
storage/global-use/session or activation authority.
Authenticated POST `/api/v1/iscsi/preview` projects caller-supplied policy: exact decimal values, no credential references and advisory path overlaps; no state access or target activation.
The dashboard submits original policy bytes on explicit review and clears private
input on session loss. It rejects invalid/late replies without saving or activation.

A separate authenticated HTTPS handler now captures only snapshot/commit
authority: an original local Owner or a retained root-peer client. Fixed ARM
children running as UID/GID65534 exercise HTTPS read, held-claim refusal, save
and stale-revision conflict through the original root Owner; the parent verifies
the complete final policy independently. This is desired-state management in
disposable QEMU, without product listener/bootstrap/router or service activation.

The separate internal [iSCSI desired-policy model](internal/iscsipolicy/README.md)
defines revision-bound target/LUN/backing relationships and per-initiator CHAP
credential references. Its synthetic host/QEMU fixture opens no backing or
credential and starts no target. It is not part of the atomic SMB/NFS store,
has no HTTP endpoint or persistence, and cannot activate a service. Backend,
global-use/session admission, import and guarded transactions remain M9 work.

### M9.2b registered-volume and cross-protocol review

The private Linux collector compares desired file-LUNs with the protected
volume registry, complete mounted-ext census and coherent SMB/NFS policy in
one shared read/recheck bracket. iSCSI, volume-policy and registry revisions
remain distinct. Logical VolumeID and expected filesystem UUID must both match:
an unknown ID never rebinds by UUID, and conflicting/missing/cloned claims never
select backing topology. Unique scoped observations retain explicit unresolved
physical identity, rather than promoting topology to eligibility.

Each stable BackingID receives a nonserializable, caller-owned observation,
sorted deterministically, with scoped topology counts and same-volume SMB/NFS
path-overlap counts. RO shares can still expose a live LUN. Root/equal/ancestor
paths are advisory here; different VolumeIDs and sibling/prefix lookalikes do
not match. The comparison does not resolve symlinks/hardlinks or prove that
data files exist, have sufficient capacity/allocation or are safe to expose.
Unreferenced registry counts use distinct referenced VolumeIDs, not LUN count.
Invalid whole evidence, registry restoration/drift or cancellation returns
zero for all reviews, including an empty desired iSCSI policy.

This remains internal host/disposable-QEMU work: no backing/secret open, mount,
lease, global-use authority, target operation, HTTP, writer or product startup.
It is not an atomic policy transaction or a continuously fresh storage snapshot.
M9.1b admission still needs retained file authority, protected credentials,
session/global-use guards and durable service ownership.

## M3.2g protected registry observation

The internal [volume registry](internal/volumeregistry/README.md) defines a
bounded versioned document with explicitly assigned logical IDs and expected
filesystem UUIDs. Its Linux reader retains an independently opened trusted
directory descriptor/shared flock and observes only fixed `volumes.json` in
read-only/no-atime mode. Exact owner/mode, single-link regular file, bounded
content and bracketed metadata are required; no symlink/cross-mount fallback.
The reader's effective owner is bound at construction, never supplied per read.
Trusted parent provisioning and cooperative writers are prerequisites.

Private reconciliation reuses the complete mounted-ext census validator and
alias/clone/missing semantics. No selected path, qualification or activation
token is returned. Protected snapshot provenance is distinct from decoded data
and desired policy; raw snapshots/reviews reject JSON serialization.
The normal Linux binary exposes explicit registration through
`--commit-volume-registry --expected-registry-revision=N`, bounded stdin JSON
and a pre-provisioned trusted directory inherited at FD3. Existing ID/UUID
pairs cannot be removed or rebound. An interrupted registration leaves
pending or intent evidence and holds subsequent writes and RC0 storage
admission for review. Registration HTTP and physical import remain open.
Registration is not adoption. The UUID-only schema does not prove global
uniqueness or legacy
compatibility. Windows preflight, whole pinned Linux tagged vet/race, native
reader/complete-resolver regressions and actual ARMv5 standard/two-boot overlay
pass locally. The guest fixture refuses unsafe file modes and a foreign owner,
keeps a missing registered UUID unusable and observes the actual disposable MD
object. This is cached local component acceptance, not clean firmware, hosted
feature acceptance or physical/product storage qualification.

The private combined-policy registry review requires exact logical-ID and
expected-UUID agreement, keeps registry/policy revisions separate and counts
SMB/NFS references per desired volume. Unknown IDs cannot be inferred from an
observed UUID; differing UUID expectations cannot overwrite registry claims.
Malformed/split desired policy or incomplete whole census yields no partial
result, even for empty desired policy. Native and actual ARMv5 standard/two-boot
tests pass locally. The result remains nonserializable point-in-time data, not
planner evidence, a selected path, a lease or service activation authority.

## M5.5a diagnostic snapshot lifecycle task contract

The browser's existing four read-only snapshot requests must share one bounded
single-flight generation. An authentication boundary (sign-out/password change,
unavailable status or unauthenticated status) aborts that generation and clears
observations immediately. Late successes, errors, body decoding and finalizers
from an invalidated generation must never repopulate values, overwrite a newer
session message or unlock a newer request. Aborting a browser read does not
prove that a server/kernel operation stopped. No request is retried automatically.

Use one controller and a finite 10-second client deadline for the snapshot,
including body decoding. Each domain still reports success/unavailability
independently; a timed-out domain has no retained old values. Reuse the existing
read endpoints/renderers and session flows: no new endpoint, privilege,
hardware polling, persistent job or service activation. Keep manual GPT and
policy operations independent and explicitly triggered.

Acceptance: deterministic tests execute the actual browser source with deferred
responses across logout/auth failure and a newer refresh, shared cancellation,
single-flight, finite timeout, late body decoding and independent partial
failure. Host/API and ARMv5 asset integration remain separate; DOM fixture
success is not real-browser accessibility or physical-device qualification.

Local evidence (2026-10-03), code `fab3b7e` / tree `60e04f9`: actual-source
logout regression fails twice before the fix, then the complete DOM suite and
eleven diagnostic lifecycle cases pass repeatedly. Windows API/UI/vet/tagged
tests and ARMv5 cross-compilation, pinned Linux full tagged vet/race, existing
feedback/fuzz contracts, actual ARMv5 embedded-asset smoke and clean two-boot
overlay pass. Original seven base hashes remain unchanged. No JavaScript is
executed by QEMU; these proofs do not replace real-browser/accessibility tests,
clean hosted qualification, product enrollment or physical EX4 validation.

## M5.5b authentication focus continuity

The first skip link targets a focusable main landmark. Authentication and
overview headings use `tabindex="-1"`, not extra sequential tab stops. Before
hiding a focused authentication form/retry, dashboard or sign-out control,
capture that focus and transfer it to the newly visible heading with
`preventScroll`. Do not autofocus on initial status or move focus during an
unchanged view, a retired response or when the focused control remains visible.
Shared keyboard outlines and system-color overrides cover the existing
interactive elements. Pending authentication and snapshot buttons remain
focusable and expose `aria-disabled` and `aria-busy`. The handlers check
their in-flight state before accepting another activation.
Starting an authentication transition or a new status read retires prior
status reads. A delayed signed-out reply cannot clear the new session's
snapshot, and a delayed authenticated reply cannot reopen a retired session.
The dashboard still checks the current session through the local HTTPS API.

Actual-source DOM tests model containment/focus retirement and reproduce the
missing destination on the frozen prior JavaScript. Three regression groups
cover login/setup, expiration, local/global logout, authentication availability,
confirmed/uncertain password changes, unchanged views and retired replies.
Complete Windows API/UI/vet/tagged checks and ARMv5 test cross-compilation pass;
the pinned Go 1.26.8 Linux host verifies embedded dashboard assets and the QEMU
self-test markers. These are DOM/source/host-asset proofs, not actual browser
keyboard navigation, CSS rendering, screen-reader announcements, WCAG
conformance, current ARMv5 execution or new complete image qualification.
The [Chromium HTTPS fixture](../../support/test-dashboard-browser.mjs) also
checks focus during a pending refresh, after success or a failed connection,
and across sign-in, sign-out, session recheck and password change.
After a connection failure during sign-out or a password change, the dashboard
shows how far the request got. A failed session check leaves the write
unsent. A lost write reply calls for verifying the current sign-in before
trying again. A confirmed write stays confirmed if the following status check
fails. The browser hides previous diagnostics until it verifies the session.

## M5.5c secondary text palette guard

The small secondary-text `quiet` color is checked against the three declared
opaque surfaces and two maximum highlight stops directly from the embedded CSS.
The dependency-free dashboard test uses unrounded sRGB luminance/contrast and
black/white/equal-color calculation controls; it fails against the prior color.
This is a narrow palette regression, not a CSS cascade, rendered-gradient,
all-text contrast or WCAG audit. Browser, screen-reader and complete-image
qualification remain separate. The correction changes only a CSS color:
no new runtime dependency, request, endpoint, service or privilege.

## M5.5d storage display-envelope guard

An HTTP 200 response alone does not make a storage inventory current. The
dashboard requires the existing schema-2 sysfs/read-only envelope, an exact
count of at most 32 observations, typed row kinds/read-only/removable flags and
known block-identity status labels before modifying device rows. Missing or
malformed lists never become a successful empty inventory. A rejected domain
clears its old storage/GPT observation while retaining freshly read system,
RAID and mount sections; no retry, authentication request or probe is added.

This is a display/count guard, not complete metadata validation, byte-bounded
response decoding, stable identity or storage/mount/admission permission. The
sanitized report preserves its own unavailable/invalid aggregate classification.
Fixtures and the loopback-only synthetic preview now use the current envelope;
the preview warning still identifies every value as generated data.

Actual-source DOM regressions reproduce false zero-device counts and unrelated
domain loss, then pass the corrected flows, 27 malformed cases, valid empty/32-row
boundaries, no-partial-DOM refusal and unchanged request counts. Pinned Linux
tagged vet/whole units and the single-boot ARMv5 overlay pass. The overlay uses
the unchanged base volume-probe; its terminal raw capture is truncated, not a
complete guest transcript. No JavaScript executes in QEMU; real-browser/
accessibility, two-boot/full-image, hosted and product qualification remain open.

## M5.5e independent system, RAID and mount display guards

HTTP success is not sufficient to declare these sections current. System
observations require the existing schema and consistent finite memory/uptime
values plus typed runtime flags. RAID requires its schema/read-only flags,
known status/health labels, exact counts bounded at 16 arrays and at most 32
typed members per supplied list. Mounts require the existing namespace/read-only
envelope, exact count at most 128 and typed filesystem/read-only rows. Missing
lists do not mean a complete empty inventory; invalid domains are cleared before
rendering without discarding newly fetched valid domains.

Valid partial/unsupported/unavailable RAID observations remain explicit. Zero
available memory is valid, unlike negative/inconsistent values. A domain rejected
for malformed private display details cannot publish an available sanitized
report: only a fixed invalid marker reaches the existing projection. Null stays
unavailable. No new requests, retries, jobs, endpoints or service activation.

Actual-source regressions plus 55 additional malformed cases, mixed-domain
freshness/report checks, valid states and maximum-row/direct-refusal boundaries
pass. Pinned whole tagged Linux vet/units and a single-boot ARMv5 overlay pass;
the complete guest capture includes HTTP/HTTPS asset markers. No JavaScript
executes in QEMU. Full metadata/response-byte/provenance validation, browser/
accessibility, persistence/full/hosted and product gates remain separate.

## M5.5f bounded diagnostic response consumption

The five existing read-only GET paths now consume `Response.body` with fixed
decoded-byte budgets before strict UTF-8 decoding and `JSON.parse`:

| Path | Inclusive byte budget |
| --- | --- |
| `/api/v1/auth/status` | 16 KiB |
| `/api/v1/system` | 16 KiB |
| `/api/v1/storage` | 64 KiB |
| `/api/v1/arrays` | 512 KiB |
| `/api/v1/mounts` | 4 MiB |

There is no `Response.json()` fallback or reliance on Content-Length. Geometric
buffer growth avoids retaining one object per chunk; zero-byte chunks, more
than 16,384 chunks, JSON depth above 16 or more than 1,024 containers refuse.
The structural pre-scan is an allocation guard, not a full JSON/schema or
duplicate-key validator. Unknown GET paths refuse before fetch. The initial
authentication status also has a 10-second deadline; snapshot reads retain their
existing shared 10-second generation, including delayed bodies.

Failure/abort requests cancellation and releases the reader without awaiting
a cancellation promise that may never settle. This uses the
[WHATWG reader API](https://streams.spec.whatwg.org/#default-reader-release-lock),
not verified server/kernel teardown. HTTP errors preserve their original status
and do not consume the error body. Failures never retry or publish stale data.
These bounds do not establish a browser heap/CPU hard limit, live/compressed
transport interoperability or resource limits for other mutation/import flows.

Actual-source regressions cover oversize parsing, initial-auth hang and excessive
depth. Native Node Web Streams controls check every inclusive budget and excess,
fragmented UTF-8, malformed input, pending reads/cancellation, released locks,
no fallback/retry and the maximum HTML-escaped mount envelope. Existing display,
session and deadline tests remain. Whole pinned tagged Linux vet/units and a
single-boot ARMv5 overlay pass with complete raw HTTP/HTTPS asset markers. QEMU
checks embedded-asset integration, not JavaScript/stream execution. Real-browser,
live transport, two-boot/full/hosted and product qualification stay separate.

## Development file-service configuration API

`GET` and `PUT /api/v1/file-services/configuration` operate on the combined
[SMB/NFS document](fileservicestore/README.md), not on live services. This
backend is compiled only with `qemu && linux`, disabled by default, and requires
explicit `PHANTOWD_SERVICE_STATE_DIR`. Other builds refuse that setting.
Startup also refuses a non-loopback listener or simultaneous
`PHANTOWD_SHARE_STATE_DIR`: the two formats must not become competing policy
authorities. No default directory, automatic creation, migration, initialization
or pending-file recovery is provided. Use only an existing private 0700 local
directory owned by the API user, under trusted parents, on disposable test
storage. The lifetime exclusive store lock prevents another cooperative writer.
The normal QEMU daemon does not enable this backend. The browser manager below
keeps save disabled until a successful explicit state read and complete preview.
Do not expose this development capability through a proxy or LAN.

Both methods require an administrator session and the configured Host/scheme.
GET accepts an absent Origin, but a supplied Origin must match. PUT requires
the exact Origin, one valid `X-PhantoWD-CSRF` header and one JSON Content-Type
(optionally UTF-8). Queries and content encodings are refused. PUT is bounded
to 524,800 bytes, including unknown-length bodies, and uses the strict combined
decoder. Authentication is rechecked after body parsing and before commit.
Reads/writes share one non-queuing slot; contention receives 503 and
`Retry-After: 1`, without blocking unrelated health requests. Kernel-stalled
filesystem calls are not made cancellable by HTTP timeouts or this gate.

GET returns schema 1, scope `development-stored-file-service-policy-only`,
`initialized` and `configuration`; absent state is explicitly false/null,
not an initialized empty policy. PUT submits the **complete next revision**:
all four revision fields must match, and current revision must equal next
minus one. Revision 1 initializes only an absent store. This is whole-document
compare-and-swap, not a partial update or an automatic last-writer-wins save.
Two submissions of the same revision cannot both commit; stale writes return
409 `service_configuration_conflict`. No credential is part of this document.

A successful PUT returns 200 with `saved: true` and the committed revision only
after file and directory sync complete. Read/save responses always report
`applied`, `runtime_validated` and `activation_available` as false. They never
mount storage, change accounts/permissions, start daemons or install exports.
Missing backend returns 503 `service_configuration_not_configured`; invalid
policy returns 422; oversized input returns 413. Corruption/I/O failure returns
503 `service_configuration_unavailable`, never an empty configuration. An
uncertain rename/sync returns 503 `service_configuration_reconciliation_required`
and poisons the store until explicit close/reopen and reconciliation. Paths,
raw storage errors and configuration contents are not echoed in errors.

After a timeout/lost reply, do not automatically retry: GET the stored revision
and reconcile the **full document** with the attempted change. A revision alone
does not identify which concurrent client's change committed. The UI supports
this reread; poisoned-store reopen and administrative recovery remain external
development operations, not UI controls. All responses are no-store.
Host tests and the two-boot QEMU fixture exercise real loopback HTTP/HTTPS,
authentication/CSRF refusals, stale-write refusal and store reopen. The fixture
uses a synthetic session and test certificate; it does not qualify credential
provisioning, power-loss durability, a product state volume or LAN exposure.

## Stored share-policy read contract

`GET /api/v1/shares/configuration` requires an administrator session and the
configured request Host/scheme. An Origin header, when present, must match;
same-origin browser GETs without Origin remain supported. Queries, bodies and
non-GET methods are refused. Responses are no-store and contain no credentials.
Filesystem UUIDs and share/user policy are management data available only to
the authenticated owner, not public diagnostics or logs.

The version-1 response has scope `stored-desired-share-policy-only`, an
`initialized` boolean and `configuration` (the complete share document, or
null when the configured store has never been initialized). Runtime validation
and activation availability are explicitly false. Missing backend returns 503
`share_configuration_not_configured`; corruption or I/O failure returns 503
`share_configuration_unavailable`, never an empty appliance configuration.
Neither error exposes paths or underlying storage details.
One storage read is active per handler; competing reads receive 503 with
Retry-After, while health checks can still run. Kernel-blocked I/O is not made
cancellable by this gate.

On Linux, optional `PHANTOWD_SHARE_STATE_DIR` must name an existing private
0700 local directory owned by the API user, under trusted parents, satisfying
the store contract. An explicitly invalid directory fails API startup; an unset
variable leaves this capability unavailable. There is no default path, mkdir,
automatic initialization or pending-state promotion. Startup validates and
syncs current state and takes the store's exclusive lock; GET only loads it.
The lock lasts for the API lifetime, so external writers must not edit this
directory behind it. Non-Linux builds reject an explicitly configured backend.

The default QEMU daemon does not set this variable. Its separate two-boot test
dispatches the real handler with a synthetic authenticated session and the
real store adapter against the persisted fixture. Host tests cover rejection,
backpressure, error redaction, encoded size and startup/lock behavior. The
dashboard can load this endpoint explicitly and display the revision, share
paths, expected volume UUIDs and desired SMB grants. Empty saved configuration,
uninitialized store, missing backend and failed/busy reads remain distinct.
It validates the response shape, bounds and references for display (the server
remains the policy validator), renders data as text, and clears old values on
retry, logout or authentication loss. A cancelled or superseded request cannot
repopulate cleared values. It does not load NFS policy, populate the independent
proposal form or imply effective access. The separate development save API
does not update this panel; schema migration, product state provisioning and
SMB/NFS activation remain separate work.

## Runtime and development boundaries

### M3 mounted-root census task contract

Replace caller-selected mount anchors with a private read-only census derived
from the complete current-process mount table and complete sysfs/MD topology.
Consider block-backed ext2/3/4 filesystem-root mounts only; explicitly count
excluded process-root, subtree, unsupported-filesystem and zero-major entries.
Zero-major does not prove a non-block-backed filesystem. Unknown nonzero device
numbers, duplicate/stacked mountpoint ambiguity, inaccessible roots or incomplete
metadata refuse the entire census. Cap actual root observations at64.

Retain mountinfo's transient mount ID and filesystem-root internally so a
same-path/device remount or subtree change invalidates re-observation; keep
them out of existing JSON. These IDs are distinct from the statx unique mount
IDs used by mountguard and must never be compared as one namespace of IDs.
Use the existing fixed descriptor-relative mountguard observer twice, bracketed
by complete storage/MD and mount-table observations, then correlate each
observed UUID/device to the same validated topology. Refuse changes and partial
results; return an explicitly scoped, non-serializable private observation.

This is not complete physical-volume discovery, UUID uniqueness across unmounted
media/other namespaces, a logical VolumeID resolver, compatibility/health,
qualification or mount/import/activation authority. No block node or file data
is read, state written, privilege widened or product/API startup wired. Native
tests inject re-observation failures; the already-approved disposable QEMU MD
fixture exercises the fixed reader. No NAS or real disk operation is included.

Local evidence (2026-10-03): the complete Windows API/DOM/vet and ARMv5 test
cross-compilation pass. Pinned Linux whole tagged API vet/race, bounded existing
fuzz/contracts and actual ARMv5 standard smoke plus the two-boot state fixture
pass. The guest census observes the existing disposable read-only MD filesystem
and its two members, with process root explicitly excluded. Native tests cover
the64/65-root boundary, empty scope, orphan/overmounted paths, reused observer
buffers, mount/root/UUID/device-generation drift, unavailable metadata and
cancellation. Census JSON is refused. Mountinfo IDs and filesystem roots remain
private; existing snapshot comparison now detects their changes.

Seven frozen source/support hashes and seven original base-artifact hashes were
independently checked after the terminal local run. The current cached image,
two fixed volumes and bounded auto-removed RAM scratch were reused; no new
persistent image, volume or output exists. This is an overlay qualification,
not a clean new firmware/SBOM, hosted feature result or physical EX4 validation.
The observation is point-in-time and limited to one process mount namespace;
it does not establish global use, UUID uniqueness on unmounted media, a durable
VolumeID, compatibility, health, a retained lease or activation authority.

### M3.2h explicit mounted-census freshness task contract

Add an internal Linux read-only recheck of a previously complete mounted-ext
census. Validate the entire retained observation before performing new root
observations, then use the fixed complete collector, not a caller-selected
subset. Compare coverage, full mount table, disk generations/VPD/topology,
MD bindings and independent filesystem UUID/device/unique-mount observations.
Collection timestamps are not identity. An invalid previous observation,
unavailable metadata, cancellation or any changed observation returns only the
existing redacted incomplete error; no partial positive result is returned.

This operation has no intent/result journal or persistent transition: it
compares two complete point-in-time observations. It does not retain handles,
make review sticky, monitor automatically or guarantee stability after return.
The caller must not concurrently mutate the private previous snapshot. Reuse
existing collectors, validators and comparators; the injected root observer
remains an in-process test seam, never request input. No public API, persistent
VolumeID registry, mount qualification, Owner/planner authority, mount/import,
service activation, new privilege or NAS operation is included.

Acceptance: native Linux tests must refuse corrupt prior evidence before root
I/O and detect drift in unclaimed/excluded scope as well as observed roots;
cover cancellation, metadata failure, empty scope, ordering, timestamps and the
64-root budget. Reuse the existing disposable QEMU MD mount/member fixture for
an actual fixed-reader recheck and explicit mandatory marker, without another
boot, backing disk or persistent Docker resource. Physical EX4, durable
identity, global-use accounting and recovery gates remain open.

Local evidence (2026-10-03): Windows API/DOM/vet and ARMv5 test compilation
pass. Source `616579f` passes whole pinned Linux tagged API vet/race, three
SIGKILL repetitions, bounded network fuzz and storage/workflow contracts.
Actual ARMv5 standard overlay verifies unchanged complete MD census and
internally coherent stale mount-ID/MD-UUID refusal; clean two-boot state tests
pass. Native cases cover invalid prior evidence before root I/O, changes in
excluded entries, unavailable metadata, observer failures, cancellation,
ordering, mount timestamps and0/64 roots. Five frozen runtime/test/support
hashes and seven unchanged base hashes agree independently after completion.
This reuses one fixed image/two volumes with bounded auto-removed RAM scratch;
no new persistent output. Hosted/clean-build/physical acceptance remains open.
This is a point-in-time recheck, not a retained lease or activation authority.

Follow-up acceptance extension: in the same disposable ARMv5 MD fixture, ordinarily
unmount and remount only the already-created fixed read-only filesystem. The
old complete census must refuse both absent mount and same-path/device/UUID
remount; a newly collected census must pass. Reuse existing cleanup ownership
and fixed VersatilePB/member guards, with no extra virtual disk or boot. This
does not introduce a product unmount/remount operation or NAS authority.

Local follow-up source `fe1e855` passes Windows preflight, whole pinned Linux
tagged vet/race, SIGKILL/fuzz/contracts and the actual ARMv5 standard guest.
The mandatory remount marker confirms absent/stale mount refusal, changed unique
mount ID, unchanged device/UUID and read-only state, and fresh-census acceptance.
The original full overlay process is interrupted by development-engine shutdown.
After explicit restart approval, source `e22199b` rebases on merged PR80 while
retaining the entire API subtree and five runtime/test/support blobs unchanged.
Remaining integrated contracts and actual standard ARMv5/two-boot overlay then
terminate successfully. Independent post-run source/base hashes agree; no new
persistent Docker resource. This cumulative cached local proof does not mean
the original interrupted run succeeded, or establish hosted/clean/EX4 acceptance.

### M3.2f scoped desired-volume observation task contract

Add one private, side-effect-free review joining a validated desired share
policy to the complete mounted-ext census. Group by current kernel device,
retaining every mount-root alias rather than selecting a pathname. Distinct
devices with one UUID remain ambiguous; one device with multiple root aliases
is one observed object. Report not-observed/observed/ambiguous **in this scope**,
explicit alias/object counts and incomplete physical-disk identity evidence.
An observed singleton must never become globally unique, persistently adopted,
compatible, healthy, writable or activation-ready. Keep unclaimed observed
objects explicit even when desired policy contains no volumes.

Validate the complete census/topology/alias relationships before joining any
desired subset; malformed or partial observations return no review. Retain
desired revision and logical VolumeID only as policy references, never derive
them from UUID, bay, kernel name or path. Bound the work by existing16 desired
volumes and64 scoped roots; deterministic output must not depend on policy or
mount-table order. Results refuse JSON and cannot construct mountowner or
planner qualification. No I/O, persistent registry, new HTTP, mount, import,
state write, privilege or product wiring. Test host cases for aliases/clones,
missing/unclaimed objects, incomplete disk evidence and malformed input, then
reuse the existing disposable MD guest observation without extra storage jobs.

Local evidence (2026-10-03): full Windows API/DOM/vet and ARMv5 test compilation
pass. A new native regression first reproduces circular validation accepting
changed derived UUID/unique mount IDs. The collector now independently retains
its owned root metadata and complete MD bindings; the review rebuilds from
those original observations, not from the identities being checked. Whole
pinned Linux tagged API vet/race, existing bounded fuzz/contracts, actual ARMv5
standard smoke and clean two-boot overlay then pass on the corrected source.
The actual guest checks one observed MD object against desired policy and
accounts for every other unclaimed object; aliases/clones and16/64 limits are
native synthetic tests, not new guest clone experiments.

Independent post-terminal checks confirm six frozen runtime/test/support
hashes and seven unchanged original base artifacts. No surviving project
builder or new persistent image/volume/output. This is cached local overlay
evidence, not hosted feature CI, clean-build/SBOM or physical qualification.
The review does not create an Owner, planner-ready storage snapshot, retained
lease, persistent ID or compatibility decision. Observed/not-observed always
means within this declared namespace scope; no global presence/absence claim.

### Manual GPT metadata observation

The development dashboard offers one separate, explicit
`POST /api/v1/storage/gpt-observation`. It requires the current administrator
session, exact configured Origin, one valid `X-PhantoWD-CSRF` header, and an
empty request with no query or content type. It is never called by page load or
the ordinary `GET /api/v1/storage` refresh. The route asks the local storage
broker for the fixed `observe-gpt` operation; callers cannot select a disk,
path, command, or subset. HTTP and broker gates allow only one GPT observation
at a time, while a second broker worker keeps normal inventory independent.

The broker may inspect only the first-sector partition map and valid GPT
headers/entry metadata on its complete eligible read-only whole-disk candidate
set. It does not run filesystem-signature probing, read partition contents or
file data, assemble, mount, import, repair, or write. GPT disk GUIDs, PARTUUIDs,
partition geometry, kernel names and paths remain broker-private. The response
contains only bounded aggregate candidate/GPT/partition counts, coverage,
duplicate counts, and fixed limitations. MBR/DOS, other partition schemes and
candidates without a valid GPT table remain unsupported coverage gaps; a
singleton is not proof of global uniqueness. Failures produce no partial
result. The operation has a 50-second request bound, but a kernel-stalled
uninterruptible block I/O may outlive cancellation. This development-only
observation is not EX4/product qualification and grants no storage authority.
The host/API suite and generated regular-image C tests pass locally; ARMv5
API-test cross-compilation and a target-style helper link against the cached
Buildroot sysroot/libblkid pass. A smoke-only local ARMv5 QEMU overlay also
passes the explicit authenticated POST through the guest broker against two
distinct read-only synthetic GPT clones, verifies duplicate GUID/PARTUUID
classification, and checks the aggregate-only HTTP response. It reuses the
cached kernel/packages and a disposable rootfs copy. Subsequent full local
Buildroot/package integration and hosted baseline checks include these
observations and the separate two-boot fixture; see
[implementation status](../../IMPLEMENTATION-STATUS.md) for exact evidence.
Independent clean release qualification and EX4 compatibility remain separate.

### Internal MD v1.0 metadata reader (QEMU-only)

The `mdmetadata` package contains a bounded parser for one generic Linux MD
metadata 1.0 superblock at the end of a caller-selected 512-byte-sector
partition range. Its Linux block adapter accepts a caller-owned O_RDONLY
whole-disk descriptor and rechecks block type, major/minor, `diskseq`, capacity
and logical sector size before and after the read. Its pure component-set
correlator additionally requires canonical array/member fingerprints, matching
partition bindings, matching array fields/component sizes/events, unique member
identities and roles, and complete active-role coverage before reporting only
generic `metadata-consistent`. It opens no path and never assembles, mounts,
imports, repairs or writes. Parser and correlator are exercised only by the
disposable ARMv5 QEMU fixture. The fixed `observe-md-v1.0` broker operation is
connected only in `qemu && linux` builds: it starts from complete trusted
discovery, correlates validated GPT partitions and reads only declared Linux
RAID members before returning a redacted summary. Non-QEMU builds return
unavailable without reading disks. There is no MD HTTP endpoint, automatic
scan or product activation. See [mdmetadata](mdmetadata/README.md).

The Linux [qualified-mount guard](mountguard/README.md) retains a previously
verified mount using a unique mount ID and directory descriptors. It refuses
symlinks, nested mount traversal, replaced anchors and unexpected read-only
state. It also compares the mounted filesystem's kernel-reported UUID with
trusted desired policy. It does not discover unmounted media, establish global
UUID uniqueness or WD compatibility, or activate a share, and is not connected
to a privileged HTTP operation.
Its internal mounted-inventory helper reports conflicting UUIDs across the
explicitly inspected ext-family devices without mistaking bind aliases for
clones. This is not global discovery: omitted and unmounted media remain unknown,
and neither snapshot nor a conflict-free result authorizes service activation.

The internal [mount owner](internal/mountowner/README.md) is an M3.4 lifecycle
prototype. Its real bind-mount driver and trusted qualifier exist only in the
disposable ARMv5 QEMU fixture. Linux host tests and the local ARMv5 QEMU overlay
exercise one-use qualification, lease gating, identity-change revocation and
review-required handling of uncertain mount/unmount outcomes. It is not wired
to product startup, the storage broker, or any HTTP/RPC operation; no physical
disk or NAS is in scope.

The [Samba preview renderer](smbconfig/README.md) translates desired policy
into deterministic share sections and required volume bindings. Its fixed
QEMU fixture is checked with the target's `testparm`. The preview endpoint
does not provision accounts, persist configuration or activate services.
The separate QEMU-only `--qemu-smb-test` fixture uses generated shares and
temporary Unix accounts to test actual read/write grants, ownership, excluded
users, bad credentials, Unix-mode denial and symlink refusal on the disposable
data volume. Its isolated smbd listens only on IPv4 loopback port 1445; the
normal API gains no account or service-control capability. Non-QEMU builds
refuse this flag, and the fixture also checks the exact emulated machine and
mounted synthetic data device. This is not a production volume resolver.

The separate [NFS policy preview](nfsconfig/README.md) defines explicit client
networks, access, security flavors and numeric ID squashing against an exact
volume revision. Its synthetic ARMv5 probe does not apply exports. NFS host/UID
rules do not inherit Samba grants, and the product still lacks native managed
export activation, NFSv4 provisioning and protected-transport qualification.
The separate guest-only NFS integration fixture can apply fixed generated
policies to a newly created virtual ext2 disk; it is not exposed through HTTP
and refuses non-Versatile PB machines. See the
[fast QEMU testing lane](../../support/QEMU-FAST-TESTS.md) and its limits.

- Default IPv4 loopback listener: `127.0.0.1:8080` **inside the guest**.
  Optional listener configuration is fail-closed: non-loopback binds require a
  TLS certificate/key pair and one exact HTTPS origin. TLS keys must be regular
  non-symlink files not accessible to group/other users; the certificate must be currently valid and
  match the origin host. TLS has a minimum version of 1.2. The API does not
  trust proxy headers. The QEMU image uses a loopback listener.
- `PHANTOWD_LISTEN_ADDR` defaults to `127.0.0.1:8080`. Remote use also requires
  `PHANTOWD_PUBLIC_ORIGIN`, such as `https://nas.example:8443`, and a configured
  TLS identity. In path mode, set `PHANTOWD_TLS_CERT_FILE` and
  `PHANTOWD_TLS_KEY_FILE` together.
- A trusted Linux supervisor can set `PHANTOWD_TLS_FD=4` and pass the complete
  PEM certificate chain and matching private key in one inherited read-only
  FD. The root-owned regular file must have one link, mode `0400` or `0600`,
  and a size of at most 128 KiB. Leave both path variables unset in this mode.
  The API reads from offset zero, checks for file changes, closes its copy of
  the descriptor and uses the same certificate validity and hostname checks
  as path mode. Each API start needs a fresh descriptor from the supervisor.
  Certificate issuance and client trust remain operator responsibilities. Use
  an ECDSA P-256 leaf for Chromium management clients. A Chromium 156 fixture
  rejected an Ed25519 leaf during TLS negotiation.
- Before RC0 management starts, a trusted root launcher can run
  `--provision-rc0-tls` with the private state root on FD 3 and one bounded
  PEM certificate chain and private key on private stdin. Set
  `PHANTOWD_PUBLIC_ORIGIN` to the intended HTTPS origin. The command validates
  the key pair, certificate format, origin host and current validity before
  staging and syncing `management-tls.pem` with mode 0600. It refuses an
  existing identity or staged operation. The supervisor also refuses startup
  while the staging role is present. Establish client trust in the issuer or
  the original certificate through a trusted channel before connecting.
- With RC0 management stopped, the trusted launcher can use
  `--replace-rc0-tls --expected-tls-certificate <fingerprint>` with the same
  FD 3, private stdin and HTTPS origin as initial provisioning. The fingerprint
  is the 64 lowercase hexadecimal digits of the SHA-256 hash of the current
  leaf certificate's DER bytes. Use the fingerprint recorded from the trusted
  certificate. The replacement must have a different leaf certificate and must
  be currently valid for the origin. The command holds the same state-root lock
  as the supervisor and publishes the staged identity with an atomic rename
  and directory sync. Startup opens the new identity at the next launch.
  Keep any previous identity needed for rollback in protected external storage.
  Restoring a still-valid identity uses the same replacement command with the
  current fingerprint. If the command reports an unconfirmed result, review the
  published identity and any staged file before proceeding.
  An explicit full-filesystem message reports that the kernel returned
  `ENOSPC` while publishing the TLS identity. Restore free space on the
  admitted state filesystem and use the read-only review command. Use the
  current and staged roles in that report to select the recovery action.
- With management stopped, `--review-rc0-tls` reads the current and staged
  roles under the existing exclusive state-root lock. Supply the root on FD 3
  and set `PHANTOWD_PUBLIC_ORIGIN` to the intended HTTPS origin. The JSON
  result contains fixed role states and the SHA-256 of any readable, parsed
  leaf from a matching key pair. For those leaves, `certificate_validity`
  reports the UTC validity dates and whether the device clock puts the
  certificate before, within or after that interval. `origin_hostname_match`
  reports the name check independently. Compare the validity dates against
  a trusted clock if the device time is uncertain. An unreadable or unsafe
  role remains unavailable. The report contains no PEM material, certificate
  names, paths or private keys.
  A successful exit confirms that the report was read. Check its `status`
  and both role results before selecting an action.
- To resume a complete stage after interruption, compare the review with the
  previous certificate record and the independently approved new certificate.
  The new certificate must be valid at the current clock for the same HTTPS
  origin. Keep the previous identity in protected external storage if it is
  needed for rollback. With the same FD 3 and origin, run this command as the
  trusted local launcher. Use `absent` only for confirmed first provisioning.

  ```sh
  phantowd-api --resume-rc0-tls \
    --expected-tls-certificate "$PREVIOUS_LEAF_SHA256" \
    --expected-staged-tls-certificate "$APPROVED_NEW_LEAF_SHA256" \
    3<"$RC0_STATE_ROOT"
  ```

  Resumption syncs the verified stage, publishes it and reopens the final
  identity under the same lock. If the earlier rename already completed, the
  same command recognizes the valid published new identity and syncs the
  directory without replacing it. The command leaves incomplete, unsafe and
  mismatched stages in place. Establish client trust independently before
  using the endpoint.
- After an interrupted first TLS provisioning or replacement, the review may
  report `empty` or `invalid-bundle` for a private incomplete stage. With
  management stopped, confirm the prior certificate fingerprint from an
  independent record. Use `absent` only for confirmed first TLS provisioning.
  Set `PHANTOWD_PUBLIC_ORIGIN` and pass the same root on FD 3.

  ```sh
  phantowd-api --retain-incomplete-rc0-tls \
    --expected-tls-certificate "$PREVIOUS_LEAF_SHA256" \
    3<"$RC0_STATE_ROOT"
  ```

  The first retained file keeps the original name `.management-tls.retained`.
  Later interrupted attempts take the next numbered slot, from `.2` through
  `.8`. Review reports the number of occupied slots without exposing their
  contents. Retention preserves prior files and leaves the current certificate
  unchanged. A retry syncs the latest retained file when the staging name is
  already free. Complete or unsafe stages, a gap in the sequence or eight
  occupied slots require separate review. Keep these files in protected
  storage because they may contain private key material. Once the staging name
  is free,
  a still-valid previous certificate can serve HTTPS. Use the existing first
  provisioning or replacement command if an approved certificate is needed.
- Runs as the dedicated `phantowd` user; serving as root is rejected.
- `CGO_ENABLED=0`, ARMv5 `GOARM=5`. The isolated `passwordhash` package uses
  pinned, vendored `golang.org/x/crypto/argon2`; its BSD-3-Clause license ships
  with the image and its version appears in the CycloneDX SBOM.
- The usual Linux API requires a locally provisioned administrator before it
  opens its listener. A trusted supervisor can run `--provision-administrator`
  as the non-root API user, passing the private credential-directory grant on
  FD 3 and a bounded JSON object with `username` and `password` on private
  stdin. The operator supplies the password through that stream. It must be
  15 or more Unicode code points and at most 1024 UTF-8 bytes. The username is
  1–32 ASCII letters, digits, `.`, `_`, or `-`. The account store refuses
  existing, pending or unfamiliar entries and preserves them for review.
  Browser enrollment is available to QEMU development builds. The usual API
  denies browser enrollment and keeps password changes behind authentication.
  The supervisor must establish first-use authorization and state ownership
  independently before it supplies the directory.
- The account verifier is Argon2id PHC at m=19456 KiB, t=2, p=1. Public KDF
  calls share one process-wide slot; a caller waiting for the slot can cancel,
  but a running Argon2 operation cannot be interrupted. These provisional
  parameters have not been measured on the EX4 and must not be treated as
  hardware tuning.
- The API loads one versioned administrator record from
  `PHANTOWD_STATE_DIR/accounts.json`; the directory must be explicitly
  configured, already exist, and be private. There is intentionally no implicit
  `/var/lib` fallback until a product state-volume lifecycle is designed. Linux
  requires an owned directory mode 0700 and regular single-link file mode 0600.
  The transactional Linux backend retains an exclusive cooperative lifetime
  lock. Setup commits v2/revision 1 only to absent state; exact prototype-v1
  accounts remain readable without content rewrites. Do not run old writers
  on this directory. QEMU explicitly sets `/run/phantowd-state`, so the
  account survives an API-process restart but is erased by a guest reboot.
  Non-Linux binaries refuse this backend; Windows HTTP/TLS tests use explicitly
  injected memory-only fixtures, not a weaker production persistence fallback.
- A directly supervised Linux child may instead receive a private credential
  directory as inherited non-CLOEXEC FD3 and set `PHANTOWD_STATE_FD=3`, with
  `PHANTOWD_STATE_DIR` unset. Ambiguous/noncanonical sources refuse, with no path
  fallback. The API consumes the grant and owns a confined, independently locked
  descriptor. In managed operation it preserves an unpublished credential stage
  for offline review and refuses authentication or password replacement while
  that stage is present. The usual schema, permissions and sync rules remain. The current S50
  path launcher does not implement this descriptor handoff. A trusted parent
  must separately qualify provisioning/admission; this is not complete boot recovery.
- The ordinary Linux root command `--provision-rc0-state` prepares the
  management state on an already admitted private local ext parent passed on
  FD 3. Supply `--nas-installation-id`, an HTTPS `PHANTOWD_PUBLIC_ORIGIN`,
  the exact revision-1 NAS policy on FD 4 and the matching TLS PEM bundle on
  FD 5. Both files must be read-only grants owned by root with one link and
  mode 0400 or 0600. Supply the administrator JSON with `username` and
  `password` through private stdin. The command validates the inputs, creates
  the initial policy, TLS identity and non-root credential store in
  `.rc0-state.provisioning`, then publishes `rc0-state` after syncing all
  roles. A repeat or interrupted stage requires review. Retain the independent
  policy and certificate confirmation for the boot handoff.
- From a trusted foreground root console, add `--rc0-console-admin` to
  `--provision-rc0-state` or `--resume-rc0-state`. Keep the same installation
  ID, HTTPS origin and grants on FD 3, 4 and 5. The prompts read the
  administrator name and the password twice from the controlling terminal
  with echo disabled. Invalid input or a mismatch stops the command before
  publishing state. An ordinary interruption restores the terminal settings.
  Scripted provisioning continues to accept the bounded JSON input on stdin.
  The console option uses the existing provisioning transaction and the
  platform's independent admission of the state medium and console.
- The local Linux root command `--review-rc0-state` checks the same private
  parent on FD 3 and refuses a busy provisioning lock. Its JSON describes the
  fixed published and staged directory names. A staged layout reports missing
  initial roles. Unexpected entries, unsafe metadata or simultaneous staged
  and published state require review. The inspector reads only directory names
  and object metadata. Confirm the original policy, TLS bundle and administrator
  independently when resuming. Keep the report with the recovery record.
- After stopping management, a trusted local root operator can run
  `phantowd-api --review-rc0-administrator 3<"$RC0_STATE_ROOT"` with the
  admitted, published `rc0-state` directory on FD 3. Use the same state
  root that would be supplied to offline TLS review. Both the state root and
  the private credential store must be available under their existing locks.
  The console reports `current-record` and its revision when the credential
  document validates. It distinguishes `missing-directory`, `empty-directory`,
  `pending-evidence`, `invalid-record` and `unrecognized-entries` for recovery
  review. Busy, unsafe or changed evidence causes a nonzero exit. The report
  contains only status and a validated revision. The original files stay in
  place. Reset and enrollment require their own authorization. The current
  ARMv5 management rehearsal enables the check with
  `PHANTOWD_RC0_ADMIN_REVIEW_FIXTURE=1`.
- If the stopped state reports `pending-evidence` after a password change,
  a trusted local root operator can preserve the unpublished file before
  republishing the boot grant. Confirm the current revision independently
  from the previously validated record, then use the admitted state root.

  ```sh
  phantowd-api --retain-rc0-administrator-stage \
    --expected-administrator-revision "$CONFIRMED_ADMIN_REVISION" 3<"$RC0_STATE_ROOT"
  ```

  The command keeps the original private inode as `.accounts.retained`
  under the protected state root and syncs both directories. It validates
  the confirmed current revision and leaves the published verifier in
  place. A repeat can confirm and sync the retained object. A second pending
  stage beside occupied retention, unsafe metadata, a different revision or
  a busy lock requires review. Keep the retained file private. Recheck
  `--review-rc0-administrator` and use the normal boot publication and HTTPS
  login checks. The `admin-stage-recovery` QEMU mode rehearses this sequence
  with disposable ext4 state. Both grant publication commands require a
  valid administrator record and refuse pending evidence. A previously
  published grant also requires a fresh check when the supervisor starts.
- After an interrupted first provisioning, `--resume-rc0-state` accepts the
  same descriptor layout, installation ID, origin and private administrator
  input. Supply the original independently approved policy and TLS bundle.
  The command holds the state locks, checks that all three initial roles are
  complete and verifies the administrator against the stored revision-1
  verifier. It syncs the original roles before publishing the original
  directory. A matching pristine final directory can be confirmed after a
  lost reply. Missing roles, additional entries, changed inputs and existing
  work in both directories require offline review. The boot grant remains a
  separate operation.
- To preserve a structurally incomplete first attempt, run
  `--retain-incomplete-rc0-state` with the same private parent on FD 3 and
  management stopped. Recognized temporary policy, TLS and administrator
  files remain inside the original directory. The command syncs the objects
  and renames the entire directory on the same filesystem to the next of
  `.rc0-state.retained`, `.rc0-state.retained-2` and `.rc0-state.retained-3`.
  With no published or active stage, repeating the command confirms and syncs
  the last retained attempt. Complete staging, unknown objects, a gap in
  the retained sequence, published state or a full roster require review
  before moving an active stage. Fresh provisioning can proceed beside the
  intact retained copies using the original independently verified inputs.
  The read-only review reports the retained attempt count.
- A trusted Linux root launcher can use `--publish-rc0-state` with the same
  admitted parent on FD 3 and a private read-only copy of the independently
  confirmed policy on FD 4. Supply `--nas-installation-id`,
  `--expected-tls-certificate`, `PHANTOWD_LISTEN_ADDR` and
  `PHANTOWD_PUBLIC_ORIGIN`. The expected fingerprint is the SHA-256 of the
  confirmed DER leaf. The command opens the fixed `rc0-state` child without
  following links or crossing mounts, checks the retained policy Owner, the
  initialized credential store and the matching TLS identity, then publishes
  the boot grant for the init hook. Provisioning stages and stale policy
  confirmation require review.
  When the launch includes registered storage, supply the independently approved
  bytes on FD 5 and their SHA-256 with `--expected-rc0-storage`. The target
  directories must be unbound before publication. The launcher selects and
  admits the physical parent separately.
- The ordinary Linux binary has an explicit `--supervise-rc0` management mode.
  A trusted root launcher supplies the installation ID as `--nas-installation-id`,
  an open private root-owned local ext directory on FD 3, and a separate
  root-owned read-only file with the exact confirmed NAS policy bytes on FD 4.
  Use a distinct file from the current policy. The launcher also supplies
  `PHANTOWD_LISTEN_ADDR` and `PHANTOWD_PUBLIC_ORIGIN` with an HTTPS origin.
  The state root contains `accounts/`, `nas-policy/` and `management-tls.pem`.
  The supervisor opens these roles beneath one locked root, admits the NAS
  Owner, and starts one `phantowd` child with the retained account and TLS
  descriptors. The policy stream accepts only the original live child. Stop
  via the supervisor; it reaps the child before releasing policy authority.
  Unexpected child or channel loss ends the lifetime and requires review.
  A later start requires a fresh independent policy confirmation if policy
  changed. The mode relies on the launcher for state-medium admission and
  first-use authorization. Management reads and desired configuration are available while SMB,
  NFS and iSCSI activation remains outside this supervisor's authority.
- After a confirmed save, retain the authenticated NAS policy backup from
  `GET /api/v1/nas-services/backup` and record its SHA-256 and approved
  revision separately. To recover the exact saved policy from that approved
  backup, use the Linux API binary on the host. Open the private backup
  read-only on FD 3 and write the result to a new private file.

  ```sh
  (umask 077
   set -C
   phantowd-api --extract-nas-backup-policy "$APPROVED_REVISION" \
     --expected-nas-backup-sha256 "$APPROVED_BACKUP_SHA256" \
     3< "$APPROVED_BACKUP" > "$EXTRACTED_POLICY")
  ```

  Use the output only after exit status zero. The command checks the backup
  digest, revision and canonical bytes before emitting the exact policy
  without a trailing newline. Revision one requires the original provisioned
  policy. For a save interrupted before confirmation, use the separately
  approved candidate from the save attempt. State and boot admission still
  verify the extracted bytes against the original published policy.
- To review a stopped NAS policy publication, withdraw the boot grant and
  run `--review-rc0-nas-publication --nas-installation-id ID` as root using
  the admitted state directory on FD 3. The report gives the observed policy
  revision when readable, the publication state, and the presence of the base
  and pending roles. It omits policy bytes, installation IDs and operation IDs.
  A surviving stage remains in review and the command preserves it for offline
  recovery. `unconfirmed-publication` identifies the already published case
  where the recovery below may be used with separate approval.
- If an interrupted NAS policy save already replaced `nas-services.json`
  and left its base and intent but no receipt, a trusted root operator can run
  `--confirm-rc0-nas-publication --nas-installation-id ID` with management
  stopped and the boot grant withdrawn. Supply the original admitted state
  directory on FD 3 and a separate read-only copy of the exact approved
  policy on FD 4. Use the approved candidate kept from the save attempt.
  Recovery checks the original base, intent and current file together,
  synchronizes the evidence, and creates only the local receipt. A pending
  file, stale approval or conflicting receipt stays in review. Publish a
  new boot grant separately to resume ordinary startup.
  If the remaining stage contains an interrupted receipt write, first run
  `--retain-rc0-nas-receipt-stage --nas-installation-id ID` with the same
  stopped state on FD 3 and the independently approved current policy on
  FD 4. The command checks the published policy against the base and intent,
  then preserves the stage only if its bytes are an exact prefix of the
  expected receipt. The retained file is named
  `.nas-policy-retained-receipt-stage-REVISION` in the state root. Rerun
  `--confirm-rc0-nas-publication` with the same proof to publish the receipt.
  If another confirmation is interrupted at that revision, retain its stage
  under the same name with an additional numbered suffix from `-2` through
  `-32`. Earlier stages stay in place. A gap, mismatched stage or exhausted
  list of retention names requires console review.
- If a save stopped before replacing `nas-services.json`, the stopped root
  console can run `--retain-rc0-nas-stage --nas-installation-id ID` after
  withdrawing the boot grant. Supply the original admitted state directory
  on FD 3 and a separate read-only copy of the exact approved previous policy
  on FD 4. The approved copy must match both the current policy and the new
  transaction's complete base. The command accepts a new intent naming that
  base, or an interruption before the new intent was published. In the latter
  case there may be no recorded operation, or the previous matching intent and
  receipt may remain. The command verifies that pair against the approved policy.
  If the new intent is already recorded and the previous receipt remains, the
  console review reports `unconfirmed-base-with-previous-receipt`. Recovery
  requires both records to name the approved policy at their shared revision,
  with distinct operation IDs and the pending filename absent from the journal.
  It keeps the current policy and moves the journal evidence and any pending
  file to `.nas-policy-retained-*` roles in the state root, suffixed with the
  current revision. If another save is interrupted at the same revision, use
  `--nas-unpublished-retention-attempt=2` to retain a separate set with the
  additional suffix `-2`. Subsequent sets use consecutive attempts through
  32, with the approved base verified in each earlier set. Record the attempt
  and reuse it with the same approval to finish an interrupted move. An
  absent or inconsistent base, a gap in attempts or conflicting roles
  requires review.
  Publish a new boot grant for the verified previous policy to restart.
- If a save stopped during its first write, before the new transaction's
  base was published, use `--retain-rc0-nas-base-stage --nas-installation-id ID`
  with the same stopped state and independently approved current policy on
  FD 3 and FD 4. The command accepts the original two roles from provisioning
  or a previously completed transaction with a matching receipt. It preserves
  a pending file that is an exact prefix of the current policy under
  `.nas-policy-retained-base-stage-REVISION` in the state root. Further
  interrupted first writes at the same revision add `-2` through `-32` to
  that name and preserve all earlier files. With no pending stage, rerunning
  the command synchronizes the last retained file again. A gap, mismatched
  evidence or another interruption after all 32 names are occupied requires
  console review. The current policy and its complete receipt stay available
  for the next boot and save.
- An early Linux launcher can use `--supervise-rc0-boot` to hand off the
  same admitted state directory on FD 3, a private read-only boot record
  on FD 4 and the independent confirmed policy bytes on FD 5. FD 4 must
  reside on tmpfs and hold one JSON object of at most 4096 bytes. The required
  keys are `format` (`phantowd-rc0-boot-v1`), `installation_id`,
  `listen_address`, `origin` (HTTPS), `state_mount_id` (the current kernel's
  `STATX_MNT_ID_UNIQUE` for the admitted descriptor), `state_root_inode`,
  `policy_sha256` (exact FD 5 bytes) and `tls_leaf_sha256` (the expected
  certificate's DER leaf). Both hashes use 64 lowercase hexadecimal digits.
  The launcher supplies the boot-local mount identity and independently
  confirmed digests. The supervisor checks the retained ext state directory,
  the policy bytes and the TLS identity before starting the child. Listener
  settings come from the record.
- A launcher with an independently qualified IPv4 link may supply
  `network_trial_slot` and `network_trial_mac` together with an explicitly
  configured wildcard IPv4 listener. The slot is `lan-1` or `lan-2` and the
  MAC is a canonical unicast Ethernet address. The launcher must keep the
  original IPv4 address available and retain exclusive control and LAN
  allocation of any confirmed alias. Before starting the child, the
  supervisor opens the private `network-ipv4-trial` directory in the admitted
  state root and resolves the MAC to a unique live interface index. The
  network owner replays only the confirmed alias recorded with that MAC.
  On an ambiguous link or journal, the supervisor reports that review is
  required and continues management listener startup. With the trial owner
  admitted, the child can forward authenticated confirmation through its
  existing private channel to the supervisor. The child obtains the
  destination from the accepted TLS connection and forwards the policy
  digest. The supervisor retains the journal and applies the decision.
  A launcher can also include `network_trial_proposal_sha256`, the lowercase
  SHA-256 of a root-owned mode-0400 or mode-0600
  `network-ipv4-proposal.json` file in the admitted state root. This grant
  contains `format` set to `phantowd-ipv4-trial-proposal-v1`, complete
  `previous` and `candidate` network policies, and `window_seconds` from
  15 through 300. The candidate must be the next revision and add one IPv4
  address on the original subnet. It keeps the original address and all
  other settings. The launcher retains independent LAN allocation authority.
  An administrator can review the offer with `GET /api/v1/network/trial` and
  start it using the IPv4 address trial panel. A first offer requires the
  original address on its approved port and the candidate address absent
  from the local address table. The status check returns 503
  `network_trial_reconciliation_required` if it cannot verify that state,
  or if the same check fails after the previous policy was restored.
  The start request requires
  the digest, an authenticated HTTPS session and a CSRF token, and must reach
  the original address. Confirm through the same trusted HTTPS management
  name on a connection to the candidate address. The dedicated journal
  records one trial for each admitted proposal. Across a restart the proposal
  must match the journal's previous and candidate policies, duration and port
  before recovery can reconcile the trial. The network owner probes
  the proposed address before creating the alias or starting its trial
  clock, and again before restoring an absent confirmed alias. The probe
  uses the platform's Linux packet socket on the selected Ethernet link.
  The panel reports a detected conflict while the original address remains
  selected.
  At expiry or on a later boot, recovery records the previous policy only
  after observing the original address on its approved port and confirming
  that the trial address is absent. The status request makes the same check
  without writing the journal. If the previous address cannot be verified,
  the trial remains available for review and management can still start.
  If startup cannot reconcile an admitted trial, authenticated GET returns
  503 `network_trial_reconciliation_required`. The supervisor preserves the
  journal and refuses trial start and confirmation until a later successful
  startup reconciliation. Login and NAS policy readback remain available at
  the original address.
  To recover an interrupted journal publication, stop RC0, withdraw the boot
  grant, and run `--recover-rc0-network-publication=review` with the admitted
  state root on FD 3. It reports the current revision and whether a stage
  or transaction marker exists. Supply an independent private read-only
  copy of the exact approved current trial record on FD 4 for the following
  actions. With `retain`, the console preserves an unpublished stage under a
  revision-specific name in the state root. When a named confirmation still
  has an active marker, `retain` keeps that marker in the journal. Otherwise
  it preserves the marker beside the stage. With `confirm`, a named
  confirmation under an active marker recovers the original IPv4 policy
  before clearing the marker. Other approved current records are synced
  in place. A stage blocks `confirm`. A missing current record or
  conflicting evidence requires review. Both actions leave the live addresses
  alone. Publish a new boot grant with the same approved network binding
  and start RC0 normally to reconcile the address selected by that record.
  The `confirmed` phase from GET requires the durable journal decision and
  observation of the permanent alias on the approved port.
  If the live address change cannot be verified after writing that decision,
  the confirmation request returns 503 `network_trial_reconciliation_required`.
  The panel keeps the original and candidate addresses visible and directs
  the administrator to reconnect using the original address. Check that the
  candidate address is reachable before relying on it.
- The RC0 BusyBox init hook `/etc/init.d/S51phantowd-management` starts and
  stops the same supervisor. Before starting, a trusted platform launcher
  stages `/run/phantowd-boot` as a root-owned mode-0700 directory. Its fixed
  roles are `state` (the already admitted ext directory mounted there),
  `boot.json` (the record above) and `policy.json` (the confirmed bytes).
  The two files are root-owned, single-link and mode 0400 or 0600. Use the
  mount ID observed at the prepared `state` role in the current boot.
  With the grant directory absent, init reports that management is waiting.
  An incomplete or inconsistent handoff requires review. Start returns
  after the original API child binds its HTTPS address and the supervisor
  admits that child to its policy channel and starts any approved storage
  services. The readiness acknowledgement is bounded to 20 seconds for
  management with optional NFS, and 60 seconds for management with one SMB
  or iSCSI service. The supervisor starts the admitted owners in sequence.
  When they share a boot, the launcher allows 80 seconds for NFS with
  either SMB or iSCSI, 100 for SMB plus iSCSI, or 120 for all three. Physical
  EX4 boot timing requires its own measurements.
  Stop waits for verified supervisor teardown through a private control
  socket. An admitted supervisor that exits without a verified stop leaves
  its protected control directory in `/run`. Init refuses stop and restart,
  and the publisher refuses to withdraw the grant for the rest of that boot.
  If the control directory disappears while the runtime directory remains,
  init reports review and refuses stop, start and grant publication or
  withdrawal. The state commands can still inspect the admitted mount.
  Run `/etc/init.d/S51phantowd-management status` as root to inspect boot
  progress from the console. It prints one line and exits zero after a
  successful observation:

  | Output | Observed boot state |
  | --- | --- |
  | `state=waiting-for-grant` | No published or staged boot handoff is visible. |
  | `state=stopped` | The supervisor control directory is absent and the published grant, policy confirmation and stopped-state checks pass. |
  | `state=ready` | The published grant and policy confirmation match, and a ready root supervisor replies over its private Unix socket. |
  | `state=review-required` | The grant, persistent state or supervisor control needs review. |

  When review is required, the console writes one of these fixed diagnostics
  to stderr. Scripts reading just stdout still receive one state line.

  | Review reason | Observation |
  | --- | --- |
  | `boot-staging-unconfirmed` | The init hook could not confirm that boot staging was absent. |
  | `boot-withdrawal-unconfirmed` | A boot grant withdrawal or removal of its detached runtime files needs review. |
  | `boot-grant-unconfirmed` | The init hook could not open the published grant, or the control directory remained after the grant disappeared. |
  | `policy-confirmation-unavailable` | The policy bytes could not be matched to the digest in the boot record. |
  | `control-directory-unconfirmed` | The control directory is unverified, or it is absent while the management runtime directory remains. |
  | `supervisor-unconfirmed` | The expected root supervisor did not acknowledge readiness over its private socket. |
  | `startup-<stage>` | A failed startup retained its control directory and recorded a known stage. For example, `startup-nfs-recovery` means the recovery notification did not complete. |
  | `state-root-unconfirmed` | The stopped grant's persistent state could not be opened and locked for review. |
  | `administrator-state-unconfirmed` | A stopped grant could not confirm a valid administrator record without pending evidence. Review the admitted state before starting management. |
  | `nas-policy-state-unconfirmed` | The stopped grant could not read or validate the current NAS policy on its admitted state volume. |
  | `nas-policy-publication-unconfirmed` | The stopped NAS policy has a retained stage or incomplete publication. Use the existing offline NAS publication review. |
  | `nas-policy-confirmation-unavailable` | The locally published NAS policy differs from the policy approved in the stopped boot grant. |
  | `tls-identity-unconfirmed` | The stopped grant could not confirm the published TLS identity against its recorded certificate fingerprint, or a TLS provisioning stage remains. |
  | `iscsi-credentials-staging-unconfirmed` | The stopped grant could not confirm that initial CHAP credential staging was absent. |
  | `iscsi-credentials-rotation-unconfirmed` | A replacement or journal from a CHAP rotation remains in the stopped vault. |
  | `iscsi-credentials-unconfirmed` | The published CHAP vault is unreadable, incomplete or invalid. |
  | `samba-state-unconfirmed` | The stopped grant found unfinished Samba state provisioning or could not confirm the layout of its published state. |
  | `network-trial-state-unconfirmed` | The grant enables an IPv4 trial, and its stopped journal directory is missing or could not be verified. An existing, verified empty journal is ready for first use. |
  | `network-trial-publication-unconfirmed` | The stopped IPv4 trial journal still has a staged record or publication intent. Use the existing offline journal review before reconciling publication. |
  | `network-trial-proposal-unconfirmed` | The stopped grant names an IPv4 trial proposal that could not be verified against its approved digest and port slot. Check the original proposal and its approval before starting management. |
  | `storage-registry-unconfirmed` | A stopped grant could not confirm the registry revision, volume IDs, and filesystem UUIDs against its approval. |
  | `storage-target-unconfirmed` | A service mount target is unavailable or still mounted while the supervisor is stopped. |
  | `storage-source-unconfirmed` | A source mount is unavailable or its mount identity or access mode differs from the stopped grant. |

  A locked or unsafe lifecycle namespace causes a nonzero exit. Status
  leaves the handoff and running services intact. The stopped-state check
  reviews CHAP publication without syncing the vault or printing credential
  values. Withdraw the stopped grant before using
  `--review-rc0-iscsi-rotation` to distinguish a staged replacement from a
  remaining publication intent. The storage review observes existing mounts.
  At startup the supervisor still checks backing disks and arrays before
  attaching a service mount. Readiness is the
  supervisor's startup acknowledgement. Use the authenticated dashboard
  for current service and storage health.
  The startup stage is recorded in the volatile control directory. It
  identifies where startup failed and leaves the existing recovery
  requirements in force. If the record is unavailable or invalid, status
  reports `supervisor-unconfirmed`.
  Start checks the policy digest before spawning the supervisor. The
  supervisor checks it again before using the grant.
  Run `/etc/init.d/S51phantowd-management state-media` from the root console
  to check the published management volume even when HTTPS is unavailable.
  The command matches the mount ID and directory inode recorded in the
  current boot grant and prints one `state_media=` label. The labels are
  `space_available`, `no_available_blocks`, `no_free_inodes`, `read_only`
  and `unavailable`. The observation requires the protected boot record, a
  matching ext state mount and no unfinished boot staging. It reads allocation
  counts from that mount and leaves its contents intact. Query `status` for
  the startup state.
  Run `/etc/init.d/S51phantowd-management cooling-status` from the root console
  for cooling and SoC diagnostics before the state mount or HTTPS is available.
  The report shows `cooling=qemu-research` for the exact Versatile PB profile
  or `cooling=unverified` elsewhere. It rereads kernel evidence on each call.
  Only an observed EX4 SoC value includes the millidegree field. See the
  [cooling qualification](../../board/wd/ex4/THERMAL-QUALIFICATION.md#rc0-console-observation)
  for the evidence required to qualify the board and fan.
  Run `/etc/init.d/S51phantowd-management update-trial` to review the update
  journal on that volume from the root console, including while management
  is stopped. The report compares the recorded boot with the running kernel
  and preserves interrupted publication evidence. Both console observations
  can use the confirmed state mount when the boot policy or storage approval
  file is unavailable. Pass the independently verified candidate and fallback
  digests after `update-trial`, in that order, to check their roles. A report
  requests review if the supplied pair cannot be matched to a stable record.
  [Update trial review](internal/updatetrial/README.md#inspect-evidence-before-recovery)

  <a id="rc0-fallback-stage-retention"></a>

  For a fallback confirmation interrupted before publication, the stopped
  RC0 console can retain the interrupted stage. Supply the original admitted
  state directory on FD 3 and the independently retained fallback approval on
  FD 4 after the maintenance stop has withdrawn the boot grant. Use the SHA-256
  recorded when the approval was retained for the verified image pair.

  ```sh
  /etc/init.d/S51phantowd-management retain-update-trial-stage "$APPROVAL_SHA256" \
      3<"$STATE_DIRECTORY" 4<"$FALLBACK_APPROVAL"
  ```

  The command keeps the candidate review at its original revision and moves
  the stage and any intent to attempt-specific names in the private state
  root. Repeat with the same approval to verify or complete retention.
  When the interrupted confirmation already replaced the current name and
  still has an active intent, restore the original review with the same
  independent approval.

  ```sh
  /etc/init.d/S51phantowd-management restore-update-trial-review "$APPROVAL_SHA256" \
      3<"$STATE_DIRECTORY" 4<"$FALLBACK_APPROVAL"
  ```

  This command refuses to revert a completed fallback confirmation. It can
  preserve up to four interrupted restoration stages beside the journal.
  After restoration a new fallback confirmation requires fresh health.
  The physical EX4 launcher that admits and mounts the medium needs separate
  qualification.
- A trusted root launcher can publish those roles using
  `--rc0-boot-service=publish` with the same three descriptors. In this mode
  the boot record describes the original admitted directory on FD 3. The
  publisher checks that identity, the independently supplied policy and the
  expected certificate. It clones only that directory mount into the private
  tmpfs staging area with `nosuid,nodev,noexec`, records the clone's mount ID
  and atomically publishes the directory. The policy Owner still checks
  complete state admission when management starts.
  If publication stops after completing the stage, repeat the same publish
  command with the independently confirmed inputs. RC0 verifies the held clone
  against the original state mount and compares every staged role before
  publishing that same directory. If expected runtime roles are absent, use
  `--rc0-boot-service=resume-publication` with the same independently
  confirmed descriptors. This action requires the original verified state
  clone in the retained publication directory. It checks every existing
  role before creating missing files, then publishes that directory.
  Partial files, different bytes, unexpected entries and a missing clone
  require review. Legacy staging may represent an interrupted withdrawal
  and also requires review.
  After verified stop, `--rc0-boot-service=withdraw` detaches the identified
  clone and removes the fixed runtime roles. The platform keeps its original
  mount. Publication and withdrawal each retain their own review state and
  inhibit a new start. After confirming that management and its service mounts
  are stopped, run `withdraw` again to continue an interrupted withdrawal.
  It rechecks an attached clone against the boot record before detaching it.
  After detachment it clears only verified runtime roles. Ambiguous publication
  staging, competing grants and unexpected retirement entries require review.
  A new boot clears the volatile publication.
- The boot record can also carry `storage_sha256` for a separate root-private
  tmpfs document on FD 6. Publication stores these exact bytes as
  `storage.json` in the runtime grant. Its format is
  `phantowd-rc0-storage-v1`, with a confirmed `registry_revision` and a
  `volumes` array. Each volume records its ID, filesystem UUID, current
  mount ID, root inode, device numbers, read-only flag and independently
  approved disk and MD identities. The platform prepares the original
  mounts under `/run/phantowd-data-sources/<id>` and empty targets under
  `/srv/phantowd/volumes/<id>`. Publication holds the complete registry
  while checking the approval's revision and every ID/UUID pair. Startup
  then reconciles the registry against the actual mounted sources and binds
  only its approved roster. It releases those binds
  before confirming stop, and withdrawal refuses a target that remains
  mounted.
  Stop RC0 and withdraw its boot grant before reviewing an interrupted
  registration. Run `--review-rc0-volume-registry` with the admitted RC0
  state root on FD 3. The read-only JSON report gives the observed current
  revision and whether a stage or intent is present. `stage-present` means
  the private pending file remains. `intent-present` means an intent remains
  without a pending file. The report keeps the stage opaque and excludes
  volume identifiers. Use independent evidence to establish whether a
  registration reached publication and which revision was approved.
  If a registration already replaced `volumes.json` and left its intent
  marker, run
  `--confirm-rc0-volume-publication` with the admitted RC0 state root on FD 3
  and a distinct read-only file of the approved canonical registry JSON
  on FD 4. Confirmation syncs the original registry file before retiring the
  marker. If the registration instead left `.volumes.pending`, use
  `--retain-rc0-volume-stage` with the same FD 3 and a distinct, approved
  copy of the current committed registry on FD 4. This preserves the staged
  inode and any accompanying intent in the state root as
  `.volume-registry-retained-REVISION` and
  `.volume-registry-retained-intent-REVISION`. It keeps the committed
  registry unchanged. Repeating the operation can complete synchronization
  after an interrupted move. Existing retained evidence blocks an attempt
  to move a new stage over it. Publish a new storage approval using the
  complete confirmed registry to resume normal startup.
  When independent approval includes both the current registry and the
  intended successor, `--resume-rc0-volume-stage` accepts the stopped RC0
  state root on FD 3 and two distinct approved canonical files, the base
  on FD 4 and its immediate successor on FD 5. The command requires an
  existing publication intent and the exact staged successor. It preserves
  the staged inode and keeps the intent active after publication. If the
  same intent is still active, a repeat can verify the exact published
  successor. Confirm the published registry separately before creating
  the new boot grant.
- The same digest-bound storage document can include an `nfs` object with
  `address` (one unicast IPv4 address) and `ingress_index` (the current
  interface index). The trusted platform configures that interface and mounts
  the stopped NFSD filesystem at `/proc/fs/nfsd` before normal init startup.
  The supervisor verifies the actual interface, admits a nonempty confirmed
  NFSv3 policy and starts it with the image's helpers and packet filter after
  authenticating the management child. The default profile leaves NFS dormant.
  Keep the source mounts in place while NFS owns them. After ensuring all
  clients have flushed their writes and unmounted, root can run
  `/etc/init.d/S51phantowd-management stop-nfs-drained`. The running supervisor
  checks the other active services before teardown. A pending drain keeps
  HTTPS and the admitted storage available. After the remaining clients
  disconnect, retry the same action and wait for confirmation before
  withdrawing the boot grant. An active NFS export requires that confirmation.
  An interrupted active lifetime retains the boot grant for review.
  To stop for local maintenance and withdraw the boot grant in one action,
  run `/etc/init.d/S51phantowd-management maintenance-stop`. If NFS is
  active, first confirm clients have flushed their writes and unmounted,
  then use `maintenance-stop-nfs-drained`. The console holds the boot
  lifecycle lock through both the stop and withdrawal. A pending drain
  leaves management available and retains the grant. If withdrawal needs
  review after a confirmed stop, retry the same command after resolving
  the reported condition. Once withdrawal completes, startup requires
  a newly published grant. The platform remains responsible for source
  mounts and power control.
- With RC0 stopped, a trusted root installer can run
  --provision-rc0-samba-state with the admitted state directory on FD 3.
  It publishes the root-private samba-state directory and the private
  and state roles used for persistent Samba databases. If initial
  provisioning was interrupted, withdraw the boot grant and run
  `--resume-rc0-samba-state` with that same admitted directory on FD 3.
  The command completes an existing private stage with empty known roles
  and publishes the original directory. A repeat can confirm and sync the
  same published directory while both roles are empty. Existing data,
  unfamiliar entries, unsafe bindings or a second retained stage require review.
  Run `--review-rc0-samba-state` with the boot grant withdrawn and the same
  state directory on FD 3 to inspect first. Its JSON distinguishes
  `unprovisioned`, `staged-empty`, `published-empty`, `published-data` and
  `review-required`. The output describes the observed layouts and lists
  missing fixed roles in the stage. Database filenames and contents stay private.
  When the admitted ext4 mount is read-only, the report includes
  `"state_read_only": true`. Provisioning and resumption still require writable
  state.
  A `published-data` result tells the operator to preserve the existing roles
  and use the credential or service recovery appropriate to the situation.
  RC0 holds the committed directory and its two roles until shutdown.
  RC0 carries a separate code-only Samba root and its build-generated
  manifest. On a kernel read-only image, the root-only verifier
  --verify-rc0-samba-code checks the complete roster through its image
  directory descriptors. The boot test also runs the packaged smbd version
  command from that isolated root.
  With RC0 stopped, a trusted root launcher can configure a previously
  confirmed Unix identity using `--configure-rc0-samba-account` and
  `--rc0-samba-identity-id` for its exact registry ID. Pass the admitted
  state directory on FD 3 for each operation. Use `create-disabled` to
  create the disabled passdb record, `set-password` to assign its initial
  password from private stdin, and `enable` to enable the credential and
  its desired identity. Provide a UTF-8 password of 12 to 256 bytes without
  control characters. The input may end with one newline. The command
  checks the stable journal before preparing Samba and refuses an initial
  password or enable request that is out of sequence. An active supervisor
  holds the state lock and prevents offline configuration.
  To rotate an enrolled account, drain and stop management and withdraw the
  boot grant. With the same FD 3 and identity ID, use `review-rotation` to
  read the confirmed journal phase and revision. Use `disable-for-rotation`,
  `replace-password` with private stdin, and `reenable` as separate commands.
  For each change, obtain the current revision again and pass it with
  `--expected-samba-revision`. A stable journal can refuse a stale request
  or a password replacement in the wrong phase before preparing Samba.
  Requests eligible to proceed still require the full identity and
  credential database checks. The rotation preserves the Unix identity,
  desired account and shares. If maintenance ends after disable, a separate
  `reenable` can restore the retained credential. A confirmed replacement
  stays disabled until explicit re-enable. If management starts normally
  between these steps, RC0 checks the original Unix identity and requires the
  settled journal and retained Samba database to agree that the account is
  disabled. The original share definitions remain in use and that account
  cannot authenticate. To continue rotation, stop management and withdraw
  the grant again. When an interrupted journal
  requires review, keep the state. Use `review-accounts` with the same FD 3
  to list registry IDs, desired states and readable Samba journal summaries.
  Omit the identity ID and expected revision. A `null` journal means the
  account is retired or its journal evidence could not be verified. For a
  known ID, use `review-journal` with the same FD 3. The stopped console
  reports the observed phase,
  revision and whether a stage exists. It checks the registry and Unix
  journal bindings and leaves the interrupted bytes in place. The result
  describes the journal only. Resolve the operation before publishing a
  new boot grant. Publish the grant and start normally once rotation is
  complete.
- With RC0 stopped, a trusted root launcher can initialize the CHAP
  credential role using `--provision-rc0-iscsi-credentials` and
  `--nas-installation-id`. Pass the admitted state directory on FD 3 and an
  independent read-only copy of the exact confirmed NAS policy on FD 4.
  Supply a private JSON document on stdin with format
  `phantowd-chap-credentials`, schema version and revision both 1, and an
  `entries` array containing `ref` and `secret` for each CHAP reference.
  Supply distinct randomly generated printable ASCII secrets of 16 to 128
  bytes. The provisioner checks coverage for all targets and directions.
  It publishes the root-private `iscsi-credentials` role after syncing its
  contents. An active supervisor holds the state lock and prevents
  provisioning. An interrupted stage or repeat publication requires review.
  To finish a complete interrupted first publication, withdraw the boot grant
  and run `--resume-rc0-iscsi-provisioning`. Use the same state and policy
  descriptors and provide the independently approved revision-1 credential
  document on private stdin. The command matches the staged current file to
  the approved document, syncs it and publishes the original private directory.
  A repeat can confirm the same published revision after an uncertain reply.
  An incomplete stage, a pending file or an outstanding intent in the already
  published vault requires review.
- For offline CHAP rotation, drain and stop the target and withdraw the
  boot grant. Run `--rotate-rc0-iscsi-credentials` with
  `--nas-installation-id` and `--expected-iscsi-credential-revision` set to
  the independently confirmed current vault revision. Use the same state
  and policy descriptors and supply the complete private JSON document on
  stdin with the next revision. The reference set must match the confirmed
  policy. A repeat with the same committed values can confirm a lost reply.
  Pending credentials or publication intent stop rotation for review.
  For the next start, publish a new confirmed storage approval with the
  new `credential_revision`, then use the normal launcher. On disposable
  QEMU disks the paired initiator must receive a CHAP refusal for the
  previous value and read the earlier checkpoints on the original LUNs
  with the replacement.
  With the boot grant withdrawn, run `--review-rc0-iscsi-rotation` with
  the admitted state directory on FD 3. It reports whether the initial
  role is absent or staged, or returns the current revision when available
  with flags for a pending file and publication intent. The report omits
  credential references and values. The command leaves the vault unchanged.
  If a complete replacement is still staged with its publication intent,
  `--publish-rc0-iscsi-rotation-stage` accepts the same stopped state
  and confirmed policy on FDs 3 and 4 and the approved previous and
  replacement vaults on FDs 5 and 6. Keep these private approved files
  distinct from either vault role. Supply the confirmed current revision
  and installation ID. The command publishes the original staged file
  with its intent still active. A repeat can recheck that publication.
  Use the separate confirmation below before issuing a new boot grant.
  If the replacement already reached the current vault file and publication
  intent remains, use `--resume-rc0-iscsi-rotation` with the same stopped state,
  withdrawn grant, prior revision, policy descriptors and independently
  approved replacement input. The command confirms the current file byte
  for byte against the decoded replacement document and syncs it before
  retiring the empty intent. A pending file, a different revision or
  different values require review. Republish the storage approval for the
  recovered revision before starting the target.
- The digest-bound storage document can include an `smb` object with an
  IPv4 `address` and `ingress_index`. The platform configures the approved
  interface before init starts. The supervisor requires a nonempty confirmed
  share policy, admitted Samba state and matching enabled accounts in the
  persistent identity registry and passdb. It launches the isolated daemon
  on TCP/445 with the original configuration, database and share references.
  Leaving out the `smb` object leaves Samba dormant.
  A stop request fences new SMB connections and checks current sessions,
  share connections, open files and TCP activity while HTTPS stays available.
  After clients have disconnected, root can retry a pending stop. A complete
  idle report is required to release the service and its storage. When NFS
  is also active, each attempt requires `stop-nfs-drained` after confirming
  the NFS clients have flushed and unmounted.
  If the original Samba leader exits unexpectedly, the supervisor blocks
  all incoming SMB traffic on the original verified table and keeps HTTPS
  and the boot grant available for review. A later stop reports review.
- Account checks reload validated state. Login rechecks its snapshot after KDF
  work; issuance performs a final account check under the adapter lock.
  Missing previously configured state, corruption, unsafe storage or uncertain
  setup latches unavailability until process restart/reconciliation. Existing
  sessions then fail authorization and cannot retrieve CSRF/session metadata;
  enrollment is not reopened. Restoring a file cannot revive that process.
  There is no automated repair/reset. Already-authorized work is not cancelled.
- Sessions are random, in-memory only, expire after 30 minutes, and are capped
  at eight. Cookies are HttpOnly and SameSite=Strict; logout requires an
  anti-CSRF header. A process-wide login limiter allows five attempts per
  minute. Secure/`__Host-` cookies are used for TLS requests. Mutating auth
  requests require the configured exact Origin and matching Host/scheme.
- Global panel sign-out validates its invoking session and CSRF atomically,
  clears all sessions in this API process and changes an opaque issuance
  generation. Setup/login capture that generation before credential work:
  an overlapping old login cannot publish a new session after revocation.
  Replaying the revoked request cannot invalidate later fresh sessions. This
  does not cancel requests/jobs already authorized, change credentials, revoke
  SMB/NFS access or coordinate multiple API processes. The dashboard clears
  drafts, prevents duplicate requests and does not retry an uncertain outcome.
  The [administrator transaction store](admincredentials/README.md) now backs
  running Linux authentication. The separate password-change endpoint below
  verifies the current password and coordinates replacement/session revocation.
  The stopped root console can recover a configured administrator's password.
  Durable first-use ownership and recovery from missing or corrupt account
  state still require qualification.
- QEMU alone compiles a `qemu`-tagged self-test with a disposable password so
  the guest can test setup, duplicate-setup rejection, login, denied access,
  CSRF-checked logout, and account reload after daemon restart. The self-test
  is not compiled in normal/product builds and its credential is not a default
  account. Do not expose the loopback development service to a LAN.
- The QEMU-only runtime check also creates a temporary ECDSA certificate and
  key, starts a separate ephemeral loopback HTTPS listener using the configured
  transport, completes first-admin setup and a CSRF-protected logout over TLS,
  verifies the Secure `__Host-` cookie, and rejects a mismatched Origin. Test
  credentials and keys live only in a temporary directory and are removed;
  this does not provision production certificates or qualify LAN exposure.
- Generated images include project, Go, x/crypto and x/sys license notices
  under `/usr/share/licenses/phantowd-api/`. Build output contains a CycloneDX
  SBOM plus Buildroot's legal manifest; manual redistribution review remains
  necessary.
- `GET /` serves embedded HTML, CSS, JavaScript and ghost SVG assets with a
  restrictive Content Security Policy and no-store caching. It presents the
  first-account/login screen before showing diagnostics. The browser uses
  `textContent` for observations. The optional development manager saves desired
  configuration only; it has no device/service-activation controls. This is not
  a full NAS management UI.
- Reads fixed `/proc` diagnostics and basic `/sys/class/block` metadata inside
  the QEMU guest. Whole-disk observations require a nonzero unique kernel
  `diskseq`; the collector rereads block and partition metadata, including VPD
  identity status, and the block-node name set before returning, refusing any
  observed inconsistency. This reduces mixed observations but is not an atomic
  hotplug snapshot. `diskseq` is transient for one kernel lifetime, is not
  returned by the API and is not disk identity.
  Internal comparisons across separate in-memory inventories include a
  domain-separated SHA-256 equality digest of each valid VPD value so an
  identity change cannot hide behind an unchanged `present` status. Neither
  raw values nor these digests are serialized or treated as stable identity.
  The HTTP/API process never opens a block device. A storage request instead
  contacts a fixed local broker channel; the dedicated non-root broker obtains
  the complete internal inventory, opens eligible whole-disk nodes read-only,
  closes every descriptor, and returns only a bounded/redacted snapshot. The
  current path issues no block-data reads, shell commands, assembly, mounts,
  reboot, firmware install or update operations.
  Configuration writes are limited to account setup and the explicitly enabled
  development policy backend described above.
- The broker's fixed-path opener accepts only the collector's kernel names and
  generation tuples, safely opens beneath fixed `/dev` read-only/no-follow, and
  binds descriptors to major/minor and `diskseq` using `BLKGETDISKSEQ`. Device
  nodes must be root-owned, group-owned by `phantowd-storage-read`, and exactly
  mode `0440`; the API account is not a member of that group. The broker runs
  as a separate non-root account, requires `no_new_privs`, rejects effective,
  permitted or inheritable capabilities, and allows no supplementary group
  other than the read-only device group. It accepts no caller-supplied path,
  name, command or partial selection; the API sends no request payload or file
  descriptors. The bounded Unix-socket response authenticates peer credentials
  in both directions. This establishes only the implemented read-only
  point-in-time inventory boundary; it is not mount/import authorization. See
  the [probe contract](volumeprobe/README.md).
- The private `completeObservedBlockDeviceSet` bridge accepts only the
  collector's in-memory schema-v2 inventory and emits every whole-disk
  name/generation tuple; it accepts no caller-selected names. The internal
  `discoverTrustedStorageWith` coordinator excludes visible mounts, virtual
  nodes, MD/device-mapper stacks and removable devices, then opens the full
  candidate set read-only and rechecks sysfs, mount and swap observations.
  Active/unreadable swap state or any snapshot change makes the whole result
  unavailable and closes every opened descriptor. Ambiguous VPD identities are
  preserved as ambiguous, not promoted to unique. This is a point-in-time
  preflight: before opening any candidate, every mountinfo entry with a
  nonzero device major must map to exactly one node in the complete sysfs block
  inventory. An unmapped nonzero device number makes the assessment unavailable;
  major-zero pseudo-filesystems remain uncorrelated. This still does not prove
  global userspace or mount-namespace exclusivity. Mount attribution is limited
  to this process's namespace and the observed partition/holder/slave graph.
  Mounted Btrfs, Bcachefs and ZFS currently make discovery fail closed because
  their full multi-device backing set is not established here. Other filesystem stacks,
  stable identity, bay mapping, compatibility and mount authority also remain
  unresolved. Exact-head ARMv5 QEMU run
  [36364383677](https://github.com/PhantoNull/phantowd-ex4/actions/runs/36364383677)
  passed for PR #42's tested head `7254555`; it exercised the broker and
  hotplug-permission assertions in the disposable guest. This is not EX4 board
  or production device-rule qualification. The QEMU SysV profile starts mdev
  before the broker and API, applies mode `0440` only to whole-disk `sd[a-g]`
  nodes needed by its six-candidate fixture (plus the mounted root disk), and
  tests a synthetic `sdd` hotplug.
  The separate udev rule currently covers `sd[a-d]` provisionally; other init
  systems and EX4 device naming are not yet qualified. The broker's mount view
  is only its own namespace and does not exclude other userspace block consumers.
  Serialized snapshots are rejected because private completion markers and
  generations are not serialized.
- A further internal GPT-only observer correlates the complete parser results
  with the complete generation-bound sysfs partition set by partition number
  and exact start/size. It classifies disk-GUID and PARTUUID collisions
  independently only within the observed GPT-candidate subset; unsupported
  MBR and no-table candidates remain coverage gaps, and a singleton is not a
  global uniqueness claim. The parsed GPT partition type GUID is also retained
  privately as a future layout-policy input, not a compatibility verdict. A
  small allowlisted classifier maps known EFI/Linux GPT type GUIDs to generic
  declaration hints (`efi-system`, `linux-data`, `linux-raid-member`,
  `linux-swap`, or `linux-lvm`); unknown/vendor GUIDs remain `unknown`. These
  hints describe only the GPT declaration, not partition contents, WD role, or
  import compatibility. IDs, type GUIDs and classifications are excluded
  from JSON. Before collision classification, the internal aggregator also
  revalidates that disk GUID, PARTUUID and type GUID values are canonical,
  nonzero lowercase UUIDs, and that each generic hint matches its type GUID;
  malformed or inconsistent bindings fail closed.
  Host fixtures exercise a complete two-candidate cloned-GPT observation with
  aligned synthetic sysfs children. A separate smoke-only ARMv5 overlay tests
  the collision classifier with an in-memory clone pair, not an additional
  guest disk. Neither path adds a persistent ID, HTTP field, compatibility
  decision, mount or import path. See `ROADMAP.md` for current limits.
- `flashable` and `hardware_validated` are always false; the target is explicitly
  `qemu-armv5`. These identifiers are not automatic hardware detection.

## Contract

| Request | Result |
|---|---|
| `GET /healthz` | Process-only liveness, not disk/thermal/device health |
| `GET /api/v1/auth/status` | Public first-setup/authenticated status; does not reveal the account name |
| `POST /api/v1/auth/setup` | One-time first-admin creation; strict configured-Origin and JSON validation |
| `POST /api/v1/auth/login` | Authenticate administrator; strict Origin, bounded request, generic credential error and five-per-minute process limit |
| `GET /api/v1/auth/session` | Authenticated session metadata and CSRF token |
| `POST /api/v1/auth/logout` | Revoke session; requires configured Origin and CSRF header |
| `POST /api/v1/auth/logout-all` | Atomically revoke all panel sessions and earlier in-flight session issuance; requires one session cookie, one CSRF header, configured Origin and no input |
| `POST /api/v1/auth/password` | Verify current password, commit a different new password and revoke every panel session; requires the configured Origin, one session cookie and one CSRF header |
| `POST /api/v1/file-services/preview` | Authenticated, Origin/CSRF-protected desired SMB/NFS preview; no save, runtime validation or activation |
| `GET /api/v1/shares/configuration` | Authenticated read of the optional original share-only store; not running-service state |
| `GET /api/v1/file-services/configuration` | Authenticated combined desired policy; development backend only, uninitialized state remains explicit |
| `PUT /api/v1/file-services/configuration` | Development-only, Origin/CSRF-protected full revision commit; never activation |
| `GET /api/v1/file-services/backup` | Authenticated download of initialized desired SMB/NFS policy; private configuration, not credentials or data |
| `POST /api/v1/file-services/restore-preview` | Origin/CSRF-protected strict backup validation against an explicit expected revision; returns an unsaved replacement candidate |
| `GET /api/v1/system` | Authenticated versioned JSON with observation time, kernel, architecture/GOARM, uptime, total/available memory, effective UID, kernel clock synchronization, optional HTTPS certificate validity and EX4 SoC temperature, and development safety flags |
| `GET /api/v1/network/observation` | Authenticated manual observation of aggregate local kernel network counts |
| `GET /api/v1/storage` | Authenticated, sorted, bounded kernel block-node observations, schema v2: name, major/minor, 512-byte-sector capacity, read-only/removable flags, partition number, transient parent name/major/minor for partitions, and `serial_status` / `wwn_status` for non-partition block nodes |
| Incomplete or inconsistent storage inventory | `503 storage_unavailable`; no partial observations, raw identifiers or sysfs paths |
| `GET /api/v1/arrays` | Authenticated, bounded Linux MD observations from `/proc/mdstat` and `/sys/class/block`: level, state, degraded/active counts, sync action/progress, and transient member names; partial sources never become an empty/healthy claim |
| `GET /api/v1/mounts` | Authenticated, bounded snapshot of filesystems already mounted in this process's namespace, from `/proc/self/mountinfo`; returns mount point, filesystem type, device major/minor, and the read-only mount flag while omitting source strings and raw options |
| Wrong method on a known route | `405`, route-specific `Allow` |
| Query or body on a read route | `400` |
| Unknown route | `404` |
| Missing, oversized, malformed or inconsistent proc data | `503`, generic diagnostic error without raw data or file paths |

Only `sys/kernel/osrelease`, `uptime`, and `meminfo` beneath `/proc` are read,
with a 64 KiB limit per file. `MemAvailable` is required; no invented fallback
is returned. The live system snapshot also queries Linux with
`adjtimex` in zero mode. It reports `kernel-synchronized`,
`kernel-unsynchronized`, `leap-adjustment` or `unavailable`. Query failure
keeps the rest of the system snapshot usable. Clock-source trust and RTC
accuracy require separate evidence. [Linux clock query](https://man7.org/linux/man-pages/man2/adjtimex.2.html)

On Linux, `management_executable_sha256` reports the SHA-256 of the management
process's executable as opened through `/proc/self/exe` at startup. The API
omits the field if it cannot read the complete executable. The dashboard shows
the digest under Firmware state and clears it when a system refresh fails or
the current session is retired. The sanitized support download omits it. Compare it with the SHA-256
of `usr/bin/phantowd-api` extracted from the verified candidate or fallback
root filesystem. The comparison identifies the management executable only.
Kernel, root filesystem and boot identity still follow the
[signed rollback rehearsal](../../board/wd/ex4/HOST-REHEARSAL.md#record-a-rollback-rehearsal-with-verified-images).

On the HTTPS listener, `tls_certificate` reports the UTC start and end dates
of the loaded server leaf. Its `status` is `not-yet-valid`, `valid` or `expired`
relative to the sample's device clock. The dashboard shows the expiry alongside
the clock synchronization observation. Certificate contents, names and
fingerprints are omitted. The field is absent on the development HTTP listener.

The sanitized support download can include the loaded system snapshot's
`clock_synchronization` and `tls_certificate_status` labels. Certificate
dates stay in the dashboard and are omitted from the file. The report uses
`unavailable` for invalid observations and omits fields absent from the
snapshot. A failed refresh or retired session clears the previously loaded
observations.

`soc_temperature_millicelsius` is a kernel reading. The API includes it when
the kernel device tree identifies the EX4 with a Kirkwood 88F6282 and a bounded
sysfs census identifies one readable `kirkwood_thermal` zone. It reads type
and temperature from the same pinned zone directory. Before reporting a
value, it repeats the bounded census, rereads the board compatibility
property and rechecks the inspected zone directory identities. A change
observed by these checks makes the reading unavailable. The temperature
must be one signed decimal line with a terminating newline, as emitted by
the [pinned thermal sysfs implementation](https://raw.githubusercontent.com/gregkh/linux/v6.18.55/drivers/thermal/thermal_sysfs.c).
The live snapshot reports
`soc_temperature_status` with `observed`, `not-applicable`, `unavailable`,
`invalid-reading` or `ambiguous-zone`. The dashboard clears the numeric value
when a sensor becomes unavailable, returns invalid data or matches several
zones. The sanitized support report retains the same status and includes
millidegrees only for a valid observation. A value from an older response
without a sensor status is labeled `legacy-observation` in the report.
The temperature disappears from the dashboard and the report when the system snapshot fails.
Calibration, fan control and thermal protection require the dedicated
hardware campaign. [EX4 hardware qualification](../../board/wd/ex4/HARDWARE-QUALIFICATION.md#physical-capability-matrix)

The storage endpoint reads bounded attributes for at most 32 names
enumerated under `/sys/class/block`, and reads relation directories only under
their validated canonical `/sys/devices` targets. For non-partition block nodes
it also reads the kernel's read-only VPD page 0x80/0x83 sysfs files, bounded to
4096 bytes each. It returns only `serial_status` and `wwn_status` (`unavailable`,
`present`, `invalid`, `ambiguous`, or `unreadable`); raw serial/WWN values are
never returned. Duplicate valid serials or NAA WWNs among the non-partition
block nodes visible in this snapshot are marked `ambiguous` on every matching
entry. The sysfs category does not prove one-to-one physical-disk topology and
does not resolve aliases or multipath paths. These states validate only observed
SCSI VPD metadata and do not establish a durable PhantoWD
identity. Kernel names and major/minor numbers remain transient observations.
It re-reads fixed metadata, including parsed whole-disk VPD identity, before
publication and checks the node-name set last. Any required-attribute read or
parse error, or observed inconsistency, rejects the entire snapshot; the
collector returns no partial observation and the HTTP route reports only
generic `503 storage_unavailable`. An unavailable/unreadable VPD page remains
an explicit identity status, not a unique-identity claim.
Each `/sys/class/block` link target is bounded, validated as a relative path
inside `/devices/`, and re-read as part of the consistency check. Every
enumerated partition must resolve to exactly one enumerated whole-disk parent.
Schema v2 exposes that transient relation as `parent_name`, `parent_major`, and
`parent_minor` on partition entries only. These are current kernel names and
device numbers, not stable identity; the parent's disk sequence is validated
internally but not returned. No absolute sysfs path is exposed. Missing,
ambiguous or changed parent topology rejects the complete snapshot. The
collector also reads bounded sysfs `holders` links for each block node and
`slaves` links for each whole block node, resolves both against the complete
inventory and requires reciprocal relationships. That transient graph is
re-read before publication and remains omitted from schema v2; missing,
unobserved, non-reciprocal or changed links reject the complete snapshot. The
mount-assessment fixture follows partition parents and transitive slave
relationships so a visible MD/device-mapper mount can be
associated with its backing disk. Generated host tests cover a synthetic
disk-to-partition-to-MD-to-device-mapper chain and a multi-member MD mount.
The QEMU-only fixture creates a real RAID1 from two generated virtual disks,
formats it with a synthetic ext2 UUID, mounts it read-only, verifies both
backing disks are attributed (and an unrelated disk is not), then ordinarily
unmounts and stops the array. Only the QEMU profile includes MD RAID1, mdadm
and e2fsprogs for this test. The backing files and guest block writes are
disposable and snapshot-isolated. This still does not instantiate a guest
device-mapper chain, prove global unmounted state or exclusive access, or
qualify production discovery; exact-head CI for the fixture is pending. In
Linux v6.18, a
partition gets a `holders` directory while the whole gendisk gets both
`holders` and `slaves`; the block layer documents the reciprocal link contract
in [`partitions/core.c`](https://github.com/torvalds/linux/blob/v6.18/block/partitions/core.c#L2258-L2277),
[`genhd.c`](https://github.com/torvalds/linux/blob/v6.18/block/genhd.c#L3039-L3058),
and [`holder.c`](https://github.com/torvalds/linux/blob/v6.18/block/holder.c#L548-L579).
The block inventory does not collect partition/filesystem UUIDs, bay mapping,
SMART, or device health. The separate array endpoint reads bounded
`/proc/mdstat` text and MD sysfs metadata only; it
cross-checks array names, levels, member counts and member names when both
sources report them. Any mismatch produces partial inventory and unknown
health, never a healthy claim. “Healthy” means only a consistent operational
Linux MD state: it does not imply redundancy (for example, RAID0 and linear
arrays have none) or verified data integrity. These observers do not establish
WD-layout support or data integrity. The block and array observers open no
`/dev` node and read no disk contents; the array observer does not assemble,
mount, or repair arrays. The mounts endpoint reads only the kernel's
current-process mount table; it neither mounts nor unmounts anything, cannot
see unmounted disks, and omits mount source strings, root paths, and raw
options. These are on-demand kernel observations, not filesystem or
data-integrity checks; no periodic sampling is implemented yet.

The ARMv5 QEMU storage smoke tests the array observer over a real RAID1
member failure, degraded write and reconstruction. It checks the original
array identity and health through each phase, then remounts read-only
with only the rebuilt member active and reads both saved checkpoints.
Only the fixture's two snapshot-backed virtual disks participate.

The server limits active handlers to eight, request headers to 8 KiB (Go's
HTTP parser may permit implementation slop), and sets read/write/idle timeouts.
Setup/login JSON is capped at 2 KiB, rejects duplicate/unknown fields and trailing
values, and refuses content encodings. Password-change JSON has the separate
16 KiB bound described below. File-service preview JSON is capped at
524,544 bytes, with separate 256 KiB nested-policy limits and one active
preview per handler. It accepts neither content encoding nor query parameters.
See the [preview contract](fileservice/README.md) for errors and prerequisites.
This is a bounded development
prototype, not a security-reviewed LAN service. The QEMU guest binds only to
`127.0.0.1:8080`. The optional TLS/listener configuration is only a transport
safety primitive; it does not qualify the API for deployment on an EX4 or make
the QEMU listener remotely accessible. There is no first-boot hardware
pairing, password reset/recovery, MFA, persistent session, certificate
provisioning/renewal, production state-volume provisioning, or volume
migration/rollback.

## Administrator password change

`POST /api/v1/auth/password` accepts only `current_password` and `new_password`.
It requires the configured Host/scheme/Origin, exactly one live session cookie,
one CSRF header and one JSON Content-Type (optional UTF-8 charset). Query strings,
content encodings, unknown/duplicate/non-exact field names, nulls, invalid UTF-8,
unpaired surrogate escapes, excess nesting and trailing JSON are rejected. The
16 KiB envelope permits JSON escaping of both 1024-byte password limits. The
new password must be valid UTF-8, at least 15 code points and different from the
submitted current password. Neither values nor verifiers enter responses/logs.

One password transaction is admitted at a time, without a KDF queue for other
password changes. Competing attempts receive 503 with Retry-After 1; a separate
process-wide five-attempt/minute limit returns 429 with Retry-After 60. Global
KDF memory/concurrency limits still apply. Current-password verification and new
hash derivation precede a locked exact-snapshot/context check. Session/CSRF are
then revalidated atomically with revoking all sessions/issuance epochs, before
the revision-checked durable commit. Session issuance uses the same lock order.
An overlapping old login cannot retain authorization across this boundary.

Success returns 200 with `password_changed`, `reauthentication_required` and
`all_panel_sessions_revoked` true, and clears the invoking cookie. The user
must sign in again. Wrong current password returns 401 without revocation;
invalid new password returns 422; a precommit revision conflict returns 409.
Storage failure after revocation keeps sessions revoked and quarantines account
access. An uncertain commit returns 503 `password_change_reconciliation_required`.
Cancellation checked before commit does not undo a commit already in progress.
Already-authorized requests/jobs and SMB/NFS credentials/sessions are unaffected.

The collapsed form confirms the new value locally, clears password fields on
submission/authentication loss, prevents duplicate submission and bounds its
session/POST request to ten seconds. A lost, malformed or uncertain response
hides authenticated data and is never retried automatically. Explicit sign-in
reconciliation must establish which password committed; inaccessible credential
storage requires inspection/recovery, not another setup or forced reset.
DOM, host refusal/concurrency/error tests, real ARMv5 HTTPS and independent
two-boot handler tests cover this flow. Visual and accessibility qualification,
ownership/bootstrap and certificate lifecycle remain release gates.

### Administrator password recovery from the root console

Stop RC0 for maintenance and withdraw the boot grant. With the admitted
state root on FD 3, use `--review-rc0-administrator` to obtain the current
record revision. Run `--recover-rc0-administrator-password` on a foreground
root terminal with the same FD 3 and `--expected-administrator-revision`
set to that revision. Enter the existing administrator name and enter the
new password twice. The console suppresses echo and restores the terminal
settings before committing.

Recovery replaces only the existing verifier and increments the account
revision once. It refuses an active or published boot grant, an unexpected
revision, an existing pending file and reuse of the current password. Unclear
storage or commit errors require another offline review before deciding how
to proceed. Then publish a new boot grant, start RC0 normally, and verify
login using the new password over the existing HTTPS identity.

The `admin-console-recovery` ARMv5 guest fixture checks masked entry,
refusal of the old session and password, the new authenticated session,
and preservation of the TLS identity and NAS policy. A second boot on the
same test disk verifies that the replacement and revision persist.

### Administrator password interruption rehearsal

Run the supervised RC0 password interruption rehearsal on a current ARMv5
research image using the pinned host Go toolchain.

```sh
sh support/qemu-rc0-management.sh "$RC0_IMAGES" "$HOST_GO" "$LOG_PREFIX" \
  admin-password-interruption
```

On disposable ext4 state the fixture rotates the password over authenticated
HTTPS and checks that another live session is revoked. QEMU is stopped at the
confirmed commit while supervision is still running. On the next boot ext4
replays the state journal and the original TLS identity and NAS policy survive.
The old password is refused,
the new password authenticates and the offline reviewer reports revision 2.
Keep the three guest logs and the runner summary. This exercise covers the
supervised QEMU path after a committed rotation. Physical power-loss tests
remain part of dedicated EX4 qualification.

The [signed image rollback rehearsal](../../board/wd/ex4/HOST-REHEARSAL.md#rehearse-administrator-access-after-a-native-xz-rollback)
also verifies that the preceding image accepts the confirmed replacement
password after interruption and ext4 journal recovery.

Firmware source and test builds are developed and checked locally/QEMU and by
GitHub Actions. Intended user-facing distribution is through versioned GitHub
Releases; users are not expected to compile the source locally. Actions runs
and development artifacts are qualification outputs, not installable firmware
releases. No production release or safe in-device updater exists yet.

## Local tests

### Native service identity registry

The [SMB credential integration gate](SMB-CREDENTIAL-LIFECYCLE.md) documents an
important pinned-Samba boundary: ordinary password replacement can re-enable a
disabled account, while combining the disable option suppresses password setting.
A local Buildroot patch prototype adds a root-only, stdin-only
`smbpasswd --set-password-disabled` path for accounts already disabled; it has
passed the full local Buildroot ARMv5 QEMU authentication fixture and exact-head
hosted ARMv5 QEMU and Stage B3 checks. PR #46 merged it to `develop` as
`33df1ed`. The fixture verifies the disabled-state transition, denial of the
old credential, the root-only/stdin guards and unchanged Unix account files.
The separate [M2.4 credential coordinator](internal/smbprovision/README.md) now
journals absent -> created-disabled -> credential-set-disabled -> enabled,
with enablement a separate revision-checked action. One trusted adapter is
bound when `Owner` opens; operation calls cannot replace it. Host/race/fuzz
checks, Linux package tests and the full local Buildroot ARMv5 QEMU smoke pass,
including real Samba fixture authentication denied before enable and accepted
after same-SID confirmation. QEMU uses a disposable user and private `smb.conf`;
the fixed executor validates that already-pinned configuration descriptor with
`testparm` before it can be bound to an Owner. Missing or invalid configuration
is rejected without creating Owner state or modifying the config. Product
service startup/configuration, HTTP authorization and operator review handling
remain unwired, and no HTTP account API is exposed. The config inode
remains pinned for the Owner lifetime, pathname replacement cannot retarget the
executor, and owner shutdown closes that executor once.

The [native identity authority](identityowner/README.md) now owns one configured
reservation ledger and its journals under a lifetime lease. It serializes typed
allocation/creation, freezes allocation behind incomplete work and refuses
orphaned cross-document state after interruption. The guarded ARMv5 channel now
uses that owner. Complete imported/offline ownership discovery, qualified state,
explicit recovery, credential transitions and deployed listener/panel wiring
remain required. Explicit enable is implemented only through the internal
Owner-bound method and fixture-only v2 channel; no HTTP credential endpoint or
product account-management service is provided by the M2.4 slice.
The QEMU-selftest profile now separately boots a root Owner service against
guest-local fixture state and verifies protected-socket authorization, process
restart and drain. This does not change the M2.4 product integration status.
The current-source ARMv5 smoke also round-trips the Owner registry's desired
service-account state under the lifetime lease, while proving that the native
identity journal remains immutable and no Samba child journal, authentication
mutation, RPC/HTTP action or service activation occurs. This remains an internal
library/test behavior, not a product account-management surface.

The [local identity channel](identityrpc/README.md) now connects an actually
unprivileged ARMv5 fixture child to the root-owned journal/executor using
kernel-verified Unix-socket peers. Native identity version 1 accepts only
status or one revision-checked step. The separate SMB version-2 frame carries a
bounded password only as raw bytes for the typed `set-password-disabled`
operation, and a credential-free `enable` action that requires a separate
revision and prior password confirmation; the Owner-bound backend is never
selected by request input. Missing replies are never retried automatically. Its optional
protected listener supplies bounded acceptance, cooperative pathname ownership,
exact stale-socket recovery and worker drain before authority closure; the ARMv5
fixture now uses it. A shared router resolves existing accounts only after peer
and request validation, pins one operation across each request and checks its
post-step account binding. The ARMv5 scenario creates a second identity while
verifying that the first journal remains unchanged. This library does not deploy a product service or supply
authority ownership, operation creation, production Samba integration or a
panel account endpoint.

The [typed Linux identity executor](identityexec/README.md) now connects the
journal to fixed BusyBox group/user creation in the guarded ARMv5 fixture.
It pins the firmware ELF, binds one disabled identity, rechecks local state,
supervises bounded commands and accepts no arbitrary command/path/password.
The generated guest verifies locked Unix login, nologin and no home creation.
This is not yet a deployed privileged service or a panel account-creation endpoint;
global writer authority, durable state and recovery remain integration gates.

The [serviceaccounts registry](serviceaccounts/README.md) now provides strict
native UID/private-GID reservations, disabled-by-default creation, permanent
retired identities, revision-checked transitions and exact share-user binding.
A Linux atomic store exposes only typed transitions, preventing accidental
tombstone erasure through arbitrary document replacement. It is not connected
to the HTTP/UI or live Unix/Samba authorities. Legacy import, identity discovery,
credential reconciliation and actual provisioning remain separate work.
The [local Unix observer](unixidentity/README.md) supplies bounded exclusions
and exact/partial/conflict assessment; only its guarded QEMU fixture connects
allocation to a temporary real Unix user/group. Matching local records never
authorize account adoption or prove complete NSS/credential state.
Its Linux reader now pins/rechecks owned non-writable regular account files and
requires a files-only identity NSS configuration; all-writer serialization and
credential/provisioning integration remain open.

The [native identity creation coordinator](identityprovision/README.md) now
records durable group/user command intentions and observed confirmations for one
disabled reservation. Resumed intentions require review instead of command
replay; existing identities are never auto-adopted. Host process-exit/failure
tests and a fixed ARMv5 backend exercise this path. It is not a production
privileged executor, global account lock, credential manager or recovery UI.

### SMB credential lifecycle boundary

The guarded ARMv5 QEMU fixture uses its own loopback Samba daemon, private
passdb, synthetic Unix accounts and disposable data disk. It rotates one
writer's password, requires the old credential to fail, disables the account,
requires a new connection to fail with ACCOUNT_DISABLED, and re-enables it
using only the rotated credential. An unrelated reader must still work while
the writer is disabled. Every access check starts a fresh client connection;
the server is not restarted between changes. Successful downloads, original
inode/content/mode, new-file ownership and byte-identical Unix account files
and share configuration are checked. Credentials are public fixture values,
passed through stdin/private files, never command-line passwords.

A separate two-boot ARMv5 fixture now retains Unix account files, the native
identity ledger and Samba private/state databases on a generated ext2 disk.
Each kernel gets a fresh root snapshot; only the first phase creates users and
sets/rotates the public test password. The second must recover the same disabled
account before any credential mutation. Explicit re-enable then accepts the
retained new password, refuses the old one, reads unchanged original data and
writes with the original UID/private GID. Unix file hashes and original file
inode/content/mode/ownership must remain unchanged. No users or credentials are
recreated in the verification phase. Private lock/cache/PID state is volatile;
the daemon is stopped and mounts released before the clean reboot. The
fixture-specific shutdown waits for both direct-parent `Wait` and absence of
its foreground process group within bounded deadlines. Parent exit alone is
not successful cleanup; forced termination or uncertain group settlement fails
the fixture. Native subprocess regressions cover an adopted child holding a
regular-file directory descriptor and a cooperative child that closes after
its parent exits. This is not containment of children that escape the group,
a production Samba Owner, or proof of the intermittent state-unmount cause.

The local M2.5 QEMU fixture now exercises an Owner-journaled `Disable` that
blocks new Samba authentication and requests account-scoped revocation of
existing sessions, verifying their absence before success. Uncertain outcomes
enter review without replay; revocation can interrupt transfers or writes. This
is not product account provisioning or deployed session revocation. Clean-reboot
persistence is verified only in the separate isolated fixture, not a product
state layout. Neither scenario proves cross-store crash recovery, Windows client
behavior, ACL/migration compatibility, EX4 performance, open-file-handle
behavior or durable reconnect semantics. The dashboard administrator's Argon2
verifier, desired-policy user references, Unix UID/GID identity and Samba passdb
are separate authorities: saving a user reference creates none of the others.
Production still needs stable non-recycled IDs, private persistent passdb,
bounded privileged actions, reconciliation after partial failure, and product
startup/authorization/recovery integration for the tested revocation path.
Disabling SMB must not be presented as revoking NFS AUTH_SYS or other protocols.

### File-share proposal panel

The authenticated proposal form builds a standalone draft for one volume, one SMB
share/user grant and an optional NFS export/client rule. It uses the strict
[preview endpoint](fileservice/README.md), not a save/apply route. UUIDs are
operator-entered expectations, not discoveries; revisions are draft-local
version 1, not revisions loaded from the appliance. The Validate proposal button
does not load, merge or save current configuration. The separate manager can
populate these fields from a selected saved item and use them for an explicit
operation against the loaded revision, as described below. Effective permissions,
account lifecycle, product state and activation remain implementation work.

Access defaults to read-only; optional NFS defaults to all-squash with numeric
IDs 65534. The UI explains independent SMB/NFS permissions, AUTH_SYS trust and
Kerberos prerequisites. Success displays candidate text and unresolved runtime
requirements, never an effective-access or activated-service claim. Output is
rendered as text, not HTML. Edits/clear invalidate prior and in-flight previews;
logout/auth loss clears drafts. No local/session storage is used. Requests use
the existing session and CSRF protection, ignore duplicate submission, and
abort after ten seconds. The browser supplies the request Origin.

### Development configuration manager

After loading the saved configuration, the folder form names the first
conflicting share or export as you choose a volume, folder and protocol.
The notice covers equal and nested paths on the same saved volume. Separate
folders on one volume can use SMB and NFS. Preview and save still validate
the complete configuration against the current revision.

#### Download and reviewed restore

Use **Load/reconcile** first. Download exports the saved combined desired SMB/NFS
policy as `phantowd-file-services.json`; it is unavailable for an uninitialized
store. Select one backup file, validate/review its complete replacement and then
use the existing explicit **Save** action. Validation does not save anything.
Definitions or grants absent from the replacement are removed from desired
policy, not from user files or running services. The existing bounded semantic
before/after review and cross-protocol folder advisories apply to this candidate.

The exact wrapper has three fields: `format: "phantowd-file-service-backup"`,
`schema_version: 1` and `configuration` (the existing strict combined document).
The entire file is limited to **525,056 bytes**. It contains private user/share
names, networks and filesystem UUIDs: protect it as private configuration, not
a sanitized support bundle. It excludes passwords, Unix/Samba accounts, passdb,
iSCSI policy, other device settings and file contents. Importing user references
does not provision accounts; imported volume references do not qualify disks.
This is not a whole-device backup or a migration/activation authority.

Both endpoints use the existing startup-bound development backend, authentication,
Host/origin restrictions and the same non-queuing read/save slot. GET accepts no
body or query; absent saved state returns 409. POST additionally requires the
exact Origin, CSRF header, JSON Content-Type and exactly one canonical decimal
`X-PhantoWD-Expected-Revision`. Zero means an explicitly observed uninitialized
store, not permission to overwrite existing state. Stale expected state returns
409. Missing backend still returns 503; no default store is created.

The server validates the original uploaded bytes before rebasing all four
configuration revisions to expected + 1. Unknown/duplicate fields, malformed
UTF-8, nulls, unsupported format/version, incoherent policy and oversized input
refuse. Rebasing must still satisfy every component and combined size bound.
POST returns schema 1, scope `file-service-restore-preview-only`, the expected
revision, candidate and existing preview; `saved`, `applied`, `runtime_validated`
and `activation_available` are all false. The existing explicit PUT performs
the whole-document compare-and-swap; a competing save invalidates the candidate.

The browser sends original file text after fatal UTF-8 validation, without JSON
normalization (a BOM is preserved for server refusal). File reading and requests
share the existing ten-second observation deadline and single-flight lifecycle.
Logout, cancellation, file changes or late replies cannot submit or resurrect a
retired candidate. Downloaded state must still match the explicitly loaded
baseline. A timed-out file observation does not prove underlying OS work stopped.
After an uncertain Save, reconcile the full stored document before proceeding;
never automatically retry or treat the old preview as a completed write.

Local qualification (2026-10-11): complete Windows API/UI checks and ARMv5 test
cross-compilation (Go 1.27.0), pinned Linux vet/tagged tests and three race passes
for the API/policy/store (Go 1.26.8), and actual ARMv5 standard smoke plus the
existing two-boot overlay pass. The latter uses real loopback HTTP and HTTPS to
verify preview without a write, explicit save, exact export, stale refusal and
state reopening. Native tests separately close/reopen a real private store.
The terminal ARM log was truncated; completion markers/exit were observed, not
independently replayed from a complete archived capture. DOM tests do not qualify
browser rendering or accessibility. No new kernel/package image, SBOM, hosted
timing repair, physical NAS operation or product service activation is claimed.

#### Desired change-review task contract

Cross-protocol advisory extension: after that same complete preview, compare
lexical SMB/NFS folder relationships on each policy VolumeID in the loaded
baseline and candidate. Identify exact share/export IDs, equal/ancestor paths
and whether the pair remains, appears or disappears. This does not resolve
filesystem aliases or prove effective access; removing an SMB definition/grant
does not revoke NFS, and NFS client changes do not revoke SMB. Show exact
baseline/candidate pair counts and at most 64 deterministic pair details with
an explicit omitted-detail count. This presentation limit is not an activation
or Save admission rule. Reuse the existing request and text-only table style;
clear all advisory data with the existing draft/auth lifecycle. No endpoint,
additional I/O, authority, daemon operation or policy mutation is introduced.
Test equal/root/nested and segment-boundary paths, distinct VolumeIDs, pair
removal, order invariance, limits, literal markup and late-response clearing.

Extension evidence (2026-10-03, code `29d4d10`): complete DOM/Windows tests,
pinned Linux whole tagged API vet/race, three repetitions of the seven-boundary
SIGKILL store campaign, bounded network fuzz/contracts and actual ARMv5 standard
smoke plus clean two-boot overlay pass on one frozen source. The advisory
fixture counts128x128 pairs while retaining64 details and still admits a
complete otherwise-valid desired review; a disjoint baseline/candidate fixture
counts32768 pairs without retaining that pair set. Auth-loss/late replies and
literal markup do not restore/inject advisory content. This is not measured
browser memory/performance, effective filesystem access, browser execution,
new clean firmware/SBOM, hosted acceptance or EX4 qualification. Existing
kernel/packages/probe and fixed build resources are unchanged.

After the existing complete server preview succeeds, show a bounded semantic
before/after comparison against the explicitly loaded baseline. Compare stable
policy IDs, exact SMB user references and exact NFS client CIDRs, never list
positions or rendered daemon text. Cover volume/user references, share/export
definitions, SMB grants and every NFS mapping/security field. Ignore object/
collection ordering and revision-only changes; never present them as access
changes. Missing/added entries remain explicit. Maximum 512 changed entries;
refuse an incomplete review rather than truncate and enable Save. The existing
server validators and revisioned save/reconciliation remain authoritative.

Render only text into semantic table cells; no policy value becomes HTML.
Clear the review with candidate invalidation, logout/auth loss and failed
preview. A fresh preview is required after an edit; late responses cannot
resurrect a discarded comparison. Do not create another endpoint, validator,
browser storage, request, automatic save or activation path. This compares
desired policy, not effective access, credentials, running services or files.
Host DOM fixtures must cover every edit family, order invariance, limits,
text-only rendering and lifecycle clearing. Browser/assistive-technology and
ARMv5 asset integration are separate qualification gates.

Local evidence (2026-10-03): the initial DOM feature regression refuses the
missing comparison function, then the complete suite passes with all edit
families, field-by-field NFS mapping/security, additions/removals, reorder/
revision invariance, exact 512/513-entry boundaries, literal markup and
auth-loss/draft-clearing assertions. Windows API/UI/vet/tagged tests and ARMv5
cross-compilation pass. Pinned Linux complete tagged vet/race, existing bounded
fuzz/feedback contracts and actual ARMv5 standard/two-boot overlay pass using
unchanged kernel/packages/probe. This checks embedded asset integration, not
browser JavaScript execution, visual/accessibility behavior, a clean new
firmware/SBOM or hosted/EX4 qualification. No new persistent build resource.

A separate panel uses only the opt-in combined store; it never imports the
original share-only state. The workflow is explicit load, fill the existing
proposal form, preview an **addition to the whole saved policy**, review and
save. Existing shares/exports/grants remain unchanged. A matching filesystem
UUID reuses its volume reference, and a matching username reuses its account
reference; neither operation proves presence or provisions an account. New
project IDs are deterministic and avoid existing IDs. Duplicate share names
and export UUIDs are refused locally; the server validates the entire result,
including limits, overlap and policy compatibility, before a save is enabled.
All component revisions advance together.

After loading, a separate editor selects a saved SMB share or NFS export by
stable policy ID, not by display name or current list position. Selection
copies its volume/path into the form; choosing an existing user/CIDR rule
copies that rule's fields. Only the chosen operation consumes those fields:

| Operation | Changed | Preserved |
| --- | --- | --- |
| SMB properties | Name, volume reference, relative path | Share ID, every grant, all NFS policy |
| SMB grant add/update | One exact username's ro/rw grant; adds a user reference if needed | All other grants, share path, NFS policy |
| SMB grant remove | One exact username's grant | User reference, other grants, all NFS policy |
| SMB definition remove | Selected share definition | Files, users, volumes and every NFS export |
| Independent NFS add | New export UUID, volume/path and first client rule | All SMB shares and existing exports |
| NFS properties | Volume reference and relative path | Export UUID, every client rule, all SMB policy |
| NFS client add/update | One exact CIDR's access, squash, anonymous IDs and security flavor | Other client rules, export identity/path, SMB grants |
| NFS client remove | One exact CIDR rule | Other clients and all SMB policy |
| NFS definition remove | Selected export definition | Files, volumes, users and all SMB shares |

Changing a client network requires an explicit new rule/removal, not an
implicit rename of an old CIDR. Removing the last grant/client rule is refused;
the owner must choose definition removal instead. Unused user/volume references
are retained, not garbage-collected. Missing targets, mismatched protocol/action,
duplicate identities/names and no-change edits are refused locally. Remaining
schema/limit/overlap checks are authoritative on the server. No generated-ID
choice permits bypassing those checks. Edit operations preserve unrelated
objects, including existing multi-user and multi-client policy.

Changing a definition's volume/path moves no files. Its old protocol peer does
not follow automatically: an SMB path edit/removal does not change or revoke
NFS, and vice versa. The review names the affected object and operation and
shows the full resulting service text before an explicit revision commit.
Preserving a desired NFS export UUID across a path change is not evidence of
safe live filehandle continuity; a future activator must qualify rebind/revocation.
No service runtime is changed by these development controls.

The current complete document is available as text in an expandable section;
the candidate review shows resulting SMB/NFS text and the intended revision.
Changing/clearing form inputs invalidates the reviewed candidate. Any change
while obtaining a save session prevents PUT; after PUT begins the immutable
reviewed snapshot, not later form edits, is the attempted transaction. The
server still performs independent validation and compare-and-swap. There is no
automatic PUT, retry, merge, activation or local/session browser storage.

Any failed or unreadable PUT response blocks another save until an explicit
Load / reconcile. The full attempted document is compared with the new read,
ignoring object-key order, not using revision alone. A match confirms the
desired state is currently saved; a mismatch displays current state and asks
for a fresh review, without claiming the attempt never committed historically.
If reconciliation itself fails, saves remain blocked. Logout/auth loss clears
documents and aborts local requests; cancelling a request cannot undo a server
commit. A new session must reread state. Late responses cannot restore cleared
configuration. Network errors never include raw backend response contents.

DOM tests exercise addition/edit/removal isolation, stable-ID selection,
multi-user/client preservation, reference reuse, request/CSRF shape,
lost replies, conflicts, malformed responses and auth-loss cancellation. These
use mocked fetch responses; separate QEMU tests exercise the real API/store over
HTTP/HTTPS. ARMv5 smoke verifies embedded assets, not browser JavaScript
execution. Visual and assistive-technology testing remain required. The host
visual-fixture server intentionally reports this backend as unavailable and
does not emulate saves or validate policy.

### Private health census prerequisite

`smart_census.go` derives a complete private sysfs sample and a deterministic
non-virtual whole-leaf view using the existing schema-v2 collector/validator.
It does not reuse the import/mount eligibility filter: mounted disks and members
of active MD arrays still require health monitoring. Removable/read-only flags
and missing, invalid or ambiguous VPD remain explicit observations, not command
eligibility. Partitions and logical/virtual nodes remain in the full census,
but are not emitted as independent whole-leaf observations.

Both samples and derived views are validated before whole-inventory comparison;
generation, topology, private VPD evidence and unrelated-node changes refuse
equality. Empty complete samples differ from incomplete/zero samples. Census
types reject JSON. Synchronous sysfs reads have context checkpoints, not a
promise of interruptible I/O or an atomic hotplug snapshot.

Host tests and the existing ARMv5 smoke cover a mounted root, ambiguous VPD and
two active disposable MD members. The private census opens no device and admits
no `smartcollect.SourceAdmitted`, command, ioctl or stable history identity.
It is not yet connected to the synthetic producer replay or product startup;
retained device/runtime provenance, transport qualification and command
  boundaries remain separate. No HTTP endpoint or recurring scan is added.

A separate Linux-only [private descriptor witness](internal/smartdevice/README.md)
retains and rechecks an already-open read-only block FD using fstat/access flags
and BLKGETDISKSEQ. It opens no path, reads no content and admits no SMART command.
Native race/refusal/no-leak and actual disposable ARMv5 MD-member tests pass;
this is not a complete provider, report attribution, transport authorization or
production wiring. The sysfs-only census above remains device-open-free.

The private Linux `smartCensusWitnessSet` now composes these two prerequisites.
Its trusted constructor receives a fixed sysfs reader and borrowed read-only
block files, requiring exactly one generation-matched source per whole leaf.
Partial, extra, duplicate and non-block sources are refused; partial retention
is rolled back without closing caller files. It retains independent duplicates
and compares the complete census before and after rechecking every descriptor.
Any observation uncertainty permanently enters review, retaining pins until
explicit Close; uncertain release cannot be retried into success. Copies,
concurrent operations and JSON are refused. Cancellation before admission has
no effect; sysfs reads/ioctls remain synchronous, not forcibly interruptible.

Native Linux race/refusal tests include late-census uncertainty. The existing
ARMv5 active-MD fixture verifies all seven whole leaves, reordered complete
input, partial-retain rollback without leaked block FDs, independent ownership
after caller Close, retained review pins after an injected reader failure, and
explicit release. The fixed test reader implements the full ReadLinkFS contract;
its failure injection is not physical hotplug. A synthetic invalid-owner test
does not reproduce an actual kernel close error. This bridge opens no path,
reads no contents, exposes no disk IDs/FDs, starts no child and authorizes no
SMART command. It remains unconnected to product startup/capture, report
attribution, transport/wake policy, stable history identity or HTTP.

### Desired network policy prerequisite

[Internal networkpolicy](internal/networkpolicy/README.md) validates a bounded
schema-1 desired document for two logical slots, dual-stack addressing, routes,
hostname and DNS. It rejects known static conflicts and incoherent gateways;
it does not normalize addresses, resolve DNS or invoke a network operation.
Host/ARMv5 fixtures test /16, aliases, scoped IPv6 link-local gateways, dynamic
DNS, strict JSON and negative cases in the existing guest boot. Logical slots
are not physical identity proof. Persistent state, actual interface admission,
runtime conflict observation, trial/confirmation/rollback and API/UI integration
remain open; no management-network change is enabled.

[Private networkinventory](internal/networkinventory/README.md) separately
collects bounded complete link/address/configured-route/IP-rule/nexthop-object
dumps from the current Linux namespace,
checking kernel reply provenance/completion and matching two observations. It
retains address flags/scope/peers privately, refuses JSON and exposes counts only.
Native UID1000/zero-capability and actual ARMv5 kernel observations pass; the
standard root guest fixture does not qualify non-root ARM privileges. The
namespace pin lasts only for collection; Recheck is not an interface generation
lease, event monitor or Owner recovery. Factory slot identity, DAD/external
conflict/route admission and product collector startup remain unimplemented.
Object/group IDs and gateways remain private; missing references refuse the
whole result. Ordered group/inline ECMP members are preserved, not digest-sorted.
Resilient groups without bucket observations, FDB and encapsulation remain
unresolved. The guest separately checks generated nonempty weighted groups;
that is not proof of live nonempty kernel groups or route usability.

### Test commands

From the repository root on Windows, with a local Go 1.26+ installation:

```powershell
.\support\test-api.ps1
.\support\build-qemu.ps1
```

The first command runs `go vet` and fixture-based tests offline and creates a
coverage report under ignored `artifacts/api-host-tests/`. Both PowerShell
entrypoints also run dependency-free dashboard DOM interaction checks for the
authenticated, unavailable-service, expired-session, cleared-data and policy
preview states (request shape, CSRF, errors, stale replies and safe rendering);
they do not replace visual browser or assistive-technology testing. The Go
tests also verify that the QEMU self-test's expected dashboard markers match
the embedded assets. The build command
also runs native Linux tests using Buildroot's hash-verified Go compiler and
tests the real ARMv5 binary inside QEMU. The compiler variant is explicitly
prebuilt; upstream Buildroot supplies its exact version and archive checksums.
Native Linux tests also run the race detector and fixed-iteration memory and
Linux MD status parser fuzz campaigns with two workers; the PHC parser has its
own fixed-iteration fuzz campaign. ARMv5 race instrumentation is not used.

For a host-browser layout preview, run `node support/dashboard-preview.mjs`.
It binds only to `127.0.0.1:18081` and serves clearly labelled synthetic
system, block-device, and software-RAID fixtures; it is not connected to the
NAS and is never packaged into firmware. If that port is occupied, choose
another unprivileged local port with `PHANTOWD_PREVIEW_PORT`.
In **Settings**, choose **Show saved settings** to inspect the sample
configuration. The preview hides account changes, backup downloads, restore
and network trials. Use the authenticated development API for these controls
and for policy validation.

**Technical details** displays each kernel block device in binary units,
including small partitions. A partition can belong to a listed disk, so these
rows cannot be added to estimate usable storage. **Overview** totals the
mounted data volumes and **Storage** shows each volume separately.

Guest initialization probes the GET endpoints and QEMU-only authentication
flow, verifies that QEMU's root block node appears through sysfs without being
opened, rejects unauthorized and malformed operations, validates non-root
identity and ARMv5 metadata, checks the embedded dashboard and static assets
over guest loopback, rejects mutating/query dashboard requests, and prints an
RSS sample with a 48 MiB ceiling. It then restarts only the API process and
verifies that the account reloads while sessions remain memory-only. A failure
prevents QEMU readiness. The RSS sample is a smoke-test measurement, not a
steady-state or real-EX4 benchmark.

QEMU uses a disposable disk snapshot and `restrict=on` with no host forwarding
or physical device passthrough. No NAS address or credential is required.

The Buildroot entrypoint cleans only the generated local-package directory,
rebuilds it, then regenerates the root filesystem so stamps cannot hide edits
and deleted source files cannot survive rsync. Dependencies remain cached.
Go license copying runs after compiler dependencies exist, including on fresh
parallel builds. Public CI uses the same build/test entrypoint. Hardware
validation, product TLS/account-state provisioning, a full management UI, storage services,
independent clean-build reproduction, manual SBOM/legal redistribution review,
and installer/update/rollback testing remain separate unfinished milestones.

## Linux NAS-policy API opt-in

`PHANTOWD_NAS_POLICY_SOCKET` configures one existing root-provider socket ending
in `/channel`; HTTPS is required. It cannot coexist with `PHANTOWD_SHARE_STATE_DIR`
or `PHANTOWD_SERVICE_STATE_DIR`. Without it, existing API startup is unchanged.
Trusted root-managed parents must contain a root:API-primary-group `0710`
directory and same-filesystem, single-link `0660` socket. Startup opens without
symlink traversal, brackets the socket metadata around a descriptor-relative
connection, checks the root kernel peer and retains that connection/directory.
It never provisions state/provider, reconnects or selects an HTTP-supplied path.

QEMU smoke additionally boots a read-only root with the fixed
`--qemu-nas-policy-owner-service`, S49 provider before S50 non-root HTTPS API,
and disposable `/run` policy/certificate fixtures. It checks absent-provider
refusal and authenticated readback. Its stop phase pins both original processes,
stops the provider through init and requires two authenticated 503 reconciliation refusals.
A protected replacement listener observes zero reconnects without accepting;
the same API exits with status 0 after init stop. Only this test adopts/reaps the init-created
API to verify its actual close result. Product startup/state, certificate lifecycle
and service activation remain separate; exact-head qualification is required.

The standard router exposes authenticated GET/PUT at
`/api/v1/nas-services/configuration` inside its existing admission bound.
Authenticated GET `/api/v1/nas-services/summary` uses that SAME authority and
returns only revision and bounded definition counts for the manual dashboard
view. It validates full policy coherence, omits identifiers/content/credentials,
refuses writes and never reports runtime activation or provisions state.
GET `/api/v1/nas-services/backup` exports that same validated complete policy
as `phantowd-nas-policy-backup` schema1. It is desired definitions only: no
data, account passwords, CHAP values or recovery/admission authority. The panel
downloads bounded original wire bytes, preserving uint64 values instead of
re-encoding them through JavaScript numbers.
POST `/api/v1/nas-services/restore-preview` accepts that original backup with
`X-PhantoWD-Expected-Revision`. It returns an unsaved `candidate_json` string
for explicit submission, unchanged, to the existing complete-policy PUT.
`matches_current` compares every definition exactly, ignoring only coherent
revision values; it does not acknowledge an earlier save or authorize retry.
Preview validates retained NFS bindings and never commits, provisions or applies.
The dashboard reviews complete replacements, including iSCSI access and declaration
order, then explicitly submits the original candidate string. Saved reads and
previews include `backing_capacities`, decimal strings keyed by backing ID.
The dashboard checks each display value against the original JSON number before
review or reconciliation, including capacities beyond JavaScript's safe integer
range. Review of those capacities requires access to the original numeric token.
The backup and save paths retain the original wire bytes.
The dashboard ends configuration requests at the client deadline even when
the connection or response body stays pending. A timed-out save stays
unconfirmed and blocks further writes until an explicit comparison of the
complete current definitions. A late reply cannot confirm it. The comparison
sends no replacement PUT.
The complete NAS and SMB/NFS configuration views report the same retained
policy authority. When it requires reconciliation, the dashboard directs the
operator to check management status at the root console and keeps any uncertain
save pending until an explicit comparison succeeds. A write refused because
the state filesystem is read-only reports that refusal and asks the operator
to reload saved configuration before trying again.
Using the keyboard, activate **Review complete backup**, then tab to the
change table before **Save reviewed NAS configuration**. A pending review
keeps focus on Review. Save moves focus to the status message. If the reply
is uncertain, **Reconcile saved configuration** receives focus when the status
still has focus. Completing the comparison returns focus to the backup picker.
The Chromium test exercises this flow at 390 pixels with real HTTPS sign-in
and synthetic restore replies. It passed with both the host API and the
ARMv5 API under QEMU user-mode emulation. The test checks the exact 64-bit
capacity in the review, unchanged candidate bytes and one explicit PUT. It
holds the save reply through the deadline and delivers it afterward. The
blocked comparison shows the console recovery message and a later successful
comparison returns focus to the backup picker.
Closing the transport waits for its active RPC, prevents later RPCs and disposes
the lookup descriptor once; it does not close the root Owner or stop its service.
Filesystem operations remain cooperatively bounded. This is desired state only:
root-provider boot/admission, full startup/shutdown faults, unified dashboard and
service activation/recovery still need qualification. It is not an EX4 setup step.

The guarded ARMv5 smoke starts the actual no-flag API twice as UID/GID65534.
Runtime-generated TLS/passwords remain in guest RAM. Setup, login after clearing
cookies, persisted credentials, busy/save/stale/readback and SIGTERM/exit are
checked against the same original root Owner and kernel peer PID. Its new
30-second campaign leaves existing budgets unchanged; this is not init/provider
boot, interrupted-state recovery or automatic service restart qualification.
