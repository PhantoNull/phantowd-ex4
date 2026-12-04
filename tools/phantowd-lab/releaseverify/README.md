# Host release verification boundary

The `phantowd-ex4-research` model is reserved for the single
`qemu-armv5-only` revision on the `nightly` channel. The unsigned manifest
builder and signed manifest verifier enforce that scope before reading payloads.

`RC0ComparisonReceipt.InspectionPrerequisites` binds inspection and staging to
the receipt's exact source commit, payload checksums and component versions
when supplied. Callers can add installer, upgrade and staging constraints.
Changing a requirement taken from the receipt stops inspection before manifest
reads. Local verification and staging reports retain the exact receipt digest,
including the separately approved fallback receipt in a paired rehearsal.

`InspectionPrerequisites.ExpectedManifestSHA256` also binds the exact
candidate manifest bytes to an independently recorded digest. The signature
must verify before the digest is assessed. A mismatch prevents access to
any payload. The report records both digests and their match status.

## Verify-only installation preview

`PreviewInstallation` and the host `plan-install` command reuse signature,
exact target/channel, minimum-installer and full payload checks. A valid
installer version is mandatory; a supplied current version must admit a strict
upgrade. Omitted current state is explicitly unknown, never proof of a pristine
device. Versions and targets are caller declarations, not device observations.

Even verified bytes produce status `refused`, authorization false, an empty
write list and logical payload destinations `unassigned`. G8 option B parks
target qualification; recovery, physical layout and payload format still need
review. There is no executor, device destination or physical write command.
Verification is point-in-time, not retained staging or installation authority.
Local verification records the directory and signed file identities before
reading, checks the original file at open, and checks the set again before
reporting success. This includes the source during a staging rehearsal and
the staged copies during readback. An observed replacement invalidates the
check even if the signed bytes still match. Run a fresh verification after
the bundle is stable.
CLI exits: 1 for input/structure/I/O error, 2 for failed verification or upgrade
prerequisite, 3 for verified bytes with installation refused. It never exits 0.

With `--verify-staging`, the optional `--staging-limit-bytes BYTES` sets a
positive payload limit for the host rehearsal. After signature, version and
other metadata checks, the tool sums the signed candidate lengths and the
signed fallback lengths when both bundles are supplied. A result over the
limit returns exit 2 before creating temporary copies or opening payloads.
The `staging_budget` report records the two subtotals, their sum and the
limit. Use a limit that leaves separate space for filesystem overhead and
other work on the scratch volume.

On Linux, macOS and Windows, staging checks the actual temporary filesystem
before opening either payload set. On Linux and macOS it rounds each signed file length to whole filesystem
blocks and checks the reported free file entries when the filesystem reports
a finite count. The paired rehearsal accounts for both bundle directories.
On Windows it checks the available bytes reported for the caller. A shortfall
or unavailable observation produces `staging_space_unavailable` and removes
the temporary directory. Filesystem overhead, quotas and concurrent allocation
can still cause a staged write to fail after this check.

## Opt-in strict-upgrade preflight

`InspectUpgrade` requires a valid caller-supplied current version, then checks
signature/schema/exact target/channel and the optional minimum installer before
comparing the authenticated release version. Equal/older releases return an
invalid, payload-unchecked report without reading payload files. Newer releases
still require full size/hash verification. Existing `Inspect` and
`InspectWithInstallerVersion` behavior is unchanged.

`VerifiedManifest.AssessUpgradePrerequisite` returns a copy derived from private
authenticated metadata, refusing nil/zero receivers and invalid versions. Its
optional `upgrade_prerequisite` report field is metadata-only, distinct from
`update_policy`, whose assessment still requires full artifact verification.
Neither field attests installed state, persists rollback protection, implements
recovery or authorizes installation. The signed manifest schema is unchanged.

## Strict manifest and bounded payload task contract (before implementation)

1. **Input/authority:** exact signed manifest bytes, already capped at64KiB;
   fixed schema1 root/artifact field spellings and required structure. The
   caller supplies the separate trusted key and exact target/channel. Reject
   case aliases, duplicates, null, malformed UTF-8/surrogates and wrong shapes;
   never infer trust from GitHub metadata or syntactic acceptance.
2. **Transition:** structural validation produces no partial VerifiedManifest.
   Preserve all signature/key/schema/target/channel/version/tag/hash gates.
   Regular payload reads are bounded by signed size plus one detection byte;
   reject changed opened size before hashing and short/long/drifting reads.
3. **Failure:** malformed signed input never reaches payload I/O or temporary
   GitHub payload staging. Structural diagnostics do not echo input fields or
   values. Read uncertainty does not retry or grant installation authority.
4. **Boundary:** existing host verifier and its GitHub caller only. No manifest
   schema, CLI option, trust-root, persistent rollback policy, device installer,
   firmware build, target privilege or hardware operation is introduced.
5. **Acceptance:** regression first demonstrates signed case-alias acceptance;
   strict root/artifact shape and encoding cases plus positive escaped-name
   controls, bounded read seam and real temporary files, actual HTTP fixture
   request counters. Run whole Windows host vet/tests and pinned Linux host
   vet/race before publication. No QEMU rebuild is required for host-only code.

## Evidence and remaining authority

The signed case-alias regression fails twice on the previous implementation:
Go accepts root/artifact case aliases and case-variant duplicate fields. The
fixed schema scanner rejects these before producing a VerifiedManifest; no
signature bypass is claimed. Complete Windows host vet/unit and pinned Go1.26.6
Linux whole host vet/race pass. Actual HTTP fixtures refuse seven malformed
signed variants after one manifest/signature request each and zero payload
requests. Positive escaped-key/whitespace controls still verify complete bytes.
Tests cover every root/artifact required/null field, bounded lists, wrong shapes,
duplicate escaped names, encoding, trailing/deep/oversized input and redaction.
A continuously producing reader is stopped at signed size plus one; existing
regular-file payload, size/hash, symlink and missing-file checks remain in force.

The earlier parser correction introduced no schema/signing/trust-root/CLI
change or device writer. A valid
report remains point-in-time integrity evidence with installation/hardware
authority false. Product trust provisioning, retained staged bytes, persistent
rollback policy, target transaction and recovery remain unimplemented.

## Unsigned metadata producer — M10.2c

`BuildUnsignedManifest` and the host `build-release-manifest` command prepare
deterministic manifest JSON from explicit declarations, payload names/
roles and a caller-supplied raw public key. They accept no private key, do not
sign and create no VerifiedManifest or installation authority. Caller source
commit, component versions, model and exact revisions are declarations, not
provenance or qualified compatibility. No defaults infer board compatibility.

The nightly QEMU research builder with an RC0 comparison emits schema 2.
The signature covers the SHA-256 of the entire comparison receipt in addition
to the source commit and artifact roster. Both local and GitHub admission
require the supplied receipt to match that signed digest before payload I/O.
Schema 1 remains available for releases using the original metadata.

Reuse all semantic/structural validators and bounded regular-payload hashing.
Admit at most16 explicit payloads/revisions, 1 GiB/member, 2 GiB/whole set and
64 KiB encoded JSON. Validate declarations/encoding before payload access;
preflight the complete size set and updated encoded size before any hash read.
Reject nonregular/symlink/missing/empty files, observed identity/metadata/root
drift and incomplete results. Sort copied revision/payload lists, measure every
size/digest, and emit complete bytes only after all checks. Read failures do not
retry; input payloads are never written. Observations do not exclude privileged
in-place writes, prove original build inputs or provide retained staging.

Actual CLI regression first reports the command absent, then passes. Existing
verifier round-trips fixture-only signatures over exact output while keeping
installation/hardware authority false. Windows whole toolkit vet/tests and
pinned Go1.26.8 Linux whole toolkit vet/tests plus producer/CLI race-count3 pass.
Actual Linux FIFO/directory-symlink refusal and kernel open/access observation
prove over-budget whole-set refusal before payload opens, with a positive read
control. Sparse disposable files allocate no GiB of data. No runtime API, guest,
firmware build, signing job, trust provision, release publication or device
transaction is qualified by these host-only tests.
