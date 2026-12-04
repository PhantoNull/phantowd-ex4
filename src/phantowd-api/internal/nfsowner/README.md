# NFS input preparation and experimental QEMU lifetime

On Linux, `PrepareInputs` joins the original NAS policy lease, identity lease
and mounted volume roster for one enabled NFSv3/TCP request. It owns a complete
roster lease and export-root pins. `Check` compares the exact request and
rechecks the original sources. `Close` releases the owned inputs after its caller
verifies service stop. The caller retains both borrowed leases through close.
`NewLinux` transfers the original inputs into one service Owner with a fixed
trusted runtime. The Owner checks inputs independently of the runtime and
requires verified stop and runtime closure before releasing storage. While
attached, the original handle refuses external checks, closure and transfers.
The caller keeps its borrowed policy and identity claims through closure.
The Linux registered NFS supervisor now acquires those claims from the
confirmed policy and identity owners. Its runtime checks the original protected
registry as well as the retained mounts during startup, health and closure.
Verified shutdown releases the service claims before the shared storage owner
can retire the roster. An empty export policy releases its claim without
opening a kernel or network runtime.
RC0 checks the complete combined plan and live Samba passdb at admission.
The same identity lease binds the Unix census and durable identity journals
from that observation. Later RC0 NFSv3/AUTH_SYS checks verify that native
fingerprint, the original policy lease, the mounted roster and each export
root. SMB verification continues to check the live passdb. This keeps repeated
Samba worker startup and code scans outside the NFS preflight, publication and
shutdown checks.
The Linux RPC component holds executable references for `rpcbind`, `mountd`
and `rpcinfo`. It starts `rpcbind` before NFSD and `mountd` after confirming
that NFSD is running. It checks both original processes and program readiness,
then reaps the process groups in reverse order before releasing the grants.
The managed binder requires an unused local socket and lock pathname on the
admitted runtime tmpfs. The shipped rpcbind creates a root-only Unix socket
and removes only its bound socket and lock inodes. The owner pins both and verifies the
connected peer PID and root credentials before NFSD starts and on health
checks. Closure requires the socket and lock to be absent. The disconnected
legacy QEMU constructor accepts the older mode for baseline overlays only.
`mountd` uses TCP on port 20048. Before publishing exports the runtime
matches the kernel listener inodes to the retained process and refuses UDP,
unexpected owned ports and foreign listeners on the mount port. The same
port must be free before startup and after shutdown. The appliance adapter
opens the fixed image executables and the NFSD mount in the local namespaces.
It ties the platform-selected address to one active Ethernet interface and
rechecks index, name and MAC during the service lifetime. The boot supervisor
supplies the endpoint selection, NFSD mount and client-quiescence authority.
The runtime builds its own nftables input table from the retained
IPv4 export client prefixes. It installs the table before opening ports and
checks the reserved ports for conflicts before and after table installation. It
checks the table, chain and ordered rules before publication and on health
checks. It permits TCP to the selected address from the selected interface
and sources, plus the local self-probes. It drops other TCP and all UDP on
ports 111, 2049 and 20048. RC0 includes lockd port 20049 in these same rules.
The table stays until verified service shutdown.
The RC0 profile includes nftables and its JSON dependency. The disconnected
QEMU API fixtures have an explicit QEMU-only constructor for existing base
images without nftables. To test actual packet enforcement with a Linux
kernel, run `sh support/test-nfs-firewall.sh /usr/sbin/nft` on a host with
user namespaces enabled.
The full ARMv5 peer runner opens the shipped nft binary and calls
`NewManagedLinux` with the real test interface. It requires the denied
peer to time out on all three TCP ports, the admitted peer to connect,
and a UDP packet to be dropped before the admitted NFS mount and write.
The legacy-base peer mode reports its export-policy scope separately.

The NFSv3 kernel also starts the Network Lock Manager (NLM) with NFSD.
In an isolated RC0 ARMv5 mixed-service boot, the four NLM sockets bound
dynamic ports for IPv4 and IPv6 TCP and UDP. A second guest showed that all
four sockets used the same port when assigned at boot. Its IPv4 rpcbind
registration confirmed program 100021 on that TCP and UDP port.
[Linux 6.18.55 NFSD startup](https://raw.githubusercontent.com/gregkh/linux/v6.18.55/fs/nfsd/nfssvc.c) ·
[Linux 6.18.55 lockd listener setup](https://raw.githubusercontent.com/gregkh/linux/v6.18.55/fs/lockd/svc.c)

The RC0 boot profile sets both NLM transports to 20049 before the NFS
owner starts. The owner checks that assignment, reserves the port with the
other NFS ports, and installs the filter before launching NFSD. It requires
all four fixed-port sockets and matching TCP and UDP registration from the
retained binder before publishing exports. It verifies the port is free
before retiring the filter. Quarantine drops it with the other NFS ports.
The fixture uses a `nolock` mount. Client locking and lock recovery still
need separate qualification.

The RC0 guard reserves status-monitor port 20050. It permits TCP and UDP to
ports 111 and 20050 from 127.0.0.1 to 127.0.0.1 through `lo`. The kernel
uses TCP for local NSM upcalls. The packaged daemon checks for a preceding
monitor with a local UDP portmapper lookup before it can register. Admitted
and unlisted network peers both hit the terminal drops on port 20050.
Quarantine removes the local exceptions with the other allow rules. The
normal ARMv5 fixture checks both local transports and peer denial.
[Linux 6.18.55 NSM transport](https://raw.githubusercontent.com/gregkh/linux/v6.18.55/fs/lockd/mon.c) ·
[nfs-utils 2.8.6 local statd probe](https://github.com/linux-nfs/nfs-utils/blob/nfs-utils-2-8-6/support/nfs/getport.c)

The RC0 build selects libcap for the nfs-utils capability-reduction path.
It requires the resolved option and linkage from both `rpc.statd` and
`sm-notify` before guest tests. The earlier configuration dropped the
monitor's user and group while leaving its permitted capability mask
populated. Actual process credentials and capability sets still need a
runtime check with an admitted monitor identity.
[Buildroot nfs-utils recipe](https://github.com/buildroot/buildroot/blob/2025.02.18/package/nfs-utils/nfs-utils.mk) ·
[nfs-utils 2.8.6 credential handling](https://github.com/linux-nfs/nfs-utils/blob/nfs-utils-2-8-6/support/nsm/file.c)

The RC0 command `--provision-rc0-nfs-state` creates the empty
`nfs-status` directory and the fixed `sm` and `sm.bak` roles on the
admitted ext4 state root inherited at FD 3. RC0 must be stopped with the
boot grant withdrawn. The boot and state locks stay held throughout
provisioning. The image reserves `phantowd-nsm` as UID and GID 465.
All three directories are private to that identity and remain under
the root-only state parent.

`--resume-rc0-nfs-state` completes a known empty stage or confirms an
already published empty layout after an uncertain rename. Preparation
checks the exact directory identities, owner, mode and ACLs before
syncing. Publication uses a no-replace rename and a parent directory
sync. Unexpected children, alternate mounts, symlinks, and populated
stages or final databases require review and retain their contents.
The normal ARMv5 boot fixture verifies these controls, and both clean
RC0 lanes require its exact receipt.

An admitted `nfs-status` directory opts this RC0 state root into managed
NSM. The supervisor retains the original directory and both children.
It refuses an interrupted stage or retained peer records before starting
the helper. An empty database can contain the original, well-formed state
counter from a clean drain. Unprovisioned RC0 state keeps its existing
NFS service path.

The RPC owner starts the pinned `rpc.statd` with its state descriptor
after rpcbind and before NFSD. Binder access changes on its retained
socket only, for the dedicated group during registration and deregistration.
The owner verifies restoration of root-only access, the original PID file,
the dedicated identity and capability sets, the owned transports and RPC
program before publishing exports. The live watchdog checks the original
monitor and directory and fences ingress on loss. After explicit client
drain, kernel shutdown precedes stopping the monitor. The monitor exits
and releases its pid file before the binder stops and the final port
census runs.

The ARMv5 fixture proves byte-range exclusion and reacquisition through
the managed monitor, then normal drain and refusal of a dirty database.
The [optional interruption campaign](../../../../support/QEMU-FAST-TESTS.md#managed-nfsv3-lock-interruption)
uses an actual client lock and synced write. A fresh server using the
same disks must preserve the real peer record, counter and data and
leave the NFS runtime absent on refusal. A second fixture keeps the original
client mounted while restarting the server and proves that a bounded
notification during grace reclaims its existing lock. The guest test
supplies the separately prepared counter and one copied peer record.
The product still needs a durable reconciliation and notification path
before it can admit a restart with retained peers.

The stopped-state command `--review-rc0-nfs-state --nas-installation-id ID`
uses the admitted ext4 state root on FD 3 and the independently confirmed
NAS policy on FD 4. It keeps the boot, state and policy locks while
inspecting the peer files. It checks the fixed UID and GID, original
directory roles, file mode and link count, canonical IPv4 peer filename,
Linux's loopback callback metadata and the peer's inclusion in the export
policy. The digest covers the exact records, their source roles, the
installation, policy revision, confirmed policy bytes and state counter.
The report gives counts and a digest without exposing the peer addresses or
NSM cookies. Identical reviews of the same state produce identical results.

A confirmed active-only roster reports `recovery-required` and the next
odd counter. A retained queue reports `notification-interrupted` and omits
the next counter. An exhausted counter requires review. Hostnames,
unexpected records, duplicate peers, changed policy and aliased state
cause the inspection to fail. The bounded review accepts at most 128
records on the managed ext4 layout. The QEMU interruption fixture verifies
the real vendor-generated record, byte preservation, both queue states,
independent approval and boot-grant exclusion.

The stopped-state command `--prepare-rc0-nfs-recovery DIGEST` uses the
same installation ID and descriptors. It rechecks the full evidence and
accepts the exact digest from a current active-only review. It builds
`nfs-recovery.json` in an unnamed inode on the admitted ext4 filesystem,
syncs the file, links the fixed role without replacement and syncs the
parent. The private root-owned file contains the policy and evidence
digests, both counters and copies of the validated records. Review and
preparation keep the original monitor state and database intact.

An identical confirmation settles the same intent file after a lost
response. A stopped review reports `recovery-prepared` only when the file
matches the current evidence byte-for-byte. An interrupted or conflicting
state requires review and keeps any saved copy. An existing intent fences
ordinary startup and offline monitor provisioning. The QEMU campaign
exercises a lost command response, no-replacement retry, preserved conflict,
startup refusal with an empty queue, and persistence across a further
abrupt guest stop and boot.

The notification owner opens the exact canonical prepared intent in a
retained private ext4 workspace. The journal binds its digest, peer
ordering and next counter to the Linux boot ID. Each peer receives a
synced, no-replacement attempt before the caller can send. Only the exact
live attempt can record a separate acknowledgement after the notifier
confirms the peer. Reopening preserves acknowledgements and uncertain
attempts. Both states refuse a repeat send. A journal from another boot
can be reviewed; a new notification round requires reconciliation with
a new counter. Unexpected roles and acknowledgements without attempts
require review.

The live-client QEMU fixture supplies the recovery workspace and grace
window and exercises this journal with the stock notifier. It requires
the specific peer acknowledgement, lock contention after reclaim and
ordinary release. A protocol acknowledgement reports receipt of the
notification. Kernel lock reclaim is checked separately in that fixture.
The ordinary boot fence covers the intent, journal and fresh workspace.
The same exact recovery grant can resume an interruption before the
delivery journal is bound. At that point the workspace may be empty,
contain a partial empty monitor stage, or contain the published empty
monitor. An empty delivery directory is valid only after the reserved
counter is durable in that monitor. The publisher checks this
footprint without writing and the supervisor verifies it again. The
new journal writer takes the exclusive lock and requires that there
are no entries before publishing its boot binding. A previous binding
continues through the prior-boot review path.

An explicit NFS-only boot grant binds the reviewed digest to the same TLS,
state, storage and NAS policy approval. The supervisor prepares a separate
ext4 monitor workspace at the intended counter, retains the original
database and starts the original NFS owner. It waits for the receipt in
the bounded startup window before emitting readiness. A failed delivery
triggers the retained owner's ingress quarantine and leaves the attempt
and original database available for review.

The ordinary RC0 notifier uses only the approved address and kernel
interface in the boot network namespace. A peer must be a recorded
unicast IPv4 address in that interface's directly connected subnet. The
socket binds the selected interface and source address and disallows
gateway routes. The notifier asks only that peer's port mapper for its
UDP NSM port and sends one notification using the retained server name
and next counter. It performs no DNS lookup. It requires a matching
transaction and accepted reply from the connected peer. That legacy
protocol acknowledges receipt without authenticating the remote host.
The startup budget is shorter than the admitted kernel NLM grace
window. Timeout or drift retains the journal and quarantine.
[Port mapper protocol](https://www.rfc-editor.org/rfc/rfc1833.html)
[Linux NSM notification handling](https://raw.githubusercontent.com/linux-nfs/nfs-utils/nfs-utils-2-8-6/utils/statd/callback.c)
[Linux unnamed inode publication](https://man7.org/linux/man-pages/man2/open.2.html)
[Vendor record format](https://raw.githubusercontent.com/linux-nfs/nfs-utils/nfs-utils-2-8-6/support/nsm/file.c) ·
[Linux NSM registration](https://raw.githubusercontent.com/gregkh/linux/v6.18.55/fs/lockd/mon.c)

After the authenticated drained stop request succeeds, RC0 verifies the
NFS owner closed and the new monitor has the confirmed counter and empty
queues. The supervisor confirms every acknowledgement from that recovery
boot and atomically publishes a receipt for the two monitor inodes and
the canonical intent. It moves the intent and journal into the private
workspace, exchanges the current and recovered monitor directories,
and renames the workspace to `nfs-recovery-archive-<original-counter>`.
Both ext4 parents are synced after cross-directory renames. Ordinary
startup can settle any persisted intermediate state using the same
confirmed policy, original records and verified journal. Settlement
sends no notification. If only the intent has moved, settlement checks the
journal against that intent in its original location before moving it. A
missing drain receipt or an uncertain delivery keeps the startup refusal and
preserves the journal in its current directory.

When the previous recovery boot stopped before this drain, withdraw
the grant and run the same stopped review with independent confirmed
policy bytes. The review requires the original intent, the original
monitor, the temporary monitor at the reserved odd counter, and a
valid delivery journal from a previous kernel boot. It returns
`retry-required`, aggregate outcomes and a digest over the proposed
successor. The successor covers both admitted peer sets, with the
latest retained record when a numeric peer appears in both. Its
counter advances past the reserved generation. Confirmation through
`--prepare-rc0-nfs-recovery=<review-digest>` publishes the private
`nfs-recovery-retry.json` role and returns `retry-prepared`. Repeating
the exact confirmation settles the same file. The old intent, journal
and both monitor trees remain intact during preparation.

Publish an NFS-only boot grant with that confirmed retry digest in
`nfs_recovery_sha256`. Publication rechecks the stopped policy and
storage grants and normalizes the peer union at the reserved state
counter. It seals both monitor inodes and rechecks the approved intent,
journal and interrupted monitor at their current locations before relocating
them. It checks the relocated copies before exchanging the normalized
monitor into the original slot and publishing the successor intent. If a
source has changed, adoption keeps the retained inputs in their current
locations. The archive
`nfs-recovery-retry-archive-<reserved-counter>` retains the displaced
original monitor, the prior shadow, intent, journal and confirmation.
The root stays fenced until the exchange and archive are durable.
The exact grant digest can resume the intermediate rename sequence or
reopen the same pending successor from its archive. Init then uses
the existing notifier, journal and drain at the later state number.
A same-boot journal, missing binding, retired temporary queue or
conflicting promotion requires review.

The ordinary Linux constructor `NewManagedLinux` composes the controller, RPC
helpers and export manager. It retains the explicit NFSD, namespace and
executable grants before startup, then sequences rpcbind, NFSD, mountd and
publication. It verifies readiness through all three components and verifies
client quiescence, an empty export table and stopped helpers before release.
RC0 reports preparation failures separately from startup failures. Startup
errors name the failed operation, such as starting mountd, verifying RPC
readiness or rechecking retained inputs. The serial diagnostic includes the
fixed operation and failure class. Startup budgets and review behavior stay
the same. A helper whose readiness probe outlives its budget reports a
deadline and goes through the ordinary startup cleanup.
The platform supplies namespace isolation, RPC socket isolation, network
exposure and the client quiescence check. The managed runtime creates fresh
root-only state on the appliance's original `/run` tmpfs. The shipped
`nfs.conf` directs nfs-utils 2.8.6 to that state for both exports and client
records. The runtime requires that exact configuration and refuses vendor
configuration or drop-ins that could redirect the helpers. Closure removes
only recognized state files after verified stop and refuses stale state on
subsequent construction. The guarded guest uses this constructor for both
lifetimes, checks the actual private tables and confirms the default tables
are untouched. It also proves that rejected partial admission unwinds before
a fresh admission with the same original inputs.
The Linux export component pins `exportfs` and takes the original candidate
from the attached input handle. It starts from an empty table and checks the
exact nfs-utils display of each generated client rule. After verified NFSD
stop, it removes only observed rules from its own candidate and verifies an
empty table before releasing the executable. Unexpected entries require
review and inhibit withdrawal.

Construction captures one typed candidate and fixed trusted backend without I/O.
Close serializes input/stopped checks before release; uncertainty retains review
without retry. Copied/absent handles refuse. Observe is historical, not health.
Startup has separate five-second windows for preflight, service start and
final readiness. The caller's deadline still bounds all three. All windows
are cooperative, and a backend must honor the context. The separate windows
keep both original identity checks in the startup path when the same
identity authority is backed by Samba.
Host tests cover closure/refusals/cancellation/exclusion; ARM checks memory-only
closure. A memory-only Start/Stop/Close lifecycle additionally verifies disabled
policy, partial-start settlement, cancellation and stop-before-release. Accepted
stop uses an independent five-second context; uncertainty retains review without
restart. Check serializes fresh input/probe/input observations for running or
disabled memory lifetimes. Failure retains review; only a running lifetime
attempts one independent stop. Restoration cannot retry cleanup or release.
The guest checks healthy and input-loss lifetimes; the smoke driver requires one
exact receipt. These sequential observations are not continuous health.
The fixed guest adapter joins original NAS-policy, identity and storage leases
to real NFSD. Both initial planning and running checks read the same policy
claim; operations cannot substitute a configuration. A valid desired update is
refused while the server runs and after stop until verified close releases it.
The client reads over NFSv3/TCP and gets server-side EROFS on creation. Activation
and refused updates leave the stored document unchanged; the parent can publish
a new desired revision after NFS closes. A second explicit lifetime acquires
fresh claims from the same policy/identity/storage Owners, applies saved revision2
and verifies real client read, fsynced write bytes and UID/GID at both views.
Calls on the old closed Owner refuse without disturbing the new server.
The consumer releases its claims; the parent retains the shared Owners and
dataset until both lifetimes have verified stop/close. Only then does the parent
remove synthetic data and close its authorities. This is never an automatic
restart after a failed or uncertain lifetime.
Guest failure reports preserve the nested lifetime's phase and distinguish
deadline, cancellation and parent-context completion without printing private
cause text.
The policy is synthetic guest state: this does not qualify product boot
provisioning or this composition across reboots.
Bracketed owner observations do not establish atomic three-owner admission.
No polling supervisor, HTTP or product activation exists.

Linux `ExportRoots` separately captures original-lease directory metadata
and retains uncertain construction/closure. Native refusal/privacy/model tests
and a guarded ARM fixture cover mixed roots, whole-volume capture, missing and
symlink refusal, parent-close exclusion and replacement/restoration review.
Known disposal after path drift is not uncertain-close recovery; real close
failure injection and the complete fault matrix remain unqualified. Source
capture exposes no descriptor getter; the fixed guest adapter owns protocol
activation separately.
