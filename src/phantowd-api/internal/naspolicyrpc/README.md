# Local desired NAS policy server

The internal Linux Unix-stream server borrows an initialized NAS Owner for
strict snapshot/commit with revision/consumer fences, root construction and
configured kernel peer UID. Bounded frames share a five-second operation budget;
idle follows cancellation; Owner filesystem/lock cancellation is cooperative.
Host tests use real Unix streams/store; only root construction has a host seam.
Channel loss never retries or closes the parent. No service activation follows.
The retained client checks its root peer and refuses further I/O after uncertainty.
Commit status 6 means the retained policy filesystem was read-only before
publication began. The stream stays available for snapshots and later
explicit commits. A review response after an uncertain write ends the stream.
The optional RC0 runtime status action returns six enumerated service bytes with
revision zero. Three service states in SMB, NFS and iSCSI order are followed by
their review reasons in the same order. Zero means no specific reason. A
storage reason requires the matching service to be in review. The original
supervisor reports this fixed snapshot from its owned lifetimes. An optional
seventh byte reports the bounded read-only update-trial status. The receiver
rejects an unknown label or extra bytes.
When the trusted boot plan admits an IPv4 trial owner, the same stream
carries an optional confirmation action. Its payload is four address bytes
and the 32-byte candidate digest. The authenticated HTTPS handler obtains
the address from the accepted TLS connection. The supervisor independently
checks the journal, address and port binding. The reply distinguishes an
applied confirmation, a refusal, a durable confirmation that requires
reconciliation and an unavailable owner. An ordinary trial refusal leaves
the retained stream usable for policy and service status.
The optional proposal action reads the approved address pair, digest, window
and trial phase. The start action uses the same fixed address-and-digest
request as confirmation. The supervisor checks its independent proposal and
starts the kernel lease only for a matching request through the old address.
The complete start request receives a twelve-second operation budget for
the Ethernet probe and journal write. Frame reception and the original
policy, status and confirmation actions retain the usual five-second
budget. An ARP conflict has its own refusal result.
Fixed ARM children test authenticated loopback HTTPS busy/CAS/readback through
the retained client and original root Owner, with independent parent verification.
The handler captures snapshot/commit authority once and never opens or closes it.
The API has an explicit Linux lookup/router opt-in. Physical network
qualification remains open.
[API contract](../../README.md)
