# Revocation: design specification

Scope: final member workspace-key certificates (`wkspKey`) only.
Transport: the workspace's existing boot SVS-ALO group.
Persistence: ndnd's explicitly configured, separate revocation store.

This specification covers local authentication, storage, enforcement, member
removal, and retry handling. [Fast-join](fast-join.md) describes the bootstrap
credentials. Ephemeral certificates expire naturally and are not revocation
targets in this revision.

## 1. Goals and boundaries

MLS removal changes the group encryption state. It does not invalidate the
member's NDN signing certificates. Ownly therefore retains and distributes
owner-signed records for the exact final certificates issued to a removed member.

The implementation must:

- authenticate and authorize records before storing them;
- retain accepted records without waiting for the target certificate;
- retain the complete certificate wires observed from every owner device,
  including expired certificates and multiple keys or versions;
- check durable revocation state during certificate validation and signer selection;
- separate local installation from publication and preserve failed work for retry;
- keep membership decisions in Ownly's replicated invitation state; and
- retain revoked certificates as evidence, without selecting them for active use.

There is no legacy-store migration or backward-compatibility path for the
revocation store or issuance catalog. An old keychain-backed record is not
imported into the new store. No history-completeness claim is made for workspaces
created by earlier implementations.

Personal identity, owner operational, pre-certificate, and fast-join ephemeral
certificates are not revocation targets in this revision. Network discovery of
missing revocations and SecurityConfig reshoot/fetch are also excluded.

## 2. Responsibility and authority

| Layer | Responsibilities |
|---|---|
| ndnd | Generic record codec, exact name conversion, immutable storage, enumeration, public-key binding, effective-revocation checks, trust validation, signer filtering |
| Ownly Go | Workspace-relative target policy, owner publisher and signature checks, authenticated certificate intake, local installation, signed-wire outbox, applied sync checkpoints |
| Ownly invitation manager | Admission decisions, master-device coordination, MLS removal, replicated membership decisions, reconciliation of late certificates |
| UI | Stored/effective status and structured failure reporting; no independent trust cache |

The workspace anchor signs final member certificates. Owner operational
certificates have identity `<workspace>/32=owner` and chain to that anchor.
The owner credentials authorize a revocation. They are not a special
"master certificate": the master-device role coordinates application operations
and MLS through the existing owner-control document.

A valid ordinary member signature is insufficient. The outer boot publication
must have publisher `32=owner`, and the embedded signed record must independently
validate through the owner rule. Verifying only the outer ALO object is not enough.

The threat model includes malformed records, member-signed records, forged
publishers or signatures, cross-workspace targets, conflicting replays, unavailable
storage, and reordered certificate/record receipt. It does not protect against
a compromised authorized owner, same-origin script compromise, or destruction
of local storage. Revocation propagation is eventual, not a claim that an offline
device already knows a removal.

## 3. Record wire format and exact naming

`security.RevokeCert` produces a signed NDN Data packet. Its content retains the
existing ndnd format:

| Type | Field | Encoding |
|---:|---|---|
| `0xC9` | Timestamp | required NNI, Unix milliseconds |
| `0xCB` | Reason | required NNI, 0–255 |
| `0xCA` | PublicKeyHash | required, 32-byte SHA-256 |
| `0xCD` | NotBefore | optional NNI, Unix milliseconds |

The hash covers the certificate's public-key **content**, not the full certificate
wire. Missing or duplicate required fields, invalid NNI lengths, malformed lengths,
unknown critical fields, and out-of-range values are errors.

For a certificate:

```text
/<identity>/KEY/<key-id>/<issuer>/v=<version>
```

the record name is:

```text
/<identity>/REVOKE/<key-id>/<issuer>/v=<version>/<issuer>
```

`CertNameFromRevocationRecordName` reconstructs the exact target, including its
issuer and version. Certificates sharing a public key are not interchangeable
targets. There are no hash-only aliases.

An Ownly final member certificate has this shape:

```text
<workspace>/<full-personal-member-identity>/KEY/<key-id>/anchor/v=<version>
```

For example:

```text
/ndn/alice/research/ndn/ucla/bob/KEY/key-a/anchor/v=42
```

Here the workspace is `/ndn/alice/research`, not a literal `/wksp/` marker, and the
member is `/ndn/ucla/bob`. The classifier uses the actual workspace prefix,
component types, complete suffix, and supported identity depth. Owner keyword
identities, other issuers, empty components, malformed versions, extra suffixes,
and unrelated workspaces are rejected.

Member removal uses reason `9` (`privilegeWithdrawn`). Manual key-compromise
records use reason `1`; an omitted cutoff defaults to the certificate's validity
start. Reason labels do not change the enforcement rule.

## 4. Dedicated persistent store

The ndnd interface is:

```go
type RevocationStore interface {
    Insert(enc.Wire) (bool, error)
    Get(enc.Name) (enc.Wire, error)
    List(enc.Name) ([]enc.Wire, error)
    Check(ndn.Data) (*revocationtlv.RevocationRecord, error)
}
```

`Insert` checks structure and retains the original signed wire. Authentication and
publisher authorization are caller preconditions; it does not perform them.
Its result distinguishes a new insertion from an identical replay.

`Get` returns the original wire by exact record name. `List` enumerates records
under an NDN component prefix, including records whose certificates have never
been observed. Neither depends on private keys, certificate caches, or
version-normalized keychain lists.

`Check` derives the exact record name from the certificate, reads that record,
checks name and public-key content, and applies NotBefore. A storage error,
malformed stored record, or name/hash mismatch is an error, not "not revoked."

The memory backend is thread-safe and non-persistent. The native backend uses a
caller-owned, dedicated Badger database and explicitly flushes acknowledged
inserts when synchronous writes are disabled. Multiple native store instances
may share that database handle, but its keyspace must not contain keychain or
unrelated data. The JavaScript backend awaits its insert/get/list promises;
atomic immutable insertion applies across browser connections to the same database.

Ownly supplies the JavaScript backend with the `records` table in
`ownly-security`, separate from the keychain/public-packet store. The same
application database has distinct certificate-evidence and publication-outbox
tables. These tables do not participate in ndnd's generic revocation lookup.
The headless Node runtime supplies the same interface using its existing SQLite
runtime, with a dedicated `ownly-security.db`, atomic immutable inserts, and
synchronous durable writes. It does not depend on IndexedDB being available.

Ownly calls `SetRevocationStore` before starting clients. `InsertRevoke` and
`CheckRevoke` are delegates, not keychain storage operations. An unset store
disables enforcement for other ndnd consumers; Ownly requires a configured store.

Browser operations run in goroutines that can await promises. Synchronous
keychain initialization is not changed into an awaiting operation.

## 5. Incoming record flow

```text
validated owner ALO publication
  -> parse embedded signed Data and strict record body/name
  -> reconstruct exact target and check workspace/member structure
  -> check outer owner publisher and embedded owner key identity
  -> validate actual embedded Data through the revocation trust-schema rule
  -> await immutable insertion
  -> emit one installation event only for a new insertion
```

The LVS rule names revocation records directly:

```text
#user_revoke: #owner/wksp/#user/"REVOKE"/_/"anchor"/_/"anchor" <= #owner_cert
```

The `wksp` identifier is a pattern variable. The validator does not substitute a
fabricated boot-publication name. Historical owner signatures use the existing
signature-time validation flow; their signature times must fall inside the
signer's validity interval, including each certificate in the chain and a
self-signed root when that root is validated. Signature time is signed by the
issuer, not supplied by a trusted timestamp service. This check does not prevent
an authorized signer from backdating a statement.

Receipt does not fetch the target certificate, compare its hash, or wait for it.
An authenticated owner statement can be retained before its target is available.
There is no "pending certificate" record state. When the certificate is later
considered, ndnd binds its exact name and public-key content to the stored record.

A hash mismatch leaves the signed evidence retained and blocks use of the
mismatched certificate. It is not silently reclassified as absent or exempt.

## 6. Effective revocation, NotBefore, and replay

The existing ndnd NotBefore rule is preserved:

- Without NotBefore, the exact matching certificate is revoked.
- With NotBefore, a certificate signature time strictly earlier than the cutoff
  is exempt.
- A signature time equal to or later than the cutoff is revoked.
- A certificate without a signature time receives no exemption.

The record Timestamp is not a latest-write-wins ordering field. NotBefore is a
cutoff for the target certificate's signature time, not a timer that postpones
record installation. This format does not add a record NotAfter or expiry.

Identical signed-wire replay is a no-op. Different wire under the same
deterministic record name is `ErrRevocationConflict`; the first wire is immutable,
even if the new record proposes another reason or cutoff.

An authenticated conflicting publication is rejected terminally and does not
block later applied synchronization progress. A local request with a different
reason or cutoff reports the conflict instead of silently substituting the first
record. If remote receipt wins a race with local insertion, the losing local
publication is reported and retired from the retry outbox without publishing it.
The accepted signed record remains unchanged. An outbox-retirement write failure
keeps that cleanup queued and is reported separately.

An existing immutable but ineffective record cannot be counted as successful
member revocation. The API reports that exemption instead of overwriting it or
queuing a replacement. Explicit reinvitation is a separate admission action;
it does not delete old records.

Reinvitation must not reuse a known revoked or expired final certificate's key.
The joining device creates a fresh key and pre-certificate when retained evidence
shows that its existing key is ineligible. An owner refuses to reissue from an
old pre-certificate under that key and requests a new pre-certificate. This rule
uses observed certificate evidence; an unseen target record does not create a
key-wide ban or predict a certificate.

## 7. Certificate evidence and active eligibility

Local issuance and certificates received from other owner devices use the same
authenticated intake path:

1. Classify the exact final member name relative to the actual workspace.
2. Resolve and authenticate the workspace anchor, not an owner operational key.
3. Verify the final certificate's signature and issuance time against that anchor.
4. Await immutable retention of the exact name and original wire in the catalog.
5. Check durable revocation state and the current membership decision.
6. Validate the complete historical signing chain and activate only an eligible,
   currently valid target certificate.

Expiration is not a reason to discard evidence. The catalog retains every
observed key/version and supports enumeration without the corresponding private
key. Expired or revoked evidence does not become an active signing credential.
Certificates are not deleted or described as "demoted."

With a revocation store configured, a cached descendant is not sufficient proof
that its issuers remain authorized. ndnd revalidates its retained exact chain
against current revocation state. Learned anchors must also reestablish that
chain; explicitly configured trust anchors remain a caller trust decision.
Trusting a root key name does not authorize different public-key content under
that name. A presented root must match the pinned key material. Cached CertLists
retain the original signed wire and are authenticated against the current anchor
on reuse; fetched lists without signature coverage are rejected. Signature-time
validation also checks the CertList timestamp against its signing anchor.
Signer selection checks the locally retained chain without fetching missing
certificates and fails closed if evidence is unavailable or storage fails.

Final certificates never pass through the personal-identity importer and never
become personal trust anchors. A piggybacked identity in a boot-join request must
match the full joining member and cannot claim the workspace namespace.
Peer-identity publications must come from an owner.

Restoring the catalog rechecks eligibility. Certificate receipt never inserts an
invitation profile or clears a removal marker. If the membership manager is not
ready on an owner device, the certificate remains evidence without activation.

## 8. Admission, removal, and owner devices

The invitation manager owns the admission decision. Go awaits its boolean
authorization before importing a boot-join identity or issuing a final certificate.
Missing, failed, denied, or non-boolean decisions stop issuance. The boot publisher
must match the complete member identity.

The boot join names its pre-certificate with an implicit SHA-256 digest. The
owner fetches the exact Data name and version used by the packet store, then
checks the original full name against the received wire before authorization or
issuance. A different wire under that version is rejected.

MLS admission requests also bind the requested account to their authenticated
publisher. The owner publisher maps only to the workspace owner account;
ordinary publishers map to their full personal account. An owner-recovery
request must originate from the owner, but its designated recovery helper may
be an ordinary member. The helper's valid Commit and Welcome publications are
not incorrectly restricted to the owner publisher.

Admission and member removal are serialized in the invitation manager. A Go
membership lease prevents owner-side issuance from overlapping removal. MLS
key-package admission uses the same upper-layer coordination. Cryptographic
owner authority remains separate from the application's master-device check.

Before removal changes MLS, Ownly checks owner credentials and enumerates the
persistent issuance catalog. Enumeration failure is not an empty success.
Targets include expired certificates and certificates from other owner devices.
A member with no live MLS leaf still has all retained final certificates revoked.

For MLS removal, Ownly persists a retry record containing the original commit and
an OpenMLS recovery snapshot before merging the pending commit. The merged
snapshot is then retained. If a later state write, key rotation, or publication
fails, restart recovery resumes that removal instead of applying it twice or
claiming rollback. New admissions, incoming MLS transitions, and owner-control
changes are blocked while that removal remains incomplete.

Incoming Commits and Welcomes, and locally generated admission transitions, use
a separate durable transition journal. It retains the post-transition OpenMLS
snapshot, group/session identity, source publication, and any original outgoing
Commit and Welcome bytes. If the journal write fails, the in-memory mutation is
rolled back to its prior snapshot. After the journal commits, retries and startup
recovery finish that exact transition rather than applying it again. The journal
is cleared only after state persistence and required publications succeed;
competing membership operations remain blocked until then. Successfully applied
duplicate Welcomes for the same or an older epoch are idempotent.

An admission also retains an exact-source completion receipt before its journal
is cleared. The receipt binds the authenticated publisher/boot/sequence tuple,
invitation reference, original KeyPackage, resulting session, and outgoing bytes.
If application succeeds but the transport checkpoint write fails, restart can
acknowledge that same reference without fetching its blob or adding the member
again. A conflicting reference under the same source is rejected. A fresh source
is evaluated normally; this is not an identity-only replay filter.

Owner-published reset and self-removal references have write-ahead terminal-action markers and
completed-reference receipts. These destructive commands require an authenticated
owner publisher before any marker or receipt is written. Persisted terminal
evidence is checked against that same authority rule. Recovery finishes a pending
action before allowing
new admissions. A receipt already committed before marker cleanup prevents the
destructive effect from running again. Replayed old removal/reset references
therefore cannot erase a later explicitly rejoined MLS group. The initial action
decision is retained, including a master's ignored reset, rather than being
reinterpreted after a role change. UI revocation notification follows durable
completion.

The separate directed `MLS_RST_REQ` endpoint is disabled. Its incoming Interests
were not authenticated; a signed response did not authorize the request. Ownly
does not register that route, and the registration and sending APIs reject calls
without invoking callbacks or sending requests. Explicit local reset remains
available on the master owner device. Remote reset requires a separately
designed authenticated-request protocol before it can be enabled again.

The owner-only invitation document carries the membership profile, removal
marker, and master-device state. Local removal awaits durable document persistence;
failed membership publications retain retry work. Incoming critical callbacks
must finish successfully before synchronization progress is committed.
Later invitation updates merge with queued updates rather than replacing them.
Fast-invitation resends use the same serialized membership boundary and require
a currently authorized invitee; they do not silently re-admit a removed member.

An invitation leaves replicated membership unchanged until invitation generation
and publication succeed. The local admission guard remains closed until the
membership decision is durably saved. Failed saving is retried through the
serialized membership queue. A saved admission whose membership publication
fails is reported as partial completion, not rolled back after another device
may have observed it. Invitation synchronization retains the publication intent
before saving update history and restores queued intent before callbacks start.

A late final certificate is retained as evidence. If the replicated membership
decision still says the member was removed, the master queues an exact-certificate
revocation. Followers retain the evidence; becoming master triggers reconciliation.
Failures before the signed-wire outbox exists are retried from catalog-derived
work while the member is still removed and the device is master. Once installed,
the durable outbox owns publication retry. An existing effective record already
enforces the target; an immutable ineffective conflict is reported for owner
action rather than retried as a recoverable storage failure.
If the member has been explicitly reinvited, that is a new admission decision,
not a certificate arrival restoring membership.

This is not a generic identity-wide ban in ndnd. The issuance catalog describes
observed certificates, not a prediction of unseen certificates. Its local count
does not prove that every offline owner device has already delivered its history.

## 9. Local installation and publication retry

For each target, Ownly selects an owner operational signer explicitly through the
owner discovery rule. A missing or unusable owner key fails closed; there is no
fallback to a regular member signer.

The signed record is constructed once. Ownly retains that wire in the durable
outbox, installs it locally, then publishes those same signed bytes to boot ALO.
Installation does not depend on ALO self-delivery.

An insertion failure leaves the signed work queued and reports `installed: false`.
An ALO object-commit, checkpoint, or outbox-completion failure reports the partial
state and preserves retry work. Retries validate and reuse the original wire.
They do not regenerate a Timestamp or replace an immutable record.
The active owner session retries its outbox periodically and after startup.

`published` means the local ALO object and synchronization checkpoint were
committed successfully. It is not a peer acknowledgment or proof of remote
delivery. Offline dissemination remains the transport's responsibility.

Final-certificate publication retries similarly reuse retained issuance evidence
instead of skipping the join or issuing another version merely because the first
publication failed.

## 10. Checkpoints and failure recovery

ALO's fetched cursor is not an application-commit cursor. Ownly keeps an applied
frontier per publisher and boot epoch. A later successful publication cannot
checkpoint past an earlier failed critical write. Successful retries close the
gap; a restart reloads the last durable frontier and refetches the unapplied range.
An idle retry also persists deferred checkpoint state after storage recovers;
recovery does not require another incoming publication. Successfully drained
encrypted entries are removed from the failed-application retry set.

MLS epoch order is distinct from publisher sequence order. A future-epoch
reference is queued while the rest of its batch is inspected, so an available
earlier commit can unlock it. Remaining gaps stay unapplied. Malformed session
identifiers are rejected individually rather than starving later valid entries.
A Welcome for a different group cannot replace an active group; an authorized
reset or explicit local recovery must first clear that state.

Owner devices share the publisher label `32=owner`; their boot epochs must still
be treated separately. Only the local producer's current epoch can advance from
a successful local object commit. A fresh producer epoch on restart prevents
overwriting objects committed after the previous checkpoint.
Bootstrap times use Unix seconds, as required by SVS v3. A same-second restart
advances beyond its persisted epoch. An epoch beyond SVS's one-day future limit
is an error; it is not published as an unusable state vector.

A compressed history snapshot advances its covered prefix only after every
retained entry has been applied. Retry queues are bounded. Exhaustion freezes
progress and leaves the durable cursor behind for restart/refetch; it does not
silently mark dropped work as applied.

| Failure | Behavior |
|---|---|
| Malformed name/TLV or wrong target | reject without record insertion |
| Member publisher or signer | reject before insertion |
| Invalid embedded signature or unavailable validation chain | no insertion; log validation failure |
| Identical replay | no new insertion or duplicate installation event |
| Conflicting wire | retain the first record; report conflict |
| Record/catalog/backend error | fail closed; report the error and retain retry work where available |
| Zero eligible certificates | report zero explicitly; do not claim complete certificate revocation |
| MLS already merged, later failure | report committed partial completion and retain the removal retry |
| Local record installed, publication failed | keep local enforcement and the original publication wire |

## 11. API and UI reporting

`knownRevocations()` uses `RevocationStore.List`, not the private-key list or the
issuance catalog. The optional certificate lookup affects only the displayed status:

| Status | Meaning |
|---|---|
| `unobserved-certificate` | accepted record stored; target evidence not yet available |
| `effective` | exact observed certificate is revoked |
| `exempt-by-not-before` | observed certificate predates the record's cutoff |

Storage or binding errors are reported, not rendered as an exemption.
Go emits one `on_cert_revoked` event after a new durable insertion; the TypeScript
bridge invalidates the scoped UI view. There is no second TypeScript trust cache.

The single-target publication result includes record name, local installation,
effectiveness, publication, pending retry, and error text. It identifies an
immutable conflict separately from recoverable queued work. The member-removal
result includes eligible targets, effective installed revocations, published and
queued records, individual failures, enumeration/credential failures, membership
persistence, and whether MLS removal has already committed.

A zero-target or partial result is not unconditional success. The UI does not
describe an ineffective immutable record as revoked or imply rollback after an
MLS commit.

## 12. Test ownership and verification

ndnd owns codec, naming, hashing, immutable insertion, exact-version behavior,
native and JavaScript persistence, reopen, backend errors, concurrency, trust
validation, and revoked-signer selection tests.

Ownly owns target scope, owner authorization, authenticated certificate intake,
historical retention, local publication without self-echo, awaited admission,
membership coordination, structured removal outcomes, and applied checkpoints.

The browser suite runs actual Go WASM, OpenMLS WASM, and IndexedDB. It includes
record-before-certificate receipt, rejection before storage, aborting writes,
manager reconstruction after committed removal or a journaled MLS transition,
failed-write retry without duplicate admission, revoked-key reinvitation,
expired/multiple-version evidence, late-certificate reconciliation, and
page-reload enforcement. A two-client regression also runs real NDN engines and
boot/root ALO over a loopback-only ndnd forwarder. It checks fast-join certificate
issuance, catalog enumeration, delayed DSK retrieval, revocation delivery,
persistent enforcement, and revoked-signer rejection. Focused tests cover early
NACKs, invalid DSK signatures and response shapes, failed response transactions,
and cancellation of delayed responses when the service stops.
Native tests also exercise concurrent request scheduling, cancellation, and
shutdown waiting for an active response. The response uses the workspace key
captured when the request was accepted.
Concurrent shutdown calls wait for the same completion. DSK retrieval bounds the
caller's wait to 15 seconds. If a client backend remains blocked, Ownly retains
one retrieval worker and rejects overlapping attempts until it finishes; the
client API does not provide cancellation of an unresolved backend operation.

The network test supplies synthetic bootstrap credentials and admission decisions
and omits the external repo. It does not claim public-testbed enrollment, full UI
coverage, or cross-machine synchronization. The local forwarder produces a timeout
for an unavailable route; the NACK regression exercises the client's callback
path separately.

Development and production builds compile the Go WASM and copy the matching
Go runtime before Vite runs. CI configures the Go version from `ndn/go.mod`.
This prevents a passing frontend build from silently retaining an older Go binary.
CI runs the native Go checks, Vitest coverage gate, and browser suite against a
writable copy of the ndnd dependency pinned by the module file.
The production browser check serves the built Vue application and tracked WASM
in two isolated profiles, verifies initialization and page reload, and directs
router discovery to a loopback forwarder. It sends no authentication requests
or telemetry to external services. It complements the issuance/removal tests;
it does not claim to exercise public-testbed enrollment.

Run `npm run test:browser:production` after building the application. Both browser
commands require `NDND_CHECKOUT` to identify the pinned ndnd source. Verification
must disable developer Go workspaces and overlays so the module pin is tested.

Run the frontend build, ESLint, `vue-tsc`, Go WASM build, full Go tests, `go vet`,
Vitest, the configured coverage gate, focused ndnd tests, native race tests, and
browser suite. Do not replace missing browser coverage with native Go results or
describe a baseline upstream race failure as passing.

## 13. Deferred work

- SecurityConfig reshoot and network fetch/discovery of missing revocations.

The current scope assumes application delivery of all revocation records.
Ephemeral certificates expire naturally. Explicit ephemeral retirement and
legacy-store or issuance-catalog migration are excluded from this revision.

Owner-device membership consistency remains in Ownly's upper layer. Revocation
storage does not introduce a separate membership protocol or predict certificates
that an offline device may issue.
