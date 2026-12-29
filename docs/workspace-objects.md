# Encrypted binary files and owner snapshots

Each binary revision and each owner snapshot has a fresh content key (CK). A single workspace key encryption key (KEK) wraps CKs in each MLS epoch. Sync uses a separate exporter. The workspace retains old keys for recovery. [Historical forward secrecy](#forward-secrecy-for-history) still requires key retirement.

The owner joins root and all projects in the background, including projects discovered later. Ordinary members start with root and join projects as they open them. A project stays subscribed for the rest of the workspace session. Only the master owner device publishes snapshots. The owner can go offline between operations. Writers can edit while snapshots are being captured.

Ownly borrows named keys from [NDN NAC](https://named-data.net/publications/zhang2018nac/). [NAC v2](https://docs.named-data.net/NAC/latest/spec.html) allows distinct CK and access-manager prefixes. Encrypted content points to a CK prefix, and the wrapped CK name includes the full KEK name after `ENCRYPTED-BY`. The file, CK and KEK need not all have the same immediate prefix.

Ownly uses a distinct wire format. The signed file header identifies the original wrapped CK. Members derive the KEK locally from MLS. Project subscriptions control retrieval while workspace membership controls access.

## Names and routing

Let `G` be the project prefix `/<workspace>/<project-id>` and `R` the workspace root group `/<workspace>/root`. The suffix `K` is `CK/<ck-id>/ENCRYPTED-BY/<mls-group-id>/v=<epoch>`.

| Signed Data | Example pattern | Sync group carrying BlobFetch |
| --- | --- | --- |
| Binary file revision | `G/FILE/<file-id>/v=<time>` | Project |
| File CK, project snapshot CK or individual replacement | `G/K` | Project |
| Project snapshot | `G/SNAPSHOT/<object-id>/v=<time>` | Project |
| Owner batch of wrapped file CKs | `G/CK-BATCH/<batch-id>/v=<time>` | Project |
| Workspace metadata snapshot | `R/SNAPSHOT/<object-id>/v=<time>` | Root |
| Metadata snapshot CK | `R/K` | Root |

The stable file name is `G/FILE/<file-id>`. Its file ID is the same ID that the project directory uses for its Y.Doc. Editing or renaming the file preserves this ID. Recreating a deleted file at the same path gives it a new ID. The project Yjs state selects the current revision. Each file version uses a Unix timestamp in nanoseconds. The writer uses the current millisecond and randomizes the sub-millisecond digits. It increments the previous value if the clock stalls or goes backwards. This keeps versions distinct within one running client. Independent writers can still pick the same timestamp for the same file, although randomization reduces that risk.

The NDN signature identifies the writer. The workspace trust schema accepts shared file and CK Data signed by an owner or a certified workspace member. The reader also checks the [signer binding](#authorizing-cks).

### Who can publish a BlobFetch

Ownly sends a named `BlobFetch` only for Data the sender can serve. `SvsProvider.publishNamedBlob` waits for local production of the complete signed object before submitting the command. The Go bridge checks the name and local segment zero. That check alone cannot establish completeness or network reachability.

| Ownly caller | What the sender serves |
| --- | --- |
| File writer or snapshot owner | The new encrypted object and its wrapped CK |
| Owner rewrapping a file | The batch or individual replacement. The existing file stays at its original name and is never announced again by this operation. |
| MLS protocol blob publisher | A locally produced object under its own `32=blob` prefix |
| Boot invitation or DSK response | The command embeds the signed Data directly. There is no fetch by name. |

File versions travel in encrypted Yjs updates. The owner announces snapshots and late file-key wrappings directly in encrypted `ObjectRef` publications in the same Sync group. SVS sequence numbers belong to those Sync publications. The repo sees the names, sizes and stable file IDs, and can link revisions even though file paths stay encrypted.

### Forwarding hints for files, snapshots and keys

Ownly uses the existing publisher prefix for delivery. It creates no file routes or local file route index. For a file written by Bob, the first repo Interest looks like this.

```text
Name            G/FILE/vM9wPAq3wGf7uK4kAQoEA/v=1798353001001234567/seg=0
ForwardingHint  G/ndn/bob/t=1798353000
```

Ownly sets `BlobFetch.Name` to the exact object version and `BlobFetch.ForwardingHint` to the writer's current SVS Data prefix. The optional field contains one Name in experimental non-critical TLV `0x1BC`. Shared CKs, snapshots and project CK batches use the same mechanism. MLS blobs already use the sender’s prefix and omit the hint.

The repo reads the command identically on live delivery and history replay. It never constructs a hint from the Sync publisher. The object name must be in the Sync group. Missing hints and hints outside the group's descendants use ordinary routing. The repo persists an accepted hint with the pending job before advancing the checkpoint. It uses that hint for all segments and alternates hinted and ordinary attempts after failures.

If a second command supplies a different valid hint for a pending object, the repo saves it and uses it on the next hinted attempt. It keeps one download per name. A command without a valid hint leaves the pending hint intact. A failed cleanup write retries without downloading the object again.

Readers try the ordinary file name first, then use the original writer’s serving prefix from the Yjs reference as a hint. The owner’s later wrapping cannot change this source. A routing hint does not change the file name or authorize a signer.

For snapshots, readers try the exact name first, then use the owner's serving prefix from the encrypted announcement, even when a peer relays it during SOS. Snapshots require the owner's signature.

Ownly includes its compiled trust schema and anchors in the security configuration referenced by each `SyncJoin`. The repo uses the group's active schema to validate fetched Data. The writer's serving prefix must remain reachable until the repo has a complete copy or can fetch one from another source. See the [NDNd dependency](../ndn/go.mod) and [repository protocol](./history-verification.md#61-repository-protocol).

### Latest-version discovery in the repo

An Interest with both `CanBePrefix` and `MustBeFresh` asks the repo for the highest numeric version stored directly under the prefix. Both `/report/v=8` and `/report/v=9/seg=3` qualify. The latter wins even if segment zero is missing. When segment zero exists for the winning version, the repo prefers it. The reply preserves the original signed Data.

Ownly publishes segmented file versions. Inline BlobFetch can also store unsegmented Data. The object client accepts a direct unsegmented version in a `NoMetadata` discovery reply.

Discovery makes no completeness check and requires no RDR metadata. With no direct version match, ordinary prefix matching applies, including for names that can return a CertList. Other flag combinations retain their usual behavior. Ownly continues to request the exact file versions announced through Sync. A discovery reply alone cannot establish that the full version is available or that another replica has no newer version.

### What retries cover

The repo retries accepted BlobFetch jobs. Publishing a command does not confirm replication. The file, wrapped key and Yjs directory update travel separately. If the writer disconnects after the repo stores the file and key but before it receives the directory update, other devices may need the writer to reconnect before they can see the file.

The master owner separately retries incomplete rotations after 30 seconds, on project updates and when reopening a project. It saves the sealed job before sending and checks the latest file revision again before publishing. A retry uses the same signed packets when the local name, signer and content match. After a restart in the same MLS session, the owner reuses the saved batch name. Each new snapshot includes the owner’s current serving prefix as a forwarding hint.

## Publishing and reading a file

The writer generates a 32-byte CK and publishes its 60-byte AES-256-GCM wrapping. The signed v3 payload starts with an NDN TLV header (`0x80`) containing a 16-byte CK ID (`0x82`), the MLS group ID bytes (`0x84`) and the epoch as a non-negative integer (`0x86`). AES-256-GCM uses a random 12-byte IV followed by ciphertext and a 16-byte tag. Authenticated data binds the role, scope, document ID, exact revision name, CK ID and session. Rewrapping changes only the CK envelope.

The project directory uses each file’s document UUID as its key. If two devices independently create files at the same path, both files survive. The lowest UUID keeps the path and the other files get numbered suffixes such as `draft (conflict 1).txt`. Edits to the same file share its document and revision history.

The Yjs `blobs` entry records the name, time, size and original CK reference with its session and serving prefix. A reader verifies the header against the reference, unwraps the CK, authenticates the payload and checks the size. The root database caches encrypted key material. If the session changes while uploading, the writer retries before adding the revision to Yjs.

## Epoch keys and rotation

### One workspace KEK per MLS epoch

When installing a Welcome or processing a Commit, each member derives the same 32-byte workspace KEK directly from the resulting MLS group state. Ownly uses the exporter label `ownly/object/kek/v2` and the canonical workspace name encoded as UTF-8 for context. Sync uses a separate export labeled `ownly/svs/aead`. See [RFC 9420 §8.5](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.5).

Use the MLS group ID and epoch together, as in Ownly’s existing session ID. A group reset can reuse an epoch number. The example abbreviates the CK ID and MLS group ID. The last version component of a wrapped CK is the MLS epoch. The file version remains its timestamp.

| Role | Example |
| --- | --- |
| File Data | `/wksp/P1/FILE/f1/v=101` |
| CK name prefix | `/wksp/P1/CK/c1` |
| Wrapped CK Data | `/wksp/P1/CK/c1/ENCRYPTED-BY/abcd1234/v=7` |
| Local KEK lookup within the workspace | `(abcd1234, 7)` |

The two components after `ENCRYPTED-BY` identify the locally derived KEK. No Interest, BlobFetch or owner publication is needed for the KEK. An individually published wrapped CK remains signed, fetchable Data. Carry its serving prefix separately for direct retrieval. A writer can publish new versions as soon as it installs the epoch. If the local epoch changes during publication, retry under the new epoch before announcing the revision.

### Hybrid CK publication

| Event | Publisher | Publication |
| --- | --- | --- |
| New file revision | Writer | One named wrapped CK |
| New group snapshot | Master owner | One named wrapped snapshot CK |
| MLS epoch change | Master owner | One signed batch per project with live file CKs to rewrap |
| Late arrival or deferred rewrap of a still-current revision | Master owner | One named replacement wrapping |

For rotation, wrap each eligible file CK once under the new workspace KEK. Bind each wrapping to its exact file revision, CK ID and MLS session. Publish the entries together as a separate signed Data object. The batch has no outer encryption. Its identifiers, entry count and sizes are visible to the repo. The encrypted project snapshot references the exact batch.

The owner publishes a BlobFetch command for each batch or replacement. Readers learn the batch name from the encrypted project snapshot and receive late replacements through separate encrypted `ObjectRef` publications. A batch is one logical object and may span many segments. For N eligible revisions the wrapping work and bytes remain O(N). A reader needs the batch to retrieve a batched entry. Keep unresolved revisions pending and publish their replacements individually as they become available.

The batch and snapshot travel separately. A reader can open the project tree before downloading a file’s key batch.

```mermaid
sequenceDiagram
    participant O as Master owner
    participant S as Project Sync
    participant M as Member
    O->>O: Save batch name and wrapped file keys
    O->>S: Request replication of the signed batch
    O->>O: Include batch reference in project snapshot
    O->>S: Announce encrypted snapshot via ObjectRef
    S-->>M: Deliver snapshot reference
    M->>M: Fetch and merge snapshot into project YDocs
    Note over M: On opening a file
    M->>M: Fetch referenced batch and verify owner signature
    M->>M: Unwrap the matching key and open the file
```

### Finding a usable wrapping for a file revision

The project Yjs directory selects the exact file revision. The signed cleartext header identifies the stable `CkId` and records `OriginalSession` (MLS group ID and epoch) for the original wrapping. Encode the IDs as bytes and the epoch as an integer. Authenticate these fields and the exact object name with the encrypted payload. If Yjs carries the original reference for prefetching, check it against the signed header. Never publish the raw CK.

For an individual wrapping, append `CK/<ck-id>/ENCRYPTED-BY/<mls-group-id>/v=<epoch>` to the object's Sync group prefix. For a batched replacement, follow the snapshot's batch reference and select the entry matching the exact file revision and CK ID. The epoch 7 file header stays unchanged in either case. Knowing epoch 8 alone cannot establish that a standalone wrapping exists for it. Reuse the same signed Data on retries.

Readers fetch a project batch by exact name first, then retry with the owner's serving prefix from the snapshot. The batch must carry an owner signature.

Keep owner announcements indexed by exact file revision and session. A late epoch 8 snapshot must not displace an epoch 9 entry. Use a previously verified wrapping when its KEK is still available, or try the original and announced wrappings for sessions the reader holds. Never assume there is a wrapping for every epoch. If none works, leave this file pending, retry when the owner publishes the missing wrapping, and continue processing other objects. A new member with only epoch 9 cannot use epoch 7 or 8. The owner must retry unfinished rewraps and announce them even if no further epoch change occurs.

Rotation only changes the key for new wraps. A member with only the new epoch still needs an accessible wrapping for each live older file. The owner publishes these asynchronously using the project batch and any subsequent individual replacements. Keep the file bytes and original locator unchanged. Never infer that an epoch transition alone makes it safe to delete old keys or that retained keys provide historical forward secrecy.

### Authorizing CKs

File and CK names omit the publisher identity. The Go consumer validates each segment against the trust schema, rejects inconsistent signers and exposes the verified workspace identity. Ownly uses the following evidence to authorize each wrapping.

| Wrapping | Required evidence |
| --- | --- |
| Original file CK | The exact CK locator in the signed file and the same verified workspace identity on the CK and file |
| Snapshot CK | Owner signatures on the snapshot and its referenced CK |
| Replacement file CK | Verify the owner-signed batch referenced by the snapshot or the owner-signed individual replacement for a late file. Check the session, CK ID and exact revision. Accept the wrapping for reading only after successful authenticated decryption of that revision. |

When rewrapping an original CK, the owner must also verify the original publisher binding. Retain verified evidence locally or fetch the signed file header carrying its locator if needed. A Sync publisher, forwarding hint or Yjs field alone cannot establish authorship. If evidence is unavailable, defer that wrapping and continue other work.

## Snapshot contents and recovery

The decrypted snapshot starts with a four-byte big-endian header length, a UTF-8 JSON header and concatenated Yjs V2 updates. The version 3 header contains one scope, document ID and byte length pairs, and file CK references. Root has only the project list, invitations and chat. Each project has a directory Y.Doc and one Y.Doc per reachable file. Embedded editor data remains in Yjs. Snapshots exclude MLS state, Sync cursors and detached binary bytes.

The master combines stored updates and in-memory edits. It takes no global checkpoint and only sees updates that have arrived locally. When the master responds to SOS, it publishes fresh snapshots. Non-master SOS responders republish document updates and the references for snapshots and late file keys they have applied in their open groups. Recipients still verify the owner signatures on the referenced objects. Because owner devices share an identity, the application also checks the local master role.

Recipients save each pending reference before Sync records the publication as processed. Fetches retry independently of Sync delivery. Each group independently checks the name, session and scope, fetches its own snapshot and merges updates into persistent and open documents without echoing them. A local marker follows installation. Replay after interruption is idempotent in Yjs. Arrival of MLS keys or a restart triggers a rescan. Failed restores retry after 30 seconds. A snapshot never advances an incremental Sync cursor. An unavailable batch delays individual file reads while the Yjs snapshot remains usable.

## Limits

- **History protection.** Devices retain past MLS exporters in local workspace stats, including across group resets, to open older wrappings. A verified local removal clears those exporters. A device compromise can expose retained keys, local documents and previews. This implementation provides no forward secrecy for stored history or guarantee that deleted text disappears.
- **Removal and recovery.** A removed member with only old keys cannot use them to open a fresh version sealed under a new, uncompromised session. Rewrapping cannot undo access to an old CK or plaintext. A stale offline writer may still use an old session until it learns about a change. Future confidentiality depends on MLS recovery and fresh CKs. There is no independent post-compromise recovery mechanism.
- **Completeness.** Only the latest visible binary version is eligible for a new CK wrapping. Earlier version metadata remains in Yjs. Versions from the same accessible epoch may still be readable. The master must receive a late file’s metadata and obtain its signing evidence and a usable wrapping. Recipients still need a reachable copy of each object.
- **Cost and availability.** A member needs MLS admission to write binary objects. Encryption buffers each object in memory. Full snapshots and stored references accumulate. Owners pay subscription and storage costs across all projects. Interrupted uploads can leave unreferenced ciphertext.

## Local verification

Use a local repo, a forwarder with caching disabled and two independent profiles. Create a project and upload a multi-segment binary before inviting the second profile. Wait for the repo to store the snapshots, wrapped keys and directory updates. Stop both clients and restart the repo. The member should be able to open the project for the first time with the owner offline and recover the original bytes.

Have the member upload another file. Once the repo has the file, key and directory update, stop the member and verify the owner can recover it after restarting. Repeat with an early disconnect and check that the directory catches up when the writer reconnects. Finally, remove the member, write a new revision and verify the former member cannot open it even with the exact revision reference.

## Forward secrecy for history

Ownly retains epoch keys for recovery. A device that still has those keys and access to archived objects can read superseded revisions. Rotating the KEK, replacing a snapshot or deleting a file from the directory does not erase those copies.

| Material available to a reader | What the reader can recover |
| --- | --- |
| Project snapshot CK and matching snapshot | Yjs state and file key references. The reader also needs a usable wrapping and its KEK to open a binary file. |
| Epoch KEK and archived objects | Any revision with a wrapping under that KEK, including revisions referenced only by earlier snapshots. |
| A new member’s current epoch key | Current revisions the owner has rewrapped for that epoch and files written in it. A reference to an earlier revision alone gives no access to its bytes. |

For example, the owner rewraps revision A in epoch 8 and later replaces it with revision B in the same epoch. The next snapshot can omit A, but a reader with the epoch 8 KEK, the earlier batch and the file can still open A.

Yjs history has a separate retention limit. [Merging Yjs updates](https://docs.yjs.dev/api/document-updates) does not garbage-collect deleted content. Stored updates, snapshots, local caches and previews can retain data independently. See [RFC 9420 §16.6](https://www.rfc-editor.org/rfc/rfc9420.html#section-16.6) for the role of key deletion in forward secrecy.
