# Encrypted binary files and owner snapshots

Each binary revision and each owner snapshot has a fresh content key (CK). A single workspace key encryption key (KEK) wraps CKs in each MLS epoch. Sync uses a separate exporter. The workspace retains old keys for recovery. [Historical forward secrecy](#forward-secrecy-for-history) still requires key retirement.

The owner joins root and all projects in the background, including projects discovered later. Ordinary members start with root and join projects as they open them. A project stays subscribed for the rest of the workspace session. Only the master owner device publishes snapshots. The owner can go offline between operations. Writers can edit while snapshots are being captured.

Ownly borrows named keys from [NDN NAC](https://named-data.net/publications/zhang2018nac/). [NAC v2](https://docs.named-data.net/NAC/latest/spec.html) allows distinct CK and access-manager prefixes. Encrypted content points to a CK prefix, and the wrapped CK name includes the full KEK name after `ENCRYPTED-BY`. The file, CK and KEK need not all have the same immediate prefix.

Ownly uses a distinct wire format. The signed file header identifies the original wrapped CK. Members derive the KEK locally from MLS. Project subscriptions control retrieval while workspace membership controls access.

## Names and routing

Let `G` be the project prefix `/<workspace>/<project-id>`, `A` the owner's project prefix `G/32=owner/t=<boot>`, and `R` the workspace root group `/<workspace>/root`. The suffix `K` is `CK/<ck-id>/ENCRYPTED-BY/<mls-group-id>/v=<epoch>`.

| Signed Data | Example pattern | Sync group carrying BlobFetch |
| --- | --- | --- |
| Binary file revision | `G/FILE/<file-id>/v=<time>` | Project |
| File CK, project snapshot CK or individual replacement | `G/K` | Project |
| Project snapshot | `A/SNAPSHOT/<object-id>/v=<time>` | Project |
| Owner batch of wrapped file CKs | `A/CK-BATCH/<batch-id>/v=<time>` | Project |
| Workspace metadata snapshot | `R/32=owner/t=<boot>/SNAPSHOT/<object-id>/v=<time>` | Root |
| Metadata snapshot CK | `R/K` | Root |

The stable file name is `G/FILE/<file-id>`. Its file ID is the same ID that the project directory uses for its Y.Doc. Editing or renaming the file preserves this ID. Recreating a deleted file at the same path gives it a new ID. The project Yjs state selects the current revision. Each file version uses a Unix timestamp in nanoseconds. The writer uses the current millisecond and randomizes the sub-millisecond digits. It increments the previous value if the clock stalls or goes backwards. This keeps versions distinct within one running client. Independent writers can still pick the same timestamp for the same file, although randomization reduces that risk.

The NDN signature identifies the writer. The workspace trust schema accepts shared file and CK Data signed by an owner or a certified workspace member. The reader also checks the [signer binding](#authorizing-cks). Existing file names with a revision UUID or a publisher prefix remain readable by exact name.

### Who can publish a BlobFetch

Ownly sends a named `BlobFetch` only for Data the sender can serve. `SvsProvider.publishNamedBlob` waits for local production of the complete signed object before submitting the command. The Go bridge checks the name and local segment zero. That check alone cannot establish completeness or network reachability.

| Ownly caller | What the sender serves |
| --- | --- |
| File writer or snapshot owner | The new encrypted object and its wrapped CK |
| Owner rewrapping a file | The batch or individual replacement. The existing file stays at its original name and is never announced again by this operation. |
| MLS protocol blob publisher | A locally produced object under its own `32=blob` prefix |
| Boot invitation or DSK response | The command embeds the signed Data directly. There is no fetch by name. |

The pinned NDNd `alo-history` example also produces its blob under its own advertised prefix before publishing the returned versioned name. The generic repo can fetch from a different serving peer when the command provides that peer's locator.

The writer produces signed segmented Data, then publishes a named `RepoCmd.BlobFetch` in the project Sync group. A successful publication does not confirm replication.

File versions travel in encrypted Yjs updates. The owner announces snapshots and late file-key wrappings directly in encrypted `ObjectRef` publications in the same Sync group. SVS sequence numbers belong to those Sync publications. The repo sees the names, sizes and stable file IDs, and can link revisions even though file paths stay encrypted.

### Forwarding hints for project files

Ownly uses the existing publisher prefix for delivery. It creates no file routes or local file route index. For a file written by Bob, the first repo Interest looks like this.

```text
Name            G/FILE/vM9wPAq3wGf7uK4kAQoEA/v=1798353001001234567/seg=0
ForwardingHint  G/ndn/bob/t=1798353000
```

Ownly sets `BlobFetch.Name` to the exact file version and `BlobFetch.ForwardingHint` to the writer's current SVS Data prefix. The optional field contains one Name in experimental non-critical TLV `0x1BC`. Shared CK names use the same hint, including in root. Batches, snapshots and MLS blobs already use the sender’s prefix and omit the hint.

The repo reads the command identically on live delivery and history replay. It never constructs a hint from the Sync publisher. The object name must be in the Sync group. Missing hints and hints outside the group's descendants use ordinary routing. The repo persists an accepted hint with the pending job before advancing the checkpoint. It uses that hint for all segments and alternates hinted and ordinary attempts after failures. An older repo ignores the field and may be unable to reach a file with no exact route.

If a second command supplies a different valid hint for a pending object, the repo saves it and uses it on the next hinted attempt. It keeps one download per name. A command without a valid hint leaves the pending hint intact. A failed cleanup write retries without downloading the object again.

Readers try the ordinary file name first, then use the original writer’s serving prefix from the Yjs reference as a hint. The owner’s later wrapping cannot change this source. A routing hint does not change the file name or authorize a signer.

Ownly pins [NDNd `dd161f58`](https://github.com/named-data/ndnd/commit/dd161f58253b4b4869544b3e546ace04a05a477c), which includes latest-version discovery and BlobFetch forwarding hints. Build the matching WASM with `npm run go:wasm`.

### Mixed client versions

Upgrade the repo first for forwarding hints. Then upgrade Ownly on devices that use the same workspace, including browser tabs with cached WASM. The new reader can open earlier files with the required keys and signed Data. Older readers cannot decode v3 objects.

New and renamed files use their document UUID as the directory key. Older clients that look up files by path need an update to open these entries, including text files. Existing path entries remain readable. If two devices independently create the same path, both files survive. A legacy entry keeps the original name. Otherwise the lowest UUID keeps it, and the other files appear with numbered suffixes such as `draft (conflict 1).txt`. Edits to an existing file still share its document and revision history.

Ownly includes its compiled trust schema in the security configuration referenced by each `SyncJoin`. On NDNd `dd161f58`, a successful join replaces the active validation rules for that Sync group. The committed Ownly `aed4779` schema accepts legacy `32=blob` names but rejects the new file, snapshot, CK and batch names. The preceding encrypted prototype accepts file and snapshot names but rejects epoch CKs and batches. This affects replication even if every repo is running the updated Docker image.

If replication stalls after an old client rejoins, upgrade or close that client and reopen the workspace and affected projects with the current build. A successful new join restores the rules for each group and pending BlobFetch jobs retry. The schema change itself leaves stored objects and MLS keys intact. Verify that the writer’s prefix remains reachable until replication completes.

### Latest-version discovery in the repo

An Interest with both `CanBePrefix` and `MustBeFresh` asks the repo for the highest numeric version stored directly under the prefix. Both `/report/v=8` and `/report/v=9/seg=3` qualify. The latter wins even if segment zero is missing. When segment zero exists for the winning version, the repo prefers it. The reply preserves the original signed Data.

The repo keeps its existing storage policy. Inline BlobFetch can store unsegmented Data. The pinned object client accepts a direct unsegmented version in a `NoMetadata` discovery reply. Keep publishing segmented objects on prefixes used by older segment-only clients. Ownly file versions already follow that convention.

Discovery makes no completeness check and requires no RDR metadata. With no direct version match, ordinary prefix matching applies, including for names that can return a CertList. Other flag combinations retain their usual behavior. Ownly continues to request the exact file versions announced through Sync. A discovery reply alone cannot establish that the full version is available or that another replica has no newer version.

### What retries cover

The repo retries accepted BlobFetch jobs. Publishing a command does not confirm replication. The file, wrapped key and Yjs directory update travel separately. If the writer disconnects after the repo stores the file and key but before it receives the directory update, other devices may need the writer to reconnect before they can see the file.

The master owner separately retries incomplete rotations after 30 seconds, on project updates and when reopening a project. It saves the sealed job before sending and checks the latest file revision again before publishing. A retry uses the same signed packets when the local name, signer and content match. If the publisher boot prefix changes, a pending batch gets a new name.

## Publishing and reading a file

The writer generates a 32-byte CK and publishes its 60-byte AES-256-GCM wrapping. The signed v3 payload starts with an NDN TLV header (`0x80`) containing a 16-byte CK ID (`0x82`), the MLS group ID bytes (`0x84`) and the epoch as a non-negative integer (`0x86`). AES-256-GCM uses a random 12-byte IV followed by ciphertext and a 16-byte tag. Authenticated data binds the role, scope, document ID, exact revision name, CK ID and session. Rewrapping changes only the CK envelope.

The Yjs `blobs` entry records the name, time, size and original CK reference with its session and serving prefix. A reader verifies the header against the reference, unwraps the CK, authenticates the payload and checks the size. The root database caches encrypted key material. If the session changes while uploading, the writer retries before adding the revision to Yjs.

## Epoch keys and rotation

### One workspace KEK per MLS epoch

When installing a Welcome or processing a Commit, each member derives the same 32-byte workspace KEK directly from the resulting MLS group state. Ownly uses the exporter label `ownly/object/kek/v2` and the canonical workspace name encoded as UTF-8 for context. Keep the existing `ownly/svs/aead` export separate. The v1 exporter continues to open legacy encrypted KEK packets. See [RFC 9420 §8.5](https://www.rfc-editor.org/rfc/rfc9420.html#section-8.5).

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

For rotation, wrap each eligible file CK once under the new workspace KEK. Bind each wrapping to its exact file revision, CK ID and MLS session. Publish the entries together as a separate signed Data object. The batch has no outer encryption. Its identifiers, entry count and sizes are visible to the repo. The encrypted project snapshot references the exact batch. A member can restore the Yjs state before fetching the batch.

The owner announces the batch and any later individual replacements through existing project Sync. Each publication uses the usual BlobFetch mechanism. A batch is one logical object and may span many segments. For N eligible revisions the wrapping work and bytes remain O(N). A reader needs the batch to retrieve a batched entry. Keep unresolved revisions pending and publish their replacements individually as they become available.

### Finding a usable wrapping for a file revision

The project Yjs directory selects the exact file revision. The signed cleartext header identifies the stable `CkId` and records `OriginalSession` (MLS group ID and epoch) for the original wrapping. Encode the IDs as bytes and the epoch as an integer. Authenticate these fields and the exact object name with the encrypted payload. If Yjs carries the original reference for prefetching, check it against the signed header. Never publish the raw CK.

For an individual wrapping, append `CK/<ck-id>/ENCRYPTED-BY/<mls-group-id>/v=<epoch>` to the object's Sync group prefix. For a batched replacement, follow the snapshot's batch reference and select the entry matching the exact file revision and CK ID. The epoch 7 file header stays unchanged in either case. Knowing epoch 8 alone cannot establish that a standalone wrapping exists for it. Reuse the same signed Data on retries.

Keep owner announcements indexed by exact file revision and session. A late epoch 8 snapshot must not displace an epoch 9 entry. Use a previously verified wrapping when its KEK is still available, or try the original and announced wrappings for sessions the reader holds. Never assume there is a wrapping for every epoch. If none works, leave this file pending, retry when the owner publishes the missing wrapping, and continue processing other objects. A new member with only epoch 9 cannot use epoch 7 or 8. The owner must retry unfinished rewraps and announce them even if no further epoch change occurs.

Rotation only changes the key for new wraps. A member with only the new epoch still needs an accessible wrapping for each live older file. The owner publishes these asynchronously using the project batch and any subsequent individual replacements. Keep the file bytes and original locator unchanged. Never infer that an epoch transition alone makes it safe to delete old keys or that retained keys provide historical forward secrecy.

### Authorizing CKs

Keep publisher identities out of file and CK names. Apply the trust schema to every Data segment. Have the Go consumer expose the authenticated workspace signer identity and reject objects with inconsistent segment signers. Apply the following checks in Ownly before accepting or caching a wrapping.

| Wrapping | Required evidence |
| --- | --- |
| Original file CK | The exact CK locator in the signed file and the same verified workspace identity on the CK and file |
| Snapshot CK | Owner signatures on the snapshot and its referenced CK |
| Replacement file CK | Verify the owner-signed batch referenced by the snapshot or the owner-signed individual replacement for a late file. Check the session, CK ID and exact revision. Accept the wrapping for reading only after successful authenticated decryption of that revision. |

When rewrapping an original CK, the owner must also verify the original publisher binding. Retain verified evidence locally or fetch the signed file header carrying its locator if needed. A Sync publisher, forwarding hint or Yjs field alone cannot establish authorship. If evidence is unavailable, defer that wrapping and continue other work.

## Snapshot contents and recovery

The decrypted snapshot starts with a four-byte big-endian header length, a UTF-8 JSON header and concatenated Yjs V2 updates. The version 3 header contains one scope, document ID and byte length pairs, and file CK references. Root has only the project list, invitations and chat. Each project has a directory Y.Doc and one Y.Doc per reachable file. Embedded editor data remains in Yjs. Snapshots exclude MLS state, Sync cursors and detached binary bytes.

The master combines stored updates and in-memory edits. It takes no global checkpoint and only sees updates that have arrived locally. A master refresh or `await workspace.snapshots.publish()` repeats the process. Non-master SOS responders republish document updates and the references for snapshots and late file keys they have applied in their open groups. Recipients still verify the owner signatures on the referenced objects. Because owner devices share an identity, the application also checks the local master role.

Recipients save each pending reference before Sync records the publication as processed. Fetches retry independently of Sync delivery. Each group independently checks the name, session and scope, fetches its own snapshot and merges updates into persistent and open documents without echoing them. A local marker follows installation. Replay after interruption is idempotent in Yjs. Arrival of MLS keys or a restart triggers a rescan. Failed restores retry after 30 seconds. A snapshot never advances an incremental Sync cursor. An unavailable batch delays individual file reads while the Yjs snapshot remains usable.

## Limits

- **History protection.** Devices retain past MLS exporters in local workspace stats, including across group resets, to open older wrappings. A verified local removal clears those exporters. A device compromise can expose retained keys, local documents and previews. This implementation provides no forward secrecy for stored history or guarantee that deleted text disappears.
- **Removal and recovery.** A removed member with only old keys cannot use them to open a fresh version sealed under a new, uncompromised session. Rewrapping cannot undo access to an old CK or plaintext. A stale offline writer may still use an old session until it learns about a change. Future confidentiality depends on MLS recovery and fresh CKs. There is no independent post-compromise recovery mechanism.
- **Completeness.** Only the latest visible binary version is eligible for a new CK wrapping. Earlier version metadata remains in Yjs. Versions from the same accessible epoch may still be readable. The master must receive a late file’s metadata and obtain its signing evidence and a usable wrapping. Recipients still need a reachable copy of each object.
- **Compatibility and cost.** Old plaintext binaries remain unchanged. Readers also accept earlier inline v1 CK envelopes and publisher-scoped v2 KEK and CK packets, and can fetch previous `/<workspace>/projects` objects by exact name if available. No new publications use that prefix. The earlier aggregate snapshot prototype requires a fresh owner publication in the per-group format. Rebuild the browser WASM with the compiled trust schema and update repository validation policy alongside the client. Upgrade all clients before relying on encrypted files or snapshot recovery. A member needs MLS admission to write new binary objects. Encryption buffers each object in memory. Full snapshots and stored references accumulate. Owners pay subscription and storage costs across all projects. Interrupted uploads can leave unreferenced ciphertext.

## Local verification

Use a local repo, a forwarder with caching disabled and two independent profiles. Create a project and upload a multi-segment binary before inviting the second profile. Wait for the repo to store the snapshots, wrapped keys and directory updates. Stop both clients and restart the repo. The member should be able to open the project for the first time with the owner offline and recover the original bytes.

Have the member upload another file. Once the repo has the file, key and directory update, stop the member and verify the owner can recover it after restarting. Repeat with an early disconnect and check that the directory catches up when the writer reconnects. Finally, remove the member, write a new revision and verify the former member cannot open it even with the exact revision reference.

## Forward secrecy for history

Assume an observer archives every signed object, snapshot, key packet and Sync publication. Later the observer obtains the state of one authorized device, including local databases and any keys it can restore. Current readable files are necessarily exposed. The question is whether the observer can also recover a superseded revision or deleted content that the device should have forgotten. A new member joining with only a Welcome has substantially less state than a compromised long-standing member.

### What the prototype demonstrated

In a local experiment with the workspace fixture, both SQLite and simulated IndexedDB produced the following results. The tests used the earlier publisher-scoped key packets and ordinary application reads. The raw-CK proposal is evaluated by tracing key dependencies below.

| Scenario | Result |
| --- | --- |
| Replace a binary file, reset the MLS group, then restart the owner | The owner still opened an archived project snapshot and all 122,880 bytes of the superseded revision. The old object exporter was retained. |
| Admit a new member after the reset | The member saw the old revision reference in the Yjs history but could open neither that revision nor the archived snapshot. |
| Publish a snapshot carrying the current wrapping of an older revision, replace that revision and publish another snapshot in the same epoch | With only the current object exporter available to the reader, opening the original wrap failed. The new snapshot omitted the old wrap. The earlier snapshot still identified a valid wrapping that opened the superseded file. |

For a separate Yjs text example, a deleted literal survived `mergeUpdatesV2`. Loading that merged update into a fresh default `Y.Doc` and re-encoding removed the literal in this example. [Yjs documents the limits of merging](https://docs.yjs.dev/api/document-updates). Audit stored updates, earlier snapshots, caches and application-level history independently. The binary version list is still live Yjs data.

### Snapshot contents and exposure

The proposed raw-CK variant embeds the current revision keys in the plaintext of the project snapshot, then encrypts the whole snapshot with its own fresh CK. The prototype instead stores references to separately wrapped CKs. Compare equal sets of current revisions and assume that each wrapping and snapshot is protected by the same epoch KEK, directly or through its snapshot CK.

| Material exposed | Raw file CKs inside the encrypted snapshot | File CKs separately wrapped under the epoch KEK |
| --- | --- | --- |
| Snapshot CK alone | All embedded file CKs and snapshot state | Snapshot state and references. File CKs still require the wrapping key. |
| Epoch KEK and archived packets | All file keys in accessible snapshots and original wraps under that KEK | All file keys wrapped under that KEK |
| Later epoch only, after effective retirement | Older revisions remain hidden only if no accessible snapshot or other retained state carries them forward | Same requirement for all accessible wraps and retained state |

Putting already wrapped CKs inside an encrypted snapshot encrypts the key bytes twice. It isolates file CKs if the snapshot CK alone leaks, but the epoch KEK can still open both layers. The prototype already achieves this isolation with references to separate wrapped CK Data. A signed batch of individually wrapped CKs preserves this isolation. Batching changes publication cost and retrieval granularity without improving epoch-level forward secrecy.

### Agreed target for epoch-based historical forward secrecy

The target is conditional on retirement and remains unimplemented. A device that still holds an old key for offline recovery has not yet retired that epoch.

Protect a superseded binary revision after the device has retired the **last epoch that made that revision readable**. This can be much later than the creation epoch. A replacement snapshot alone cannot revoke an archived snapshot. No fixed protection delay follows from rotating only on membership changes.

1. Generate a fresh CK for each new file revision and snapshot. Carry forward only revisions still required by the declared retention policy. Keep file keys out of persisted Yjs state, logs and previews.
2. Verify that the device can restore all required current objects using retained state before retiring keys. Include late edits and pending wraps. If an offline writer still needs an old key, mark retirement pending or have the writer resubmit under the new epoch. Editing can continue.
3. Retire obsolete exporter values, Sync keys, KEKs, decrypted CKs and any recoverable equivalents from persistent stores, memory, backups and retained MLS state. Also remove obsolete plaintext and recoverable local history for a device-level guarantee. [RFC 9420 §16.6](https://www.rfc-editor.org/rfc/rfc9420.html#section-16.6) explains why retained keys matter.
4. Verify after a cold restart that current files still open and archived copies of retired revisions cannot be opened through any original wrapping, replacement wrapping or earlier snapshot. Test the owner separately. A claim covering any member requires every device in scope to satisfy the retirement condition.
