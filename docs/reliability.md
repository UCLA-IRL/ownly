# How Ownly recovers missing updates

A device can discover publication 100, display an edit from 99 and still be
missing 63. To tell whether it can catch up, ask **which step is waiting**
and **what the device saved before it stopped**.

## Follow an edit

Alice and Bob have the same project open. Bob can fetch an edit from Alice
or a repository that retained it. This example follows a successful edit
using a session key Bob already has.

```mermaid
sequenceDiagram
    participant A as Alice
    participant S as Alice's Sync
    participant B as Bob's Sync
    participant D as Bob's device
    A->>A: Edit and bundle
    A->>S: Publish edit
    S->>S: Encrypt and sign
    S->>S: Advance SeqNo
    S-->>A: Save publisher state
    A->>A: Store local update
    S-->>B: Advertise SeqNo
    B->>S: Fetch segments
    S-->>B: Signed Data
    B->>B: Validate and decrypt
    B->>D: Store update
    D->>D: Apply to open YDoc
    D-->>B: Callback succeeds
    B->>D: Save checkpoint
```

The local and remote paths have different failure windows.

- **Alice** sees her edit before it leaves memory. The [bundler](../src/utils/bundler.ts) normally waits 400 ms, extends the delay during typing up to about 1.6 seconds and flushes early above 3,000 bytes. The [provider](../src/services/svs-provider.ts) publishes before writing the local Yjs update. A crash before publication can lose a buffered edit. A successful publish alone gives Alice no confirmation that a peer or repository saved it.
- **Bob** stores a received batch in [IndexedDB](../src/services/database/proj_db_browser.ts) before applying it to loaded YDocs. Closed YDocs load their stored updates when opened. The Go receiver marks progress after the callback succeeds. A crash between storage and the checkpoint can cause redelivery. Yjs can merge the same update again.
- **Presence** uses a separate awareness channel. A visible cursor tells Alice that Bob has been active. It gives no receipt for her edit.

## Who retries what?

| Layer | Unit of work | What happens when it stalls |
| --- | --- | --- |
| State Vector Sync (SVS) | Highest SeqNo per publisher and boot within a Sync group | Advertisements reveal new work. A receiver can advertise 100 while still missing 63. |
| At-least-once delivery (ALO) | One named publication | Schedules object fetches and retries failures. Ownly enables unordered delivery for boot, root and each project. Later publications can proceed. |
| NDN object client | Segments of an object | Retransmits missing segments within a finite budget. An exhausted segment fails that object attempt. The caller decides what to retry next. |
| History verification | One signed Data packet | Checks evidence when a signing certificate has expired. Repeating a fetch cannot make a permanently invalid proof valid. |
| MLS | Group transition or encrypted publication | Defers future Commits and ciphertext separately. The next valid Commit advances the group. Each edit needs its own session key. |
| Yjs | Operations within one YDoc | Integrates independent operations and retains unresolved dependencies until matching updates arrive. Yjs cannot request a missing Sync SeqNo. |

### Why a gap leaves capacity for new work

The [pinned ndnd version](../ndn/go.mod) defaults to **10 active publication
object fetches per publisher** within one ALO instance, shared across that
publisher's boots. The scheduler rotates between boots and can start fewer
fetches during congestion. One object may require several Interests.

A segment timeout can trigger another Interest while the object still holds
its slot. The object completion callback releases the slot on success or
failure. A failed publication becomes eligible again after a randomized delay
of 1–2 seconds, then 2–4, 4–8 and so on, capped at 30–60 seconds. Waiting for
that timer, an MLS key or an application checkpoint costs no fetch slot.

A log entry such as `History object fetch failed` with
`retries exhausted, segment number=0` says that one attempt failed.
Check the name to find out who retries. ALO schedules publication retries.
A separately named Commit blob follows the MLS handler's retry rules.
The [history reader](../ndn/app/history_reader.go) records both.

**A callback failure is different from a fetch failure.** After ALO delivers
an object, leaving it unmarked keeps it eligible for recovery on restart.
It does not schedule another object fetch in the same session. Any immediate
retry now depends on the receiving component.

## What survives restart?

The receiver tracks three different facts for each remote publisher and boot.

| State | Example | After restart |
| --- | --- | --- |
| Discovery | SVS has heard about 100 | The saved `StateVector` seeds discovery. A newer advertisement seen after the last save may need to arrive again. |
| Delivery | ALO delivered 65 but Ownly is waiting for its key | In-memory fetches, retry timers and deferred queues disappear. ALO can fetch 65 again. |
| Processing | Ownly finished 1–62, 64 and 66–100 | The checkpoint's `Received` field holds the processed prefix and additional ranges. Ownly can skip those individual publications. |

### Two gaps in one stream

Publication 63 timed out. Publication 65 arrived before its session key.
Ownly saved progress for everything else through 100. In this example no
history snapshot covers the gaps, and the device obtains the missing key
after restart. The two outstanding requests can finish in either order.

```mermaid
sequenceDiagram
    participant S as Data source
    participant A as ALO
    participant O as Ownly
    participant D as Local store
    S-->>A: Advertise 100
    A->>S: Fetch 63
    Note over A: Fetch fails<br/>Slot released
    S-->>A: Return 64–100
    A->>O: Deliver 64–100
    O->>O: Hold 65 for a key
    O->>D: Save checkpoint
    Note over O,D: High 100, processed 1–62, 64, 66–100
    Note over A,D: Restart drops the queued ciphertext
    D-->>A: Restore discovery and processed ranges
    A->>S: Fetch 63 and 65
    S-->>A: Return 65
    A->>O: Deliver 65
    O->>O: Key now available
    O->>D: Save 1–62, 64–100
    S-->>A: Return 63
    A->>O: Deliver 63
    O->>D: Save 1–100
```

Ownly calls `Checkpoint.Mark` when it has handled a publication or
deliberately ignored it. The helper merges the vector carried by the
publication and saves processed ranges. A late completion cannot lower
the highest sequence already observed. If a save fails and the device
restarts before the next successful save, it resumes from the previous
checkpoint. Even control messages with side effects can replay.

Root and project providers store receive progress in `svs` and local
publication state in `svs-publisher`. [Boot Sync](../ndn/app/boot_sync.go)
uses the group name and its `/publisher` key. `RestorePublisher` takes only
the local producer sequence from the publish record. Publishing a reply
cannot accidentally mark somebody else's request processed.

## What can still block the editor?

```mermaid
flowchart TD
    A{"Valid object?"}
    A -->|No| B["Check Sync Failures"]
    A -->|Yes| C{"Key available?"}
    C -->|No| D["Queue ciphertext<br/>Check MLS State"]
    D -->|Retry with key| E["Decrypt and store"]
    C -->|Yes| E
    E --> F["Apply when YDoc is open"]
    F --> H{"Dependencies met?"}
    H -->|Yes| I["Show integrated changes"]
    H -->|No| J["Wait for missing operations"]
    J -->|New update| H
```

**Boot Sync** handles certificate exchange. A valid workspace certificate
lets a device participate in the next steps of [joining](./fast-join.md).
The device still needs its MLS admission to read current encrypted edits.

**Root Sync** carries MLS references for the workspace. A device at epoch
10 must apply Commit 11 before Commit 12. If the reference to 11 arrived
but its blob fetch failed, another pass over the pending queue can retry it.
There is no independent Commit-blob retry timer. See the
[worked MLS sequence](./mls-recovery.md#example-with-a-missing-sync-publication).

**Root and project edits** use the workspace keys. Each provider independently
queues up to 256 encrypted publications and prunes entries older than ten
minutes during queue operations. Its receive callback retries ready entries
before and after delivery. When MLS keys become available on root,
[Ownly](../src/services/workspace-snapshot.ts) also retries queued ciphertext
in every subscribed project, even if no new publication arrives. An evicted
entry may need redelivery.

**Yjs** sees only the updates that reach it. If an edit is unavailable or
still encrypted, its YDoc can show zero pending bytes. If a later operation
depends on that edit, Yjs can now report a missing client and clock. Other
operations may already be visible.

## Which recovery mechanism can fill the gap?

| Mechanism | What it supplies | Limit |
| --- | --- | --- |
| History snapshot | A publisher's history for a particular Sync group and boot. ALO supplies the covered sequence range. | [Ownly](../ndn/app/workspace.go) marks that range only after handling all delivered entries. Boot Sync has no history snapshots. |
| MLS admission | The master owner announces [encrypted snapshots](./workspace-objects.md#snapshot-contents-and-recovery) for root and each project. Project snapshots reference wrapped keys for binary revisions. | Each snapshot covers the state available to the owner. File bytes and key batches are fetched separately. |
| SOS | The master publishes fresh snapshots. Other responders republish merged Yjs updates and applied snapshot and file-key references for groups they follow. | SOS leaves the epoch unchanged. It can restore content without clearing the original Sync gap. |
| Repository | Retained publications, snapshots and separately fetched blobs. | A stored reference cannot supply an unavailable blob. The repository cannot issue a Welcome. |
| History log | Evidence that an exact signed packet existed during certificate validity. | The reader still needs the packet. See [history verification](./history-verification.md). |
| Download snapshot | A diagnostic export of local workspace data. | Downloading this file neither advances Sync nor restores private MLS state. |

Root and project Sync use a history snapshot threshold of 100 publications.
[Snapshot compression](../ndn/app/yjs_update.go) merges eligible Yjs updates
by YDoc. A single retained entry can therefore represent several updates.
By contrast, [SOS](../src/services/workspace.ts) produces new publications
without claiming coverage for an earlier publisher's sequence numbers.

### A blob can be pending after the repository handles its command

For a named blob, Ownly publishes the object and a `BlobFetch` command.
The repository in the pinned ndnd version saves the job before marking
the command processed. It retries the job independently, even after restart.

```mermaid
sequenceDiagram
    participant P as Publisher
    participant R as Repository
    participant D as Repository store
    P->>R: BlobFetch with object name and optional forwarding hint
    R->>D: Save pending job and valid hint
    R->>D: Mark command processed
    R->>P: Fetch named object
    Note over R: Fetch fails, job stays pending
    Note over R,D: Repository restarts
    D-->>R: Reload pending job
    R->>P: Retry object fetch
    P-->>R: Return object segments
    R->>D: Store object and clear job
```

The worker can start as soon as the job is saved. Its first fetch may race
with the command checkpoint. A device that receives the reference during
this interval can still fail to fetch the blob.

## Reading Diagnostics

Open [Diagnostics](../src/views/DiagnosticsView.vue) on the affected device
and compare it with a device that has the expected edit.

1. **Sync Failures** — Check the group, publisher, boot and SeqNo. For other objects, inspect the full name. The active client keeps up to 64 unresolved names and clears an entry on success. This list is a bounded observation, so it can miss earlier failures.
2. **MLS State** — Compare the group ID and epoch, queued Commits and missing session keys. A device that joined at epoch 12 may never receive key 10. Check whether it can read a new edit before attempting [recovery](./mls-recovery.md).
3. **Yjs Content** — Find the specific file's YDoc or the project's file tree. Check the capture time and pending dependencies. If the session is current but content is incomplete, ask a peer with the missing edits to respond to SOS.
