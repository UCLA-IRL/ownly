# MLS recovery and known limitations

Open **Advanced settings → Diagnostics → MLS State** on the affected device.
Compare its **Current session** with a device that can read recent edits.
Preserve the local profile while investigating. Clearing it can destroy the only
copy of a pending join's private keys, cached session keys or local edits.

## Choose a recovery action

| Observation | What to check or do |
| --- | --- |
| Joined, with queued commits | Check **Sync Failures** for a missing earlier publication or a missing commit blob. A later epoch must wait for its predecessor. |
| No group, pending KeyPackage | Bring the master owner device online. Check that the account is still authorized and the Welcome and its blob are available. Keep the pending private state across retries. |
| Joined, with missing session keys | Compare group IDs and epochs. Keys from before this device joined may never arrive. Check whether a recent edit arrives before attempting recovery. |
| Same current session, stale documents | Check project Sync failures and **Yjs Content**. Ask a peer with complete content to republish using SOS. A matching session says nothing about which updates arrived. |
| Different group IDs after a reset | An offline device may have missed the reset. Rejoin the current group from that device. |
| Access revoked | A removed member needs a fresh invitation. Rejoin cannot restore authorization. |

### Rejoin one device

1. Confirm the master owner device has the current group and is online. Keep it online until the join completes.
2. On the affected device, choose **Rejoin MLS** under **Advanced settings**. Confirm the replacement. Local documents and cached session keys stay on the device.
3. **MLS rejoin requested** means the request was published. The device still needs a Welcome. If publication failed, retry from Advanced settings.
4. Wait for **Joined**, compare the full session ID with the master and check that a new edit arrives. Reload once to verify that the new membership was saved.

The master cannot rejoin itself. If another owner device is
current, coordinate master transfer before recovering the stalled device. **Reset
MLS State** creates a new group and requires everyone else to rejoin. Reserve it
for deliberate workspace-wide recovery.

**Download snapshot** exports stored workspace data, including potentially
sensitive Yjs content. It omits live observations and cannot restore private MLS
state.

## What the identifiers mean

- One workspace MLS group supplies encryption keys for root and project Sync groups. A device has its own MLS identity and leaf, even when another device uses the same account.
- A session ID such as `39fa…4e00:21` combines the group ID and epoch. A membership commit advances the epoch. Edits and reloads alone leave it unchanged. A new group has a new ID.
- Ownly derives a 32-byte key with the MLS exporter label `ownly/svs/aead` for each session. Cached keys can decrypt corresponding ciphertext after a restart. Advancing the group requires the private MLS state as well.
- A Sync publication is identified within its Sync group by publisher, boot time and SeqNo. The same publisher can restart, and several owner devices can publish as `/32=owner`. SeqNo alone cannot order MLS commits across publishers or boots. Yjs client IDs and clocks have a separate meaning.
- [Trust bootstrap](./fast-join.md), the legacy PSK and DSK, and [NDN history verification](./history-verification.md) are separate from MLS admission. A valid certificate chain and a repository full of encrypted publications can coexist with a device that has no usable MLS group.

## KeyPackage lifetime

Ownly issues new KeyPackages for **five years (1,825 days)** from creation.
Existing packages retain their original lifetime, including the earlier 84-day
default. The MLS group itself has no five-year deadline.

An existing member's leaf can remain in the group after its KeyPackage expires.
Previously that could prevent a new device from accepting a valid Welcome.
When importing the Welcome tree, Ownly skips leaf lifetime checks, including
checks for future dates. The admitting device still validates the new
KeyPackage. An expired pending request or an offline member replaying a
historical Add can still fail validation.

## Delivery, replay and missing content

### How Ownly orders MLS when ALO delivers out of order

Root Sync carries references to KeyPackage, Welcome and Commit blobs.
[The Sync provider](../src/services/svs-provider.ts) runs one MLS callback at a
time. Within each batch, Ownly visits references by boot time and then SeqNo.
It identifies duplicates by publisher, boot time and SeqNo. It never waits
for a contiguous run of SeqNos. **The current group and epoch determine which
Commit can apply.**

- **Live delivery.** Callbacks run in submission order. A future Commit can arrive first. Its handler queues the reference and returns so a later callback can supply the missing transition.
- **Startup.** Ownly restores private MLS state before activating callbacks. It flushes any buffered KeyPackages, then Welcomes, then Commits.
- **History snapshot.** [The Go receiver](../ndn/app/workspace.go) dispatches Welcomes, then Commits, retries queued ciphertext and then handles the remaining entries, including KeyPackages and edits. This priority applies within one snapshot.

A **KeyPackage** requests admission. The master validates ordinary requests
and creates a Commit for existing members and a Welcome for the joining device.
A targeted owner-recovery helper without a group queues the request. After
restore or joining, it checks queued Commits before handling those requests.

A **Welcome** addressed to this device and matching its private KeyPackage
establishes the group directly at the advertised epoch. The device can start
there without replaying earlier Commits. Ownly ignores Welcomes for other
devices and stale Welcomes with no matching KeyPackage.

### Which Commit can run next?

[WorkspaceInviteManager](../src/services/workspace-invite.ts) runs
`drainPendingCommitRefs()` after a Commit batch, group restore or successful
Welcome. An ordinary Commit's `session_id` names the **resulting** group and
epoch. For a device at `G:e`, the loop checks each queued reference as follows.

| Local state or target | Action |
| --- | --- |
| No local group | Keep the reference unprocessed until the device restores or joins a group. |
| Different group or legacy `prejoin` target | Ignore the reference and mark it processed. |
| Same group, target at or below `e` | Reinstall and persist the current key and state in case an earlier save failed. Mark processed without fetching the old blob. |
| Same group, target `e + 1` | Fetch the blob and have OpenMLS verify and apply it. For a continuing member, check the resulting session ID, install its key and persist state before marking processed. A verified self-removal revokes access and stops the loop. |
| Same group, target above `e + 1` | Keep only the reference pending. Skip the blob fetch and continue checking other references. |

After any advance, the loop rescans remaining references. A failed fetch
or verification leaves the reference pending for another drain or redelivery.
There is no dedicated retry timer for this queue. A missing epoch can delay
a later removal. A **reset** is a separate control checked before comparing
epochs. A non-master accepts an owner reset naming its current group even
when it is behind the retiring epoch.

### Example with a missing Sync publication

Assume one owner boot, a joining device and an unrelated missing SeqNo 104.
The arrows show live arrival order. `G` abbreviates the group ID.

```mermaid
sequenceDiagram
    participant R as Root Sync
    participant M as MLS manager
    participant Y as Yjs
    R->>M: SeqNo 107, Commit to G:12
    M->>M: Hold reference until G:11
    R->>R: Queue edit encrypted for G:12
    R->>M: SeqNo 100, Welcome for G:10
    M-->>R: Install key 10
    R->>Y: Decrypt and deliver a G:10 edit
    R->>M: SeqNo 103, Commit to G:11
    M->>M: Fetch and apply Commit 11
    M-->>R: Install key 11
    M->>M: Revisit 107, fetch and apply Commit 12
    M-->>R: Install key 12
    R->>Y: Retry and deliver the queued edit
    Note over R,Y: SeqNo 104 is still missing
    R->>M: SeqNo 99, stale Commit to G:10
    M->>M: Stay at G:12 and mark 99 processed
```

The device can mark 100 processed while 107 is still pending. Once 103
unlocks 107, both Commits can finish even with 104 missing. The delayed
Commit at 99 refreshes the saved state for epoch 12 without fetching the
old blob.

### What waits for a key or a restart?

See [Reliability](./reliability.md) for which gaps survive restart and how
to distinguish a failed fetch from an edit waiting inside Yjs.

- **Restart.** Ownly marks an MLS reference processed after handling or deliberately ignoring it. A snapshot needs all its entries handled. The queues live in memory. Unprocessed publications can be fetched again after restart even when Sync has seen a higher SeqNo.
- **Decryption.** Each provider checks all queued edits before and after receiving a publication and retries those with available keys. Installing a new MLS key on root also triggers a retry in each subscribed project, even when no new project updates arrive. Each queue holds up to 256 publications and prunes entries older than ten minutes during queue operations. Eviction can require redelivery.
- **Yjs.** Independent decrypted updates can appear immediately. Yjs buffers dependencies it can infer from updates it has seen. Missing ciphertext or an entirely absent update may leave both pending byte counts at zero. An empty missing-key list also cannot prove completeness.
- **New devices.** A fresh profile needs its own admission even for an existing account. It may never obtain keys for earlier epochs. After admission the master owner publishes [encrypted snapshots](./workspace-objects.md) independently in root and every project. Root carries workspace metadata. Each project carries its own Yjs state and references to current file CKs wrapped under the workspace’s current MLS epoch KEK. The owner joins all projects. Members subscribe to projects on demand. A master refresh repeats publication. Other helpers can republish merged Yjs updates in groups they follow. Missing edits and unavailable file blobs still require a source for those bytes.

### Upgrading an existing profile

The current build reads the previous private group and pending join formats
in place. There is no migration script. Loading an old group preserves its
exported secret. It cannot undo a revocation or restore previously erased keys.

The older Sync checkpoint stored a contiguous prefix in `StateVector` and
optional ranges in `Resume`. The new reader uses the prefix for discovery and
ignores the old ranges. Previously handled controls may replay. Higher Sync
sequence numbers known only through the old tail may wait for another
advertisement.
Even a boot join can run again, republishing a stored certificate or repeating
the normal verification and signing path.

Close older tabs before upgrading. The new writer stores the highest observed
sequence in `StateVector` and processed coverage in `Received`. An older reader
can mistake that high for completed work and silently skip gaps. Old receivers
also ignore reset targets and can erase a newer group on delayed delivery.
Upgrade all devices before resetting a workspace.

## Membership and replay safeguards

| Operation | Current behavior and pitfalls |
| --- | --- |
| Ordinary join | The master verifies the KeyPackage identity and account authorization. A duplicate credential and signing key need no second commit. A new signing key for the same identity can represent a genuine new join. |
| Device replacement | Rejoining an active group generates a new device ID and identifies the previous device. The master removes that leaf and adds the new one in one commit when the old leaf exists. Other devices on the account stay. Retries reuse the pending ID and package. If the previous ID was lost during cleansing, a fresh join cannot identify the abandoned leaf. |
| Owner recovery | A specifically targeted existing member, including a non-owner, can admit the owner for recovery. This exception does not grant ordinary membership management. The recovered owner may need promotion to master to retire its previous owner leaf. |
| Removal | Only a verified commit reporting `self_removed()` revokes local access. An invitee name alone used to be unsafe on replay. A genuine removal clears local MLS state and DSK, marks the workspace revoked and requires a fresh invitation. |
| Group reset | Only the master initiates reset. It publishes the old session before clearing local state. Other devices accept an owner reset targeting their current group even if behind in epoch. Unrelated groups and legacy untargeted `prejoin` resets are ignored. An offline device that missed an old reset can remain stranded across later resets. Use Rejoin MLS. |
| Master transfer | Owners remember removed and replaced devices from verified membership changes and shared owner-control records. A later owner needs those records before taking over. The shared owner publisher name cannot identify a particular master device. Avoid concurrent master changes while devices disagree. |

### Removing and reinviting an account

Previously, reinviting an account could admit its old devices again when Sync
replayed a still-valid KeyPackage. After a removal merges, Ownly records the
device identities that left the group. These records survive reinvitation and
group reset. A replay for a retired identity is marked processed without a
commit or Welcome. A fresh join gets a new device ID and can proceed normally.

## Interrupted operations and remaining risks

- **Lost or partial storage.** The joiner saves the pending KeyPackage and private snapshot before publishing. A restored complete group takes precedence. Missing or inconsistent private state can require device recovery. A transient failure after loading the group should preserve it. The [workspace rejoin path](../src/services/workspace.ts) also rebinds the SOS responder after the device ID changes, even if publication fails.
- **Interrupted admission.** A local merge can succeed before either reply reaches Sync. The issuer saves the original commit and Welcome in `mlsPendingAdmissions` keyed by the exact package. A retry on that issuer can republish the same bytes after restart or another admission. Group reset discards pending replies from the retired group. Storage writes and network publication are separate operations. A crash between them, or an older build that never saved the reply, can still lose progress.
- **Handoff during a failed Welcome.** The next master can see the admitted leaf and treat the request as complete while the original issuer alone has the unpublished Welcome. Keep the issuer in charge until the join succeeds. If possible restore that issuer as master and retry the same still-valid package. A future fix could let the original issuer resend its saved reply after handoff without creating another commit.
- **Unrecorded devices.** A request that never became a member leaves no device to retire. Earlier removals without a retirement record also lack this protection. Reinvitation can make those old requests eligible during their remaining lifetime, now up to five years. Binding requests to a specific invitation remains open.
- **Unavailable authority.** A repository can serve existing data but cannot create a Welcome. A disconnected master, an unavailable recovery helper or conflicting membership changes can leave devices waiting. Removal publication and reset are also vulnerable to interruption. Verify membership and the current session on another device before assuming completion.

## Regression checks

1. Join a group with an unchanged 84-day leaf on day 90. Check that the new device and existing members agree on the session after reload and that an expired join request is rejected.
2. Rejoin one device. Check that its old leaf is gone, sibling devices still work and the new session survives reload.
3. Interrupt each admission publication, restart the issuer and retry. Compare the commit and Welcome bytes. Separately transfer master before retry to exercise the unresolved handoff case.
4. Replay stale removals, legitimate removals before Welcome, resets from old groups and a missed legacy reset. Verify that current removals still revoke and a stranded authorized device can rejoin.
5. Remove a member with two devices and reinvite the account. Replay both old requests after restart, master transfer and group reset. Check that the epoch stays unchanged and a fresh device can join.
6. Deliver Commit 12 before Welcome 10, then withhold the blob for Commit 11. Verify that 12 stays unprocessed and its blob is never requested until 11 succeeds. Trigger another drain with 11 available and compare the epoch and exported key with the issuer.
