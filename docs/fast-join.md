# Fast-Join — Design Specification

## 1. Joining a workspace

An owner sends a personal URL for the invitee’s NDN identity. The link carries the workspace name and label, the pre-shared key (PSK), the owner’s identity certificate and a starter private key and its owner-signed certificate. Share it privately.

When the owner selects **Invite**, Ownly publishes a signed invitation in Boot Sync for each pending invitee before generating the link. The signed invitation and the personal URL travel separately. The invitee trusts the owner’s identity certificate on first use and signs a workspace precertificate with the starter key.

The link establishes the credentials for joining. Reading current edits also requires the device’s own MLS admission.

### From an invitation to a readable workspace

In this example Alice owns the workspace and uses its master device. Bob
joins on a new device. The arrows between devices show logical exchanges
over Sync. The invitation URL travels separately.

```mermaid
sequenceDiagram
    participant A as Alice
    participant B as Bob
    A->>B: Share fast-join URL
    B->>B: Import starter identity and trust Alice's certificate
    Note over A,B: Boot Sync
    B->>A: Publish workspace precertificate
    A->>A: Validate and sign
    A->>B: Publish final workspace certificate
    B->>B: Validate and install certificate
    Note over A,B: Root Sync
    B->>A: Request the DSK
    A->>B: Return encrypted DSK
    B->>A: Publish device KeyPackage reference
    A->>A: Admit Bob and advance the MLS epoch
    A->>B: Publish Welcome reference for Bob
    B->>B: Fetch Welcome and install session key
    A->>B: Announce encrypted root and project snapshots
```

Bob can hold a valid certificate while still waiting for his Welcome.
The master publishes [snapshots](./workspace-objects.md#snapshot-contents-and-recovery) independently for root and each project. Bob opens a project to subscribe to its updates. For edits that arrive before their key, see [MLS recovery](./mls-recovery.md).

## 2. The bundle

### 2.1 Bundle wire shape

Go exposes the three binary fields and the designated invitee name from [`fastJoinIdentity`](../ndn/app/workspace.go) to JS via `toJs()`.

| Go field | JS field | Bytes (approx) | What it is |
|---|---|---|---|
| `OwnerCert` | `owner_cert` | ~420 | Signed NDN Data packet. Owner's self-signed identity cert (`#IDCERT`). |
| `EphemeralSecret` | `ephemeral_secret` | ~150 | Signed NDN Data packet carrying the private key bytes (see §2.1.1). |
| `EphemeralCert` | `ephemeral_cert` | ~440 | Signed NDN Data packet. Ephemeral identity cert (issuer-id `ephemeral`, signed by `OwnerCert`). |
| `InviteeIdentity` | `invitee_identity` | varies | NDN name designated by the owner. For example, a fresh device using the DNS challenge for `bob.example` authenticates as `/ndn/bob.example`. |

#### 2.1.1 Why the secret key is wrapped in an NDN Data packet

NDNd’s `MarshalSecret` encodes the starter key as a self-signed Data packet named `<invitee>/KEY/<ek-rand>` with content type `ContentTypeSigningKey`. The packet carries the encoded private key. The URL holder can read it.

Ownly decodes the packet through `security.DecodeFile`, selects the signer whose key name matches the starter certificate and verifies the certificate with the owner's identity certificate. See [invitee-side import](#5-invitee-side-import).

### 2.2 URL shape

The bundle is wrapped in a JSON envelope with all binary fields base64url-encoded, then base64url-encoded again, then placed in the URL fragment `#fj=...`:

```
https://ownly.work/join/<escaped-wksp>/#fj=<base64url(json-envelope)>
```

```ts
// src/services/fast-join.ts
type FastJoinBundle = {
  v: 5;
  label: string;
  wksp: string;
  psk: string; // 32-byte workspace PSK, encoded in hex
  inviteeIdentity: string;
  ownerCert: Uint8Array;
  ephemeralSecret: Uint8Array;
  ephemeralCert: Uint8Array;
};
```

`parseFastJoinBundle` accepts only `v: 5` and requires both `inviteeIdentity` and `psk` to be nonempty. The fragment keeps the generated bundle out of HTTP requests.

### 2.3 The `ephemeral` issuer-id (vs `identity`)

The ephemeral cert uses a dedicated issuer-id `ephemeral`, not `identity`. This is structurally distinct from any self-signed identity cert the user may have. The LVS schema defines a dedicated macro and rule:

```
#EPHEMERAL: "KEY"/_/"ephemeral"/_
#ephemeral_cert: #user/#EPHEMERAL <= #ownerid_cert
#user_precert:  #owner/wksp/#user/#PREKEY <= #userid_cert | #ephemeral_cert
```

The issuer ID determines how Ownly handles these certificates.

- `localIdentityEntries` (which filters on `At(-2) == identityIssuer`) automatically excludes ephemeral certs. The keychain UI shows only the user's real identities, never starter keys.
- The fast-join index tracks certificates under `/<invitee>/KEY/_/ephemeral/_` separately from peers' self-signed identity certificates.
- The two LVS rules `#ownerid_cert` and `#ephemeral_cert` are disjoint by namespace.

[`makeOwnerSignedIdentityCert`](../ndn/app/identity_keys.go) sets the bundled certificate's issuer-id to `ephemeral`. [`importFastJoinIdentity`](../ndn/app/identity_keys.go) requires that issuer-id when importing the bundle.

For `BootJoin.InviteeIdCert`, the [participant](../ndn/app/workspace.go) sends its local self-signed `identity` certificate when available. On a fast join, it falls back to the `ephemeral` certificate if it cannot load the local identity certificate. The [owner](../ndn/app/identity_keys.go) imports `identity` certificates as peers and records `ephemeral` certificates in the fast-join index.

---

## 3. The trust model

### 3.1 LVS rules used by fast-join

The [LVS schema](../ndn/app/schema.trust) defines the following rules, abbreviated here.

```
#KEY:       "KEY"/_/_/_
#TC:        "KEY"/_/"NDNCERT"/_
#ANCHOR:    "KEY"/_/"self"/_
#PREKEY:    "KEY"/_/"pre"/_
#IDCERT:    "KEY"/_/"identity"/_
#EPHEMERAL: "KEY"/_/"ephemeral"/_
#ANSI:      "KEY"/_/"anchor"/_
#owner:     "ndn"/owner10 | ... 6-deep
#user:      "ndn"/user10 | ... 6-deep

# Trust anchors
#testbed_root_cert:  /"ndn"/#KEY
#testbed_owner_cert: #owner/#TC <= #testbed_site_cert | #testbed_root_cert
#testbed_user_cert:  #user/#TC  <= #testbed_site_cert | #testbed_root_cert

# Owner identity, user identity, and fast-join ephemeral identity
#ownerid_cert:    #owner/#IDCERT
#userid_cert:     #user/#IDCERT
#ephemeral_cert:  #user/#EPHEMERAL <= #ownerid_cert

# Workspace anchor (created by owner at workspace setup)
#wksp_anchor:    #owner/wksp/#ANCHOR

# Mutual authentication
#wksp_cl:        #owner/wksp/#CL          <= #wksp_anchor
#wksp_precert:   #owner/wksp/#PREKEY      <= #ownerid_cert
# Precert may be signed by EITHER the user's own self-signed identity cert
# (local identity path) OR an ephemeral cert
# (fast-join path: user has a starter #EPHEMERAL signed by owner's ownerid_cert).
# LVS pattern variables (#user) are shared between data and cert names during
# validation, so the signer must be for the SAME <user> as the precert itself.
#user_precert:   #owner/wksp/#user/#PREKEY <= #userid_cert | #ephemeral_cert

# Final certificates
#owner_cert:     #owner/wksp/"32=owner"/#ANSI <= #wksp_anchor
#user_cert:      #owner/wksp/#user/#ANSI      <= #wksp_anchor

# Boot group
#boot_data:      #owner/wksp/"32=boot"/"32=owner"/_/_ <= #owner_cert
#boot_data:      #owner/wksp/"32=boot"/#user/_/_      <= #user_precert | #user_cert
```

### 3.2 Cert name shapes (with concrete examples)

All examples below use Alice (owner at `/ndn/site/alice`) and Bob (invitee at `/ndn/bob.example`), workspace `/ndn/site/alice/MarketingTeam`.

| Cert | Name | Issuer-id | Signer | Rule satisfied |
|---|---|---|---|---|
| Alice's identity cert | `/ndn/site/alice/KEY/<alice-kid>/identity/<v>` | `identity` | Alice (self) | `#ownerid_cert` |
| Bob's local identity cert | `/ndn/bob.example/KEY/<bob-kid>/identity/<v>` | `identity` | Bob (self) | `#userid_cert` |
| Alice's pre-anchor | `/<wksp>/KEY/<root-kid>/pre/<v>` | `pre` | Alice's identity | `#wksp_precert` |
| Workspace anchor | `/<wksp>/KEY/<root-kid>/self/<v>` | `self` | Anchor key (self) | `#wksp_anchor` |
| Alice's owner cert | `/<wksp>/"32=owner"/KEY/<owner-kid>/anchor/<v>` | `anchor` | Workspace anchor | `#owner_cert` |
| Bob's ephemeral cert (fast-join only) | `/<user>/KEY/<ek-rand>/ephemeral/<v>` | `ephemeral` | Alice's identity | `#ephemeral_cert` |
| Bob's precert | `/<wksp>/<user>/KEY/<user-kid>/pre/<v>` | `pre` | Bob's local identity key or fast-join starter key | `#user_precert` |
| Bob's final cert | `/<wksp>/<user>/KEY/<user-kid>/anchor/<v>` | `anchor` | Workspace anchor | `#user_cert` |

### 3.3 Trust chain after a fast-join (Bob's keychain view)

Bob's trust configuration includes the built-in testbed root and the local and peer identity certificates that Ownly promotes as anchors. Importing the bundle adds Alice's self-signed identity certificate. This lets Bob validate her signature on his starter certificate.

```mermaid
flowchart TD
    A["Alice’s identity key"] -->|signs| B["Bob’s starter certificate"]
    B -->|starter key signs| C["Bob’s workspace precertificate"]
    D["Bob’s local identity key"] -->|alternative signer| C
    A -->|signs| E["Workspace precertificate"]
    E -->|same workspace key| F["Self-signed workspace anchor"]
    F -->|signs| G["Alice’s workspace owner certificate"]
    F -->|signs| H["Bob’s final workspace certificate"]
    C -.->|same member key| H
```

### 3.4 Signer selection

[`signPreCert`](../ndn/app/workspace.go) signs the participant's workspace key with the selected identity signer. For fast join, the local `/<wksp>/32=KD/32=fast/<user>` probe selects the owner-certified starter key. The local identity signer can also sign a precertificate. If a signed invitation is available locally, Ownly attaches it as `CrossSchema`.

### 3.5 Certificate validation

The `#user_precert` rule permits either `#userid_cert` or `#ephemeral_cert`. The same `#user` variable in the precertificate and signer rules binds both names to the invitee. NDNd checks each signature and schema relation along the path to a trusted anchor. The workspace anchor signs the final member certificate for the public key in the approved precertificate.

---

## 4. Owner-side issuance

### 4.1 Trigger

When the owner clicks **Invite**, [`InvitePeopleModal`](../src/components/InvitePeopleModal.vue) calls [`tryInviteWithFastJoin(invitee, router)`](../src/services/workspace-invite.ts) for each pending invitee.

The [link button beside a person’s name](../src/components/InvitePeopleModal.vue) calls [`resendFastInvite`](../src/services/workspace-invite.ts) to generate a fresh bundle without republishing the signed invitation.

### 4.2 The two-phase issuance

**Phase A — publish the signed invitation:**
1. Assert caller is workspace owner (`wsmeta.owner`).
2. `bootstrapOwnerMls()` — no-op if MLS group exists; creates one if needed so the master device has a real epoch to invite against.
3. Reject duplicates: throw if `inviteeProfiles` already contains the invitee name.
4. Call [`sign_and_pub_invitation`](../ndn/app/workspace.go) and wait for the cross-schema invitation to be published to the workspace boot group before creating the bundle.

**Phase B — Go-side bundle construction** ([`make_fast_join_invitation`](../ndn/app/workspace.go)):

```go
fast, err := a.makeFastJoinIdentity(wkspName, invitee, identitySigner) // (1)
a.publishPendingBootFastJoinCerts()                                   // (2)
a.ExecWithConnectivity(func() {
    a.NotifyRepoJoin(client, bootGroup, dataPrefix, false)           // (3)
})
// The starter certificate chains to the owner identity through the workspace schema.
return fast.toJs(), nil                                              // (4)
```

Step (1) [`makeFastJoinIdentity`](../ndn/app/workspace.go) generates the P-256 ephemeral key and signs its certificate with the owner's identity key using the `ephemeral` issuer-id. `forgetFastJoinCertForGroup` removes the invitee's previous fast-join entry for this boot group; `rememberFastJoinCert` records the new certificate as pending. Ordinary peer identity records are unchanged. The call returns the three credential packets and `InviteeIdentity: invitee.String()`.

Step (2) [`publishPendingBootFastJoinCerts`](../ndn/app/boot_sync.go) publishes pending fast-join certificates to the active boot group over SVS. It marks each certificate as published for that group after a successful publication.

Step (3) `NotifyRepoJoin` publishes a fresh `SecurityConfigObject` (LVS schema + anchors) and tells the repo to `SyncJoin` the boot group. The repo joins in passive mode and starts mirroring.

Step (4) returns the three credential packets and `invitee_identity` to JS.

### 4.3 URL construction (TypeScript)

[`getFastJoinLink`](../src/services/workspace-invite.ts) serializes the bundle and builds the URL.

```ts
const fastJoin = serializeFastJoinBundle({
    v: 5, label, wksp, psk, inviteeIdentity: invitation.invitee_identity,
    ownerCert, ephemeralSecret, ephemeralCert,
});
const inviteHref = router.resolve({
    name: 'join', params: { space },
    hash: `#fj=${fastJoin}`,
}).href;
return `${window.location.origin}${inviteHref}`;
```

`InvitePeopleModal.vue` copies all generated links to the clipboard as `email: url` lines.

---

## 5. Invitee-side import

### 5.1 Modal detection and form

`JoinWorkspaceModal.vue` opens on `/join/:space/`. The watcher at [JoinWorkspaceModal.vue](../src/components/home/JoinWorkspaceModal.vue) detects a fast-join link:

```ts
const fast = route.query.fj ?? new URLSearchParams(route.hash.slice(1)).get('fj');
if (typeof fast === 'string' && fast) {
    const bundle = parseFastJoinBundle(fast);
    fastJoin.value = bundle;
    opts.value.name = bundle.wksp;
    opts.value.label = bundle.label;
    opts.value.psk = bundle.psk;
}
```

When login is required, [`LandingLogin.vue`](../src/components/landing/LandingLogin.vue) checks that the NDN name predicted from the email address or DNS domain matches `inviteeIdentity` before starting the challenge. If a local identity already exists, it also checks its name before finishing login.

The join modal displays `inviteeIdentity` under **Joining as**, lets the user edit the label, and hides the workspace NDN name and PSK inputs. If the device has no local identity key, Ownly asks the invitee to generate one. Submit imports the three credential packets and passes the decoded PSK to `Workspace.join`.

### 5.2 `import_fast_join_identity` ([identity_keys.go](../ndn/app/identity_keys.go))

The importer takes `ephemeralSecret`, `ephemeralCert`, and `ownerCert`.

1. **Parse and validate the owner cert.** Read as NDN Data, check `ContentType == ContentTypeKey`, check not expired, check **self-signed** (`sig.ValidateData(data, sigCov, data)`).

2. **Insert owner cert into keychain** if not already present, then **`PromoteAnchor`** — this is the load-bearing step. `a.trust.PromoteAnchor(ownerCertData, enc.Wire{ownerCertWire})` adds Alice's identity cert to the multi-rooted trust set (see §3.3).

3. **Decode the ephemeral private key** via `security.DecodeFile(secret)`. The wire is a self-signed NDN Data packet (see §2.1.1) with `ContentType = ContentTypeSigningKey`; `DecodeFile` calls `UnmarshalSecret` internally and returns `[]ndn.Signer`. Find the one whose `KeyName()` matches the ephemeral cert's key name.

4. **Validate the ephemeral cert:**
   - `ContentType == ContentTypeKey` ✓
   - Not expired ✓
   - `At(-2) == ephemeralIssuer` ✓ (the dedicated issuer-id, see §2.3)
   - The KeyLocator names the owner certificate with or without its version
   - Cryptographically verify: `sig.ValidateData(certData, sigCov, ownerCertData)` ✓
   - The importer derives the invitee's NDN name from the ephemeral certificate's key name.

5. **Insert key + cert** into keychain (skip key insert if identity+key already exists).

Return an `identityEntry{Identity, KeyName, CertName, HasPrivate: true, Source: "local"}`. The TS caller does not pass the cert name back as a hint; signer selection is schema-assisted on the Go side.

### 5.3 `Workspace.join` and the rest of the bootstrap

[`Workspace.join(label, name, false, pskBuf, null)`](../src/services/workspace.ts) requires a 32-byte PSK and calls `join_workspace(name, false, null)`. Opening the workspace then calls `get_workspace`.

`GetWorkspace` ([workspace.go](../ndn/app/workspace.go)):

1. `getIdentitySignerForWorkspace(wkspName)` first tries `trust.Suggest(/<wksp>/32=KD/32=fast/<candidate-user>)`; for a fast-join invitee this resolves Bob's ephemeral signer from the imported owner-signed EK cert. If no fast-join signer exists, it falls back to the normal local identity signer.
2. `trust.Suggest` checks the local keychain for a workspace signer and anchor signer using the `32=KD` and `32=RD` selectors.
3. For a participant who still needs a workspace certificate, Ownly checks `32=PD` for an existing precertificate. If none exists, it generates a workspace key and signs a 14-day precertificate. It attaches the invitation from the local store if present.
4. Bob publishes a BootJoin message containing the precert’s full name. Alice uses that name to fetch the precert.

### 5.4 Boot-sync final cert issuance

The owner's `ownerSub` ([boot_sync.go](../ndn/app/boot_sync.go)) processes the precert:

- Schema-validates the precert via `client.ValidateExt`. The `#user_precert <= #userid_cert | #ephemeral_cert` rule succeeds because:
  - In the **fast-join** case, the precert is signed by Bob's ephemeral key (`#ephemeral_cert` rule). The owner stored the ephemeral certificate at issuance (§4.2).
  - With a **local identity key**, the precert is signed by Bob's own self-signed `#IDCERT` (`#userid_cert` rule), which is a self-signed root in Alice's keychain.
  - Both cases satisfy the alternation. The `<user>` LVS context variable ensures the signer cert is for the same `<user>` as the precert.
- Calls `SignFinalCert(preWire, rootSigner)` ([boot_sync.go](../ndn/app/boot_sync.go)):

  ```go
  return security.SignCert(security.SignCertArgs{
      Data:      certData,              // = Bob's user-key Data packet (the precert content)
      Signer:    rootCtxSigner,         // = workspace anchor with KeyLocator = anchor cert
      IssuerId:  enc.NewGenericComponent("anchor"),
      NotBefore: time.Now().Add(-time.Hour),
      NotAfter:  time.Now().AddDate(0, 0, 180),
  })
  ```

  Result: Bob's user-key Data packet re-signed with the workspace anchor, issuer-id `anchor`, 180-day validity. The resulting cert name is `/<wksp>/<user>/KEY/<kid>/anchor/<v>`, satisfying `#user_cert <= #wksp_anchor`.

- The owner inserts the final cert into their local keychain, stores it in the local packet store, and publishes it back to the boot-sync SVS group.
- Bob's `participantSub` receives the published final cert, validates it, and inserts it into Bob's keychain.

### 5.5 DSK round-trip and MLS join

Bob requests the DSK over root Sync. A peer that holds the DSK can send an [encrypted response](../ndn/app/encrypt.go). Bob saves the DSK, acknowledges the response and installs the key derived from the PSK and DSK.

Bob publishes a KeyPackage reference on root Sync. The master owner device admits him, advances the epoch and sends a Welcome reference. Bob fetches the Welcome and installs the MLS session keys. See [MLS recovery](./mls-recovery.md) for delayed responses.

---

## 6. URL, modal, and frontend flow

- **Trigger:** [JoinWorkspaceModal.vue](../src/components/home/JoinWorkspaceModal.vue) opens from `/join/:space/`.
- **Detection:** parses `#fj=...` or `?fj=...` (the former is the canonical form; the latter is a fallback for chat clients that strip fragments).
- **Form:** **Joining as** displays `inviteeIdentity`. The label is editable. Submit calls `import_fast_join_identity` and then `Workspace.join(label, name, false, pskBuf, null)`.
- **Result:** navigates to `/<wksp>/` and shows the workspace dashboard.

Each issuance generates a fresh starter certificate. Using the link does not consume it (§9.2).

---

## 7. Worked example

### 7.1 Cast and starting state

- **Alice** owns `/ndn/site/alice`. Her self-signed identity cert is `/ndn/site/alice/KEY/<alice-kid>/identity/<alice-v>`.
- **Bob** already has the identity `/ndn/bob.example` from the DNS challenge in §2.1. This is his first time joining the workspace.
- **Workspace:** `/ndn/site/alice/MarketingTeam`.
- Workspace has PSK `<psk>`, DSK `<dsk>`, MLS group epoch 1 with Alice as sole member.
- Alice publishes in the `/<wksp>/32=boot` Sync group as `32=owner`. The repository at `/ndn/edu/ucla/ndnd/repo` mirrors the group.

Bob's keychain (before joining): testbed root cert, Bob's NDNCERT testbed cert, Bob's self-signed identity cert. No workspace keys.

### 7.2 Alice invites Bob

Alice adds `/ndn/bob.example` in `InvitePeopleModal` and clicks **Invite**. Before creating the bundle, `tryInviteWithFastJoin` publishes Bob's signed invitation to the boot group:

```text
Name: /<wksp>/32=boot/32=INVITE/ndn/bob.example/v=<ts>
Cross-schema rule: NamePrefix=/<wksp>/ndn/bob.example/KEY/_/pre, KeyLocator=/ndn/bob.example/KEY
NotAfter: 50 years after issuance
```

### 7.3 Go-side bundle generation

`make_fast_join_invitation("/ndn/bob.example")` runs on Alice’s workspace API:

```go
// makeFastJoinIdentity:
keyName      := security.MakeKeyName(/ndn/bob.example)
              = /ndn/bob.example/KEY/8b3f9c2e1a0d4756  (8 random bytes)
ephemeralSigner := sig.KeygenEcc(keyName, P-256)
ownerCertName := /ndn/site/alice/KEY/<alice-kid>/identity/<alice-v>
ownerCertWire := (read from local store, ~420 bytes)
ephemeralCert := makeOwnerSignedIdentityCert(ephemeralSigner, aliceSigner, ownerCertName)
                = signed Data packet, IssuerId="ephemeral", NotAfter=+14d, signed by Alice
                → /ndn/bob.example/KEY/8b3f9c2e1a0d4756/ephemeral/<bob-ek-v>
secretWire    := sig.MarshalSecret(ephemeralSigner)
                = self-signed Data packet, Name=/ndn/bob.example/KEY/8b3f9c2e1a0d4756,
                  ContentType=ContentTypeSigningKey, content=ECPrivateKey DER
                // The packet carries the key name and private key (§2.1.1).

bootGroup     := /<wksp>/32=boot
// forgetFastJoinCertForGroup: Bob has no previous fast-join cert in this boot group
// rememberFastJoinCert: store Bob's new cert and mark it unpublished for bootGroup

publishPendingBootFastJoinCerts:
  → publish Bob's signed ephemeral cert as the boot-group SVS payload
  → mark the cert as published for bootGroup on success

NotifyRepoJoin:
  → publish SecurityConfigObject (LVS schema and trust anchors)
  → express RepoCmd{SyncJoin: ...} to /ndn/edu/ucla/ndnd/repo/32=cmd
  → repo joins boot group in passive mode, mirrors state

Invitation returned to JS:
  { owner_cert: ownerCertWire, ephemeral_secret: secretWire, ephemeral_cert: ephemeralCert,
    invitee_identity: "/ndn/bob.example" }
```

### 7.4 URL construction

```ts
const bundle = serializeFastJoinBundle({
    v: 5, label, wksp, psk, inviteeIdentity: '/ndn/bob.example',
    ownerCert, ephemeralSecret, ephemeralCert,
});
// JSON-encode all fields (binaries as base64url), then base64url the whole JSON
const inviteHref = router.resolve({
    name: 'join',
    params: { space: escapeUrlName(wksp) },
    hash: `#fj=${bundle}`,
}).href;
const url = `${window.location.origin}${inviteHref}`;
```

Alice pastes the URL into a chat to Bob.

### 7.5 Bob clicks the URL

`JoinWorkspaceModal.vue` opens. The watcher detects `#fj=`, calls `parseFastJoinBundle`, sets `fastJoin.value = bundle`, prefills label/wksp/psk, and hides the NDN name and PSK inputs. Bob sees **Joining as `/ndn/bob.example`**.

### 7.6 Bob clicks Join

```ts
await ndn.api.import_fast_join_identity(
    bundle.ephemeralSecret, bundle.ephemeralCert, bundle.ownerCert,
);

const pskBuf = utils.fromHex(bundle.psk);
await Workspace.join(label, bundle.wksp, false, pskBuf, null);
```

### 7.7 Go-side import

`importFastJoinIdentity` validates the credentials as described in §5.2.

1. Parse owner cert Data packet. `ContentType == ContentTypeKey` ✓. `!CertIsExpired` ✓. `sig.ValidateData(data, sigCov, data)` (self-signed) ✓.
2. `keychain.InsertCert(ownerCertWire)`. **`trust.PromoteAnchor(ownerCertData, enc.Wire{ownerCertWire})`** — Alice's identity cert is added to Bob's multi-rooted trust set (alongside the testbed root and Bob's own identity cert).
3. `security.DecodeFile(secret)` returns `[bobEphemeralSigner]`. Match KeyName against ephemeral cert's key name.
4. Parse ephemeral cert Data packet. `ContentType` ✓. Not expired ✓. `At(-2) == ephemeralIssuer` ✓. `Signature().KeyName() == ownerCertData.Name()` ✓. `sig.ValidateData(certData, sigCov, ownerCertData)` ✓.
5. `keychain.InsertKey(bobEphemeralSigner)`. `keychain.InsertCert(certWire)`.

Returns `entry`.

Bob's keychain now has: testbed root, Bob's NDNCERT cert, Bob's identity cert, **Alice's identity cert** (promoted), and **Bob's ephemeral key + cert**. No invitation wire is stored (fast-join doesn't carry one).

### 7.8 Bob publishes a BootJoin message

`GetWorkspace(name, ignore)`:

1. `getIdentitySignerForWorkspace(/<wksp>)` probes `/<wksp>/32=KD/32=fast/<candidate-user>` through LVS and returns `bobEphemeralSigner`.
2. The local signer probes find no workspace signer or precertificate for Bob.
3. Participant branch. `client.Store().Get(/<wksp>/32=boot/32=INVITE/ndn/bob.example, true)` returns nil (fast-join path doesn't store an invitation wire). `signPreCert` is called with `invitation=nil`, producing a precert with no `CrossSchema` field. The precert validates against the regular schema rule.
4. `signPreCert(wkspName, bobEphemeralSigner, invitation)`:
   - `userName := /<wksp>/ndn/bob.example`
   - `userKeyName := /<wksp>/ndn/bob.example/KEY/<user-kid>`
   - `userSigner := KeygenEcc(userKeyName, P-256)`
   - `identityCertName := /.../8b3f9c2e1a0d4756/ephemeral/<v>` (the ephemeral cert)
   - `identityCtxSigner := WithKeyLocator(bobEphemeralSigner, identityCertName)`
   - `preCertWire := SignCert` with Signer=identityCtxSigner, IssuerId="pre", NotAfter=+14d, CrossSchema=nil (no cross-schema in fast-join path)
   - Result: `/<wksp>/ndn/bob.example/KEY/<user-kid>/pre/<pre-v>`
   - `keychain.InsertKey(userSigner); keychain.InsertCert(preCertWire.Join())`
5. Bob publishes a BootJoin message containing the precert’s full name. Alice uses that name to fetch the precert.

### 7.9 Alice signs the final cert

Alice's [`ownerSub`](../ndn/app/boot_sync.go) fetches the precert named in Bob's `BootJoin` and imports his self-signed `identity` certificate from `BootJoin.InviteeIdCert` as a peer certificate.

- Alice validates Bob's precert with `client.ValidateExt` using the ephemeral certificate [she stored at issuance](../ndn/app/workspace.go). That certificate chains to her own identity certificate: `#user_precert <= #ephemeral_cert <= #ownerid_cert`.
- `SignFinalCert(preWire, rootSigner)`:
  - `Data = certData` (Bob's user-key Data packet)
  - `Signer = rootCtxSigner` (workspace anchor with KeyLocator = anchor cert)
  - `IssuerId = "anchor"`
  - `NotAfter = now + 180d`
  - Result: `/<wksp>/ndn/bob.example/KEY/<user-kid>/anchor/<final-v>` — satisfies `#user_cert <= #wksp_anchor`.
- Alice inserts the final cert locally, stores it, publishes it back to boot-sync SVS.

### 7.10 Bob receives final cert

Bob's `participantSub` receives the published final cert and `keychain.InsertCert(finalCertWire)`.

### 7.11 DSK round-trip

Bob's `findDskRoutine`:

- Generates X25519 ephemeral keypair.
- Publishes `DSKRequest{ephemeralPub}` in root Sync.
- Alice returns a signed encrypted response named `/<wksp>/root/32=DSK/<ephemeralPub>/v=<time>`.
- Bob decrypts and calls `api.set_encrypt_keys(pskBuf, dsk)`.

### 7.12 MLS join

- `requestMlsJoin`: publishes Bob's MLS key package ref to SVS.
- Alice’s master device admits Bob with `group.addMembers`, advancing the epoch from 1 to 2. Bob joins at epoch 2 using his Welcome. Alice’s device schedules encrypted snapshots for root and each project.

### 7.13 Bob sends "Hi Alice!"

`WorkspaceChat.sendMessage` adds the message to a Y.Array. The Yjs binary update is bundled, encrypted with the epoch-2 MLS exporter secret (`ownly/svs/aead`, 32 bytes), wrapped in `AeadBlock{TLV 0xC6}`, published to SVS. Alice's SVS subscriber decrypts and applies the Yjs update. Alice sees "Hi Alice!".

### 7.14 Final keychain contents

**Bob:**
```
identity/   /ndn/bob.example/KEY/<bob-kid>/identity/<bob-id-v>             (existing, self-signed)
identity/   /ndn/site/alice/KEY/<alice-kid>/identity/<alice-v>           (PROMOTED anchor)
ephemeral/  /ndn/bob.example/KEY/8b3f9c2e1a0d4756/ephemeral/<bob-ek-v>      (new, owner-signed)
pre/        /<wksp>/ndn/bob.example/KEY/<user-kid>/pre/<pre-v>             (new, ephemeral-signed)
anchor/     /<wksp>/ndn/bob.example/KEY/<user-kid>/anchor/<final-v>         (new, anchor-signed, 180d)
key/        /<wksp>/ndn/bob.example/KEY/<user-kid>                          (new, workspace user key)

```

**Alice (post-exchange):**
```
identity/   /ndn/site/alice/KEY/<alice-kid>/identity/<alice-v>           (unchanged)
identity/   /ndn/bob.example/KEY/<bob-kid>/identity/<bob-id-v>             (Bob's self-signed peer certificate)
ephemeral/  /ndn/bob.example/KEY/8b3f9c2e1a0d4756/ephemeral/<bob-ek-v>      (stored by Alice at issuance)
pre/        /<wksp>/ndn/bob.example/KEY/<user-kid>/pre/<pre-v>             (peer precert)
anchor/     /<wksp>/ndn/bob.example/KEY/<user-kid>/anchor/<final-v>         (peer final cert, signed by Alice)
```

Bob appears in Alice's dashboard. Alice can remove him via the standard member-removal flow, which calls `deletePeerIdentityEntries(bob)` to clean up his peer index entry.

### 7.15 Joining from a second device

Bob opens the same link in a second browser already provisioned for `/ndn/bob.example` as in §7.1. `importFastJoinIdentity` imports the same bundled ephemeral key (`8b3f9c2e1a0d4756`) and certificate into that browser's keychain. The second device joins MLS as a separate leaf for the same NDN account.

---

## 8. Security properties

### 8.1 Trust chain

`TrustConfig` is multi-rooted (see §3.3). After fast-join, Bob's trust roots include:

- The built-in testbed root.
- Bob's own self-signed identity cert.
- **Alice's self-signed identity cert** (promoted via `PromoteAnchor` in `importFastJoinIdentity`, see §5.2 step 2).
- Other local and peer identity certificates promoted as anchors.

Bob validates the starter certificate against Alice's promoted identity certificate. The testbed root separately authenticates testbed credentials.

### 8.2 Threat model

| Threat | Mitigation |
|---|---|
| Forged bundle (attacker creates a fake bundle pointing at a workspace they don't own) | The owner cert in the bundle is self-signed; the invitee promotes it as a trust anchor. **Gap:** no check against previously-known owner cert for the same key name. See §9.1. |
| MITM during URL sharing | TLS provides transport security. The bundle itself is not encrypted (intentional, the PSK must be readable). |
| Replayed bundle (same bundle used twice) | The link supplies the same ephemeral private key and certificate on every use (§9.2). |
| Stale bundle (> 14 days old) | `import_fast_join_identity` checks `CertIsExpired` and refuses. |
| Bundle modified in transit (attacker swaps the owner cert) | The ephemeral cert's signature is verified against the owner cert on the invitee side. If the owner cert is swapped, the signature check fails. |
| Owner loses control of their identity cert (key compromise) | Out of scope — same as for any PKI. The owner can re-issue trust anchors via the standard cert rotation flow. |

### 8.3 What fast-join does NOT protect

- **Invitation credentials.** Anyone with the URL has the workspace PSK and the starter private key for the designated invitee. The link carries no MLS epoch keys.
- **Access after admission.** The starter certificate's expiry does not end workspace membership. An admitted device can recover the state shared in snapshots.

---

## 9. Limitations

### 9.1 Trust on first use

`import_fast_join_identity` checks the owner's certificate and self-signature, then promotes the certificate as a local trust anchor. The bundle itself cannot independently establish the owner's identity. Confirm the link with the owner through a trusted channel.

### 9.2 Bundle replay

Accepting the link does not consume it. Reopening it supplies the same ephemeral private key and certificate for the designated invitee (§7.15).

### 9.3 PSK leakage

The PSK is readable in the invitation. The URL fragment stays out of the HTTP request, but a copied link includes the PSK and starter key.

### 9.4 Invitation validity

The [bundled ephemeral certificate](../ndn/app/identity_keys.go) expires 14 days after issuance. Its expiry does not revoke the [cross-schema invitation](../ndn/app/workspace.go) published in §4.2, which expires 50 years after issuance. [Resending the link](../src/services/workspace-invite.ts) issues a fresh bundle without republishing the signed invitation.

### 9.5 Bundle fields

The owner signs the starter certificate. The JSON fields `wksp`, `psk` and `inviteeIdentity` are unsigned. Login checks the name in `inviteeIdentity`. The importer independently derives the identity from the certificate.

### 9.6 Owner certificate validity

The importer checks the supplied owner certificate's validity period. It does not look up the latest version.

---

## 10. File map

| File | Responsibility |
| --- | --- |
| [workspace.go](../ndn/app/workspace.go) | Invitation publication, bundle creation, workspace signer selection and precertificates |
| [identity_keys.go](../ndn/app/identity_keys.go) | Starter certificates, import and peer identity records |
| [boot_sync.go](../ndn/app/boot_sync.go) | Owner and participant Boot Sync handlers and final certificate issuance |
| [schema.trust](../ndn/app/schema.trust) | Trust rules compiled into [schema.tlv](../ndn/app/schema.tlv) |
| [fast-join.ts](../src/services/fast-join.ts) | Bundle serialization and parsing |
| [workspace-invite.ts](../src/services/workspace-invite.ts) | Invitations, link generation and MLS admission |
| [workspace.ts](../src/services/workspace.ts) | Workspace join and DSK exchange |
| [ndn.ts](../src/services/ndn.ts) | TypeScript interface to the Go workspace API |
| [InvitePeopleModal.vue](../src/components/InvitePeopleModal.vue) | Invitation and link sharing |
| [JoinWorkspaceModal.vue](../src/components/home/JoinWorkspaceModal.vue) | Bundle import and join form |

---

## 11. Glossary

- **Ephemeral cert**: a per-invitation P-256 identity cert, signed by the owner's identity cert, with issuer-id `ephemeral`. Valid for 14 days. Its key signs the member’s workspace precertificate.
- **Owner identity cert**: the owner's self-signed `#IDCERT` (`/<owner>/KEY/<kid>/identity/<v>`). Becomes a trust root on the invitee's side via `PromoteAnchor` (one of several roots in the multi-rooted trust set).
- **Workspace anchor**: the workspace's self-signed trust root (`/<owner>/wksp/KEY/<kid>/self/<v>`). Re-signs the final `user_cert` during boot sync.
- **Pre-anchor**: a transitional cert (`/<owner>/wksp/KEY/<kid>/pre/<v>`) signed by the owner's identity cert; bridges the identity cert chain to the workspace anchor.
- **Owner cert**: Alice's member cert (`/<owner>/wksp/32=owner/KEY/<kid>/anchor/<v>`), signed by the workspace anchor with issuer-id `anchor`.
- **User cert / Final cert**: a member cert for a non-owner user, signed by the workspace anchor with issuer-id `anchor`, 180-day validity. Replaces the precert after boot sync.
- **Precert**: a 14-day cert (`/<wksp>/<user>/KEY/<kid>/pre/<v>`) signed by the user's identity or ephemeral key. A locally available invitation supplies the optional `CrossSchema` field. Submitted to boot-sync for owner to re-sign as the final user cert.
- **Cross-schema**: a signed NDN Data packet carrying rules that authorise a key from outside the LVS trust schema to participate in the workspace. Attached to precerts to make them validatable.
- **Peer index**: a `cert → group → published` map, persisted via JS callbacks under `/local/peer-identities`. Tracks which peer certs have been published to which boot-sync groups.
- **Bundle**: the JSON-envelope + base64url-encoded set of three binary fields (owner cert, ephemeral secret, ephemeral cert) plus workspace metadata (label, wksp, psk) and `inviteeIdentity`, embedded in a URL fragment. Version `v: 5`.
- **PromoteAnchor**: the `TrustConfig.PromoteAnchor` operation that installs a self-signed cert as a local trust root. Adds to a multi-rooted set (any root can validate a chain). The key step that lets fast-join work without testbed chaining, but not the only source of trust — the testbed root is always present too.
- The **master owner device** manages ordinary MLS membership and group resets. Other devices can rejoin. See [MLS recovery and known limitations](./mls-recovery.md) for device replacement and the owner recovery exception.
- **Issuer-id**: the second-to-last component of an NDN cert name (e.g. `identity`, `ephemeral`, `pre`, `anchor`, `self`). The LVS schema uses this to classify certs.
- **KD fast selector**: the local signer probe `/<wksp>/32=KD/32=fast/<user>`, resolved through LVS. It selects an owner-signed ephemeral cert for fast join without passing a frontend identity hint.

---

*Bundle format: v5. The envelope includes the designated invitee name alongside the workspace metadata and the three credential packets.*
