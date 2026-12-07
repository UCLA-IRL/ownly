# Dev2 application staging

Dev2 runs vanilla dev with independent browser storage and fresh workspaces.
It uses the same NFD, NDNCERT, repository, Merkle service, trust schema, and Go
WASM binary as dev. No backend service or protocol change is required.

The frontend is deployed from branch `dev2` at
https://dev2.ownly-dzn.pages.dev. The custom domain `dev2.ownly.work` must use a
proxied CNAME targeting that branch alias.

Workspace creation adds `dev2-` to the workspace identifier, for example
`/ndn/alice%40example.com/dev2-sync-test`. Opening or joining other workspace names
is rejected before network access or fast-join credential import. Invitations
between dev2 users retain the normal Ownly flow.

Browser keychain, packet store, metadata, boot state, and OPFS directories use
dev2-specific names. Sign in and create fresh identity keys; do not import dev's
workspace keys or snapshots. Each workspace gets its own normal Ownly/MLS keys.
The shared CA and backend service identities intentionally remain unchanged.
Dev's telemetry account is disabled in this staging frontend.

This is a fresh baseline for synchronization experiments. It does not contain
the proposed recovery patch or reproduce an existing workspace's missing history.
