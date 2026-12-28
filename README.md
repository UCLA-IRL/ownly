<p align="center">
  <a href="https://ownly.work/"><img width="108" height="108" src="./public/icons/apple-touch-icon.png" alt="Ownly" /></a>
</p>

<h1 align="center">A workspace your team owns</h1>

<p align="center">
  <strong><a href="https://ownly.work/">Open Ownly</a></strong> ·
  <a href="https://ownly.work/help">Getting Started tutorial</a> ·
  <a href="#development-setup">Run locally</a>
</p>

Ownly is a decentralized workspace for writing together, organizing project
files and discussing ideas. Edit the same document in real time, keep writing
offline and pick up each other's changes when you reconnect.

<p align="center">
  <img src="./src/assets/about/collaboration.png" alt="Two collaborators editing the same Markdown document in Ownly" />
</p>

## How your team stays in sync

- **Local-first editing.** Your device keeps a local copy of the documents you work on. Yjs merges edits made independently, even when they arrive in a different order.
- **User-to-user sharing.** With [Named Data Networking](https://named-data.net), devices can fetch signed updates from each other. A repository can also keep encrypted updates available after the author goes offline.
- **Group encryption.** On the `dev` branch, Ownly uses Messaging Layer Security (MLS) to manage the keys that encrypt workspace edits. When a device joins or leaves the group, members switch to a new key for future edits.

## Try it with a teammate

**Already invited?** Open your invitation link, sign in with the email
address or domain your teammate invited and choose **Join**. Then open
the **documents** project.

To start your own workspace, [open Ownly](https://ownly.work/) in your
browser and verify your email address or domain.

1. On the **Dashboard**, choose **Create a new workspace**. Try `Lab Notes` for the **Dashboard Label** and `lab-notes` for the **Name Identifier**.
2. Open **People & access**, enter your teammate's email address, choose **Add** and create the invitation. Send them the link privately. Keep the workspace open while they join.
3. Open **documents → readme.md** together. Add a heading while your teammate writes a line below it. You should see both edits without refreshing.

For an illustrated walkthrough of creating, joining and sharing a workspace,
open [Getting Started](https://ownly.work/help) from the dashboard sidebar
after signing in. Try the **Editing Together** exercise with a teammate.

## Development Setup

[![ci](https://github.com/UCLA-IRL/ownly/actions/workflows/ci.yml/badge.svg)](https://github.com/UCLA-IRL/ownly/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![Website](https://img.shields.io/website?url=https%3A%2F%2Fownly.work)](https://ownly.work)

Use Node.js 22 and npm. The repository includes the WebAssembly builds.

```sh
npm ci
npm run dev
```

Run `npm run build` for a production build and `npm run lint` to run ESLint
with automatic fixes. To rebuild the Go WebAssembly module, install
[Go 1.25 or later](https://go.dev/doc/install) and run `npm run go:wasm`.

### Editor and debugging tools

These [VS Code](https://code.visualstudio.com/) extensions support the project.

- [Volar](https://marketplace.visualstudio.com/items?itemName=Vue.volar) for Vue 3 support.
- [ESLint](https://marketplace.visualstudio.com/items?itemName=dbaeumer.vscode-eslint) for TypeScript linting.
- [Prettier](https://marketplace.visualstudio.com/items?itemName=esbenp.prettier-vscode) for code formatting.
- [Go](https://marketplace.visualstudio.com/items?itemName=golang.Go) for Go language support.

For debugging, install the [NDN-Play Devtools](https://chromewebstore.google.com/detail/ndn-play-devtools/iknhkednlmhmcooifnplndiahiopfmnh?hl=en) and [OPFS Viewer](https://chromewebstore.google.com/detail/opfs-viewer/bebjgdnmkhibekhoijhhbdpfdddpefci) extensions.

### Technical guides

[Reliability and sync](./docs/reliability.md) ·
[Fast-join](./docs/fast-join.md) ·
[MLS and device recovery](./docs/mls-recovery.md) ·
[Encrypted files and project snapshots](./docs/workspace-objects.md) ·
[History verification](./docs/history-verification.md)
