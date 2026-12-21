<img height=90 src="./src/assets/logo.svg" alt="Ownly" />

Secure decentralized workspace built over the [Named Data Networking](https://named-data.net) stack.

[![ci](https://github.com/pulsejet/ownly/actions/workflows/ci.yml/badge.svg)](https://github.com/pulsejet/ownly/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)
[![Website](https://img.shields.io/website?url=https%3A%2F%2Fownly.work)](https://ownly.work)

## Development Setup

It is recommended to use [VSCode](https://code.visualstudio.com/) with the following extensions:

- [Volar](https://marketplace.visualstudio.com/items?itemName=Vue.volar) for Vue 3 support.
- [ESLint](https://marketplace.visualstudio.com/items?itemName=dbaeumer.vscode-eslint) for TypeScript linting.
- [Prettier](https://marketplace.visualstudio.com/items?itemName=esbenp.prettier-vscode) for code formatting.
- [Go](https://marketplace.visualstudio.com/items?itemName=golang.Go) for Go language support.

For debugging, install the [NDN-Play Devtools](https://chromewebstore.google.com/detail/ndn-play-devtools/iknhkednlmhmcooifnplndiahiopfmnh?hl=en) and [OPFS Viewer](https://chromewebstore.google.com/detail/opfs-viewer/bebjgdnmkhibekhoijhhbdpfdddpefci) extensions.

Install [Go 1.25 or later](https://go.dev/doc/install) for the WebAssembly module.

```sh
npm install     # install dependencies

npm run dev     # vite dev server (HMR)
npm run build   # vite prod build
npm run lint    # eslint

npm run go:wasm # build Go WebAssembly module
```

`npm run dev` and `npm run build` rebuild the Go module and copy its matching
`wasm_exec.js` runtime before starting Vite. After editing Go files while the dev
server is running, run `npm run go:wasm` and reload the browser.

After building, `npm run test:browser:production` checks the production page and
WASM startup in isolated browser profiles. `npm run test:browser` runs the
WASM/IndexedDB integration suite. Set `NDND_CHECKOUT` to a writable copy of the
ndnd source pinned in `ndn/go.mod` for either command.

The latest deployment uses Node version 22.
