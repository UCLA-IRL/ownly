import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { createServer } from 'vite';
import { startForwarder } from './local-forwarder.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const ndnd = process.env.NDND_CHECKOUT;
if (!ndnd) throw new Error('Set NDND_CHECKOUT to the dedicated-store ndnd checkout.');
const artifacts = await mkdtemp(path.join(tmpdir(), 'ownly-revocation-browser-'));
const build = (cwd, target, output, extraEnv = {}) => {
  execFileSync('go', ['test', '-c', '-o', output, target], {
    cwd, env: { ...process.env, ...extraEnv, GOOS: 'js', GOARCH: 'wasm' }, stdio: 'inherit',
  });
};
build(path.join(root, 'ndn'), './app', path.join(artifacts, 'ownly-app.wasm'));
execFileSync('go', ['build', '-o', path.join(artifacts, 'main.wasm'), './cmd'], {
  cwd: path.join(root, 'ndn'), env: { ...process.env, GOOS: 'js', GOARCH: 'wasm' }, stdio: 'inherit',
});
build(ndnd, './std/security', path.join(artifacts, 'ndnd-security.wasm'), { GOWORK: 'off', GOFLAGS: '' });
const goroot = execFileSync('go', ['env', 'GOROOT'], { encoding: 'utf8' }).trim();
const files = new Map([
  ['/main.wasm', path.join(artifacts, 'main.wasm')],
  ['/__test/wasm_exec.js', path.join(goroot, 'lib/wasm/wasm_exec.js')],
  ['/__test/ownly-app.wasm', path.join(artifacts, 'ownly-app.wasm')],
  ['/__test/ndnd-security.wasm', path.join(artifacts, 'ndnd-security.wasm')],
]);
const server = await createServer({
  root, configFile: false,
  optimizeDeps: { entries: ['tests/browser/revocation.ts'], include: ['yjs', 'dexie', 'y-protocols/awareness.js'] },
  resolve: { alias: { '@': path.join(root, 'src') }, dedupe: ['yjs'] },
  define: { __BUILD_VERSION__: JSON.stringify('revocation-test') },
  server: { host: '127.0.0.1', port: 0 },
  plugins: [{
    name: 'revocation-test-artifacts',
    configureServer(vite) {
      vite.middlewares.use((request, response, next) => {
        const file = files.get(request.url);
        if (!file) return next();
        response.setHeader('Content-Type', file.endsWith('.wasm') ? 'application/wasm' : 'application/javascript');
        createReadStream(file).pipe(response);
      });
    },
  }],
});
let browser;
let forwarder;
try {
  forwarder = await startForwarder(ndnd, artifacts);
  await server.listen();
  const address = server.httpServer.address();
  if (!address || typeof address === 'string') throw new Error('No browser-test server address.');
  browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL || undefined });
  const page = await browser.newPage();
  const pageErrors = [];
  let legacyWarnings = 0;
  page.on('console', (message) => {
    if (message.text().includes('resolveCertWire: legacy combined-name cert hit')) legacyWarnings++;
    console.log(message.text());
  });
  page.on('pageerror', (error) => { pageErrors.push(error); console.error(error); });
  await page.goto(`http://127.0.0.1:${address.port}/tests/browser/revocation.html?run=${randomUUID()}`);
  await page.waitForFunction(() => globalThis.__securityTestReady === true);
  await page.evaluate((url) => { globalThis.__dskForwarderUrl = url; }, forwarder.url);
  const assertions = await page.evaluate(() => globalThis.__testIndexedDb());
  console.log(`IndexedDB backend: ${assertions} assertions passed`);
  await page.evaluate(() => globalThis.__runGoTests('/__test/ndnd-security.wasm', '^TestJsRevocationStore'));
  await page.evaluate(() => globalThis.__runGoTests('/__test/ownly-app.wasm', '^TestBrowser'));
  if (legacyWarnings !== 1) throw new Error(`Expected one legacy-certificate warning; got ${legacyWarnings}.`);
  await page.evaluate(() => globalThis.__cleanupSecurityTests());
  await page.evaluate(() => globalThis.__runGoTests('/__test/ownly-app.wasm', '^TestReloadStoreWrite$'));
  await page.reload();
  await page.waitForFunction(() => globalThis.__securityTestReady === true);
  await page.evaluate(() => globalThis.__runGoTests('/__test/ownly-app.wasm', '^TestReloadStoreRead$'));
  await page.evaluate(() => globalThis.__testBackendStartup());
  await page.evaluate(() => globalThis.__cleanupSecurityTests());
  if (pageErrors.length) throw new AggregateError(pageErrors, 'Browser reported unexpected errors.');
  console.log('Browser revocation tests passed.');
  console.log(`WASM test artifacts: ${artifacts}`);
} finally {
  await browser?.close();
  await server.close();
  await forwarder?.close();
}
