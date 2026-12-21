import assert from 'node:assert/strict';
import { mkdir, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import { preview } from 'vite';
import { startForwarder } from './local-forwarder.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const output = process.env.BROWSER_ARTIFACTS;
if (output) await mkdir(output, { recursive: true });
const server = await preview({ root, preview: { host: '127.0.0.1', port: 0, open: false } });
let browser;
let forwarder;
try {
  const address = server.httpServer.address();
  assert(address && typeof address !== 'string');
  const origin = `http://127.0.0.1:${address.port}`;
  forwarder = await startForwarder(process.env.NDND_CHECKOUT, await mkdtemp(path.join(tmpdir(), 'ownly-production-browser-')));
  browser = await chromium.launch({ channel: process.env.PLAYWRIGHT_CHANNEL || undefined });
  for (let client = 1; client <= 2; client++) {
    const context = await browser.newContext({ serviceWorkers: 'block' });
    try {
      // Keep this startup check local, including the app's telemetry requests.
      await context.route('**/*', (route) => {
        const url = new URL(route.request().url());
        if (url.hostname === 'fch.ndn.today') {
          return route.fulfill({ json: { routers: [{ connect: forwarder.url }] } });
        }
        if (url.origin === origin) return route.continue();
        return route.abort();
      });
      const page = await context.newPage();
      const errors = [];
      page.on('pageerror', (error) => errors.push(error.message));
      await page.goto(origin);
      for (let load = 1; load <= 2; load++) {
        await page.waitForFunction(() => {
          const api = globalThis.ndn_api;
          return api && typeof api.list_workspace_certs === 'function' &&
            typeof api.revoke_cert === 'function' && typeof api.list_revocations === 'function';
        }, undefined, { timeout: 20_000 });
        await page.getByRole('button', { name: 'Email', exact: true }).waitFor({ state: 'visible' });
        const state = await page.evaluate(async () => ({
          text: document.body.innerText,
          hasTestbedKey: await globalThis.ndn_api.has_testbed_key(),
          certificates: await globalThis._ownly_security_js.certificates.count(),
          records: await globalThis._ownly_security_js.records.count(),
        }));
        assert.match(state.text, /Get started/);
        assert.equal(state.hasTestbedKey, false);
        assert.equal(state.certificates, 0);
        assert.equal(state.records, 0);
        if (load === 1) await page.reload();
      }
      assert.deepEqual(errors, [], `production client ${client} had page errors`);
      if (output) await page.screenshot({ path: path.join(output, `production-client-${client}.png`), fullPage: true });
      console.log(`Production client ${client}: real Vue/WASM startup and reload passed with isolated IndexedDB.`);
    } finally {
      await context.close();
    }
  }
} finally {
  await browser?.close();
  await forwarder?.close();
  await new Promise((resolve, reject) => server.httpServer.close((error) => error ? reject(error) : resolve()));
}
