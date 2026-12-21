import { execFileSync, spawn } from 'node:child_process';
import { writeFile } from 'node:fs/promises';
import { createServer, connect } from 'node:net';
import path from 'node:path';

export async function startForwarder(checkout, artifacts) {
  if (!checkout) throw new Error('Set NDND_CHECKOUT to the pinned ndnd source.');
  const binary = path.join(artifacts, 'ndnd');
  execFileSync('go', ['build', '-o', binary, './cmd/ndnd'], {
    cwd: checkout, env: { ...process.env, GOWORK: 'off', GOFLAGS: '' }, stdio: 'inherit',
  });
  const reservation = createServer();
  await new Promise((resolve, reject) => { reservation.once('error', reject); reservation.listen(0, '127.0.0.1', resolve); });
  const port = reservation.address().port;
  await new Promise((resolve) => reservation.close(resolve));
  const config = path.join(artifacts, 'forwarder.json');
  await writeFile(config, JSON.stringify({
    core: { log_level: 'WARN' },
    faces: {
      udp: { enabled_unicast: false, enabled_multicast: false },
      tcp: { enabled: false }, unix: { enabled: false }, http3: { enabled: false },
      websocket: { enabled: true, bind: '127.0.0.1', port },
    },
    fw: { threads: 1 }, mgmt: { allow_localhop: true },
    tables: { content_store: { capacity: 0, admit: false, serve: false }, rib: { readvertise_nlsr: false } },
  }));
  const child = spawn(binary, ['fw', 'run', config], { stdio: ['ignore', 'inherit', 'inherit'] });
  const close = async () => {
    if (child.exitCode !== null) return;
    await new Promise((resolve) => { child.once('exit', resolve); child.kill('SIGTERM'); });
  };
  try {
    for (let attempt = 0; attempt < 100; attempt++) {
      if (child.exitCode !== null) throw new Error(`Local forwarder exited: ${child.exitCode}`);
      const ready = await new Promise((resolve) => {
        const socket = connect(port, '127.0.0.1');
        socket.once('connect', () => { socket.destroy(); resolve(true); });
        socket.once('error', () => resolve(false));
      });
      if (ready) return { url: `ws://127.0.0.1:${port}`, close };
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    throw new Error('Local forwarder did not start.');
  } catch (error) {
    await close();
    throw error;
  }
}
