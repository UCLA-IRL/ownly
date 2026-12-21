// @vitest-environment node
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { NodeSecurityDb } from './security_db_node';

describe('headless security persistence', () => {
  const connections: NodeSecurityDb[] = [];
  const directories: string[] = [];
  const open = (path: string) => { const db = new NodeSecurityDb(path); connections.push(db); return db; };
  afterEach(async () => {
    for (const db of connections.splice(0)) { try { db.close(); } catch { /* already closed by reopen test */ } }
    for (const directory of directories.splice(0)) await rm(directory, { recursive: true });
  });

  it('atomically preserves immutable records across connections and reopen', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ownly-security-'));
    directories.push(directory);
    const path = join(directory, 'security.db');
    const first = open(path);
    const second = open(path);
    const name = new Uint8Array([8, 1, 65]);
    const wire = new Uint8Array([1, 2, 3]);
    const results = await Promise.all(Array.from({ length: 16 }, (_, i) => (i % 2 ? first : second).insert(name, wire)));
    expect(results.filter((result) => result === 1)).toHaveLength(1);
    expect(results.filter((result) => result === 0)).toHaveLength(15);
    expect(await first.insert(name, new Uint8Array([4]))).toBe(-1);
    first.close(); second.close();
    const reopened = open(path);
    expect(await reopened.get(name)).toEqual(wire);
    expect(await reopened.list(new Uint8Array())).toEqual([wire]);
    expect(await reopened.list(new Uint8Array([8, 1, 66]))).toEqual([]);
  });

  it('retains exact certificate history and signed publication retries', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'ownly-security-'));
    directories.push(directory);
    const db = open(join(directory, 'security.db'));
    const wire = new Uint8Array([1, 2, 3]);
    for (const name of ['key-a/v=1', 'key-a/v=2', 'key-b/v=1']) await db.remember_cert('workspace', 'member', name, wire);
    expect(await db.list_certs('workspace', 'member')).toHaveLength(3);
    expect(await db.list_certs('other', 'member')).toEqual([]);
    expect(await db.get_cert('key-a/v=2')).toEqual(wire);
    await expect(db.remember_cert('workspace', 'member', 'key-a/v=2', new Uint8Array([4]))).rejects.toThrow('Conflicting certificate');
    await db.queue('workspace', 'record', wire);
    await expect(db.queue('workspace', 'record', new Uint8Array([4]))).rejects.toThrow('Conflicting revocation');
    expect(await db.pending('workspace')).toEqual([wire]);
    await db.complete('record');
    expect(await db.pending('workspace')).toEqual([]);
    db.close();
    await expect(db.get(new Uint8Array())).rejects.toThrow();
    await expect(db.insert(new Uint8Array([1]), wire)).rejects.toThrow();
    await expect(db.list(new Uint8Array())).rejects.toThrow();
  });
});
