import { createRequire } from 'node:module';
import type { DatabaseSync } from 'node:sqlite';

import type { SecurityStore } from './security_db';

const sqlite = createRequire(import.meta.url)('node:sqlite') as typeof import('node:sqlite');

function equalWire(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

/** Dedicated security evidence for the headless runtime. */
export class NodeSecurityDb implements SecurityStore {
  private readonly db: DatabaseSync;

  constructor(path = 'ownly-security.db') {
    this.db = new sqlite.DatabaseSync(path);
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS records (name BLOB PRIMARY KEY, wire BLOB NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS certificates (
        name TEXT PRIMARY KEY, workspace TEXT NOT NULL, member TEXT NOT NULL, wire BLOB NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS certificates_member ON certificates (workspace, member);
      CREATE TABLE IF NOT EXISTS outbox (
        name TEXT PRIMARY KEY, workspace TEXT NOT NULL, wire BLOB NOT NULL
      ) STRICT;
      CREATE INDEX IF NOT EXISTS outbox_workspace ON outbox (workspace);
    `);
  }

  async insert(name: Uint8Array, wire: Uint8Array): Promise<1 | 0 | -1> {
    const result = this.db.prepare('INSERT INTO records (name, wire) VALUES (?, ?) ON CONFLICT DO NOTHING').run(name, wire);
    if (result.changes) return 1;
    const current = await this.get(name);
    if (!current) throw new Error('Existing revocation record disappeared');
    return equalWire(current, wire) ? 0 : -1;
  }

  async get(name: Uint8Array): Promise<Uint8Array | undefined> {
    const row = this.db.prepare('SELECT wire FROM records WHERE name = ?').get(name) as { wire: Uint8Array } | undefined;
    return row?.wire;
  }

  async list(prefix: Uint8Array): Promise<Uint8Array[]> {
    const rows = this.db.prepare('SELECT wire FROM records WHERE substr(name, 1, ?) = ? ORDER BY name').all(prefix.length, prefix) as { wire: Uint8Array }[];
    return rows.map(({ wire }) => wire);
  }

  async remember_cert(workspace: string, member: string, name: string, wire: Uint8Array): Promise<void> {
    const result = this.db.prepare('INSERT INTO certificates (workspace, member, name, wire) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING').run(workspace, member, name, wire);
    if (result.changes) return;
    const current = this.db.prepare('SELECT workspace, member, wire FROM certificates WHERE name = ?').get(name) as { workspace: string; member: string; wire: Uint8Array } | undefined;
    if (!current || current.workspace !== workspace || current.member !== member || !equalWire(current.wire, wire)) {
      throw new Error(`Conflicting certificate already retained: ${name}`);
    }
  }

  async get_cert(name: string): Promise<Uint8Array | undefined> {
    const row = this.db.prepare('SELECT wire FROM certificates WHERE name = ?').get(name) as { wire: Uint8Array } | undefined;
    return row?.wire;
  }

  async list_certs(workspace: string, member: string): Promise<string[]> {
    const rows = (member
      ? this.db.prepare('SELECT name FROM certificates WHERE workspace = ? AND member = ? ORDER BY name').all(workspace, member)
      : this.db.prepare('SELECT name FROM certificates WHERE workspace = ? ORDER BY name').all(workspace)) as { name: string }[];
    return rows.map(({ name }) => name);
  }

  async queue(workspace: string, name: string, wire: Uint8Array): Promise<void> {
    const result = this.db.prepare('INSERT INTO outbox (workspace, name, wire) VALUES (?, ?, ?) ON CONFLICT DO NOTHING').run(workspace, name, wire);
    if (result.changes) return;
    const current = this.db.prepare('SELECT workspace, wire FROM outbox WHERE name = ?').get(name) as { workspace: string; wire: Uint8Array } | undefined;
    if (!current || current.workspace !== workspace || !equalWire(current.wire, wire)) {
      throw new Error(`Conflicting revocation publication: ${name}`);
    }
  }

  async pending(workspace: string): Promise<Uint8Array[]> {
    const rows = this.db.prepare('SELECT wire FROM outbox WHERE workspace = ? ORDER BY name').all(workspace) as { wire: Uint8Array }[];
    return rows.map(({ wire }) => wire);
  }

  async complete(name: string): Promise<void> {
    this.db.prepare('DELETE FROM outbox WHERE name = ?').run(name);
  }

  close(): void { this.db.close(); }
}
