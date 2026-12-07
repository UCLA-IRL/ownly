import fs from 'fs';
import path from 'path';
import { DatabaseSync } from 'node:sqlite';

import type { RawRow, SnapshotStorage } from './storage';

/** Headless SQLite reader rooted at a directory; opens existing files read-only only. */
export class NodeSnapshotStorage implements SnapshotStorage {
  readonly kind = 'sqlite';

  constructor(private readonly dir: string = '.') {}

  private query(db: string, table: string, sql: string, ...args: string[]): RawRow[] | null {
    const file = path.join(this.dir, `${db}.db`);
    if (!fs.existsSync(file)) return null;
    const conn = new DatabaseSync(file, { readOnly: true });
    try {
      const t = conn
        .prepare(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`)
        .get(table);
      if (!t) return null;
      return conn.prepare(sql).all(...args) as RawRow[];
    } finally {
      conn.close();
    }
  }

  async listDbs(pattern: RegExp) {
    if (!fs.existsSync(this.dir)) return [];
    return fs
      .readdirSync(this.dir)
      .filter((f) => f.endsWith('.db'))
      .map((f) => f.slice(0, -3))
      .filter((n) => pattern.test(n))
      .sort();
  }

  async readTable(db: string, table: string) {
    return this.query(db, table, `SELECT rowid AS _rowid, * FROM "${table}" ORDER BY rowid`);
  }

  async readRow(db: string, table: string, keyColumn: string, key: string) {
    return (
      this.query(db, table, `SELECT * FROM "${table}" WHERE "${keyColumn}" = ?`, key)?.[0] ?? null
    );
  }
}
