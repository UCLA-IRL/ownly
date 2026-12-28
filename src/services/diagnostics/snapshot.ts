/**
 * Ownly raw workspace snapshot (format v1).
 *
 * Runs only when requested. Copies locally stored rows of one workspace
 * (root and every project database, opened or not) into an uncompressed ZIP.
 * No decoding, replay, hashing or derived values; consumers decode offline.
 */

import * as zip from '@zip.js/zip.js';

import type { SnapshotStorage, RawRow } from './storage';

export const SNAPSHOT_FORMAT = 'ownly-workspace-snapshot';
export const SNAPSHOT_FORMAT_VERSION = 1;

/** Project database tables (see services/database/proj_db*.ts). */
const PROJ_TABLES = ['state', 'updates', 'fs_sync'];

/** Workspace stats fields that are safe to export; key material is never read out. */
const STATS_ALLOW = [
  'label',
  'name',
  'owner',
  'ignore',
  'pendingSetup',
  'revoked',
  'lastAccess',
  'deviceId',
  'isMasterDevice',
  'mlsJoinRequested',
  'mlsJoinRequestedAt',
  'mlsJoinAttempts',
  'mlsOwnerBootstrapped',
  'mlsRecoveryPreviousDeviceId',
  'ownerRecoveryHelper',
  'ownerRecoveryRequestedAt',
];

const OMITTED = [
  'workspace key material (psk, dsk, dskExch, mlsKeys, mlsKeks, objectKeks), non-SVS project state, and other credentials/keystores',
  'ndnd packet store and history outbox',
  'live Y.Doc contents and live SVS state (only obtainable by encoding/computation); persisted rows are included instead',
  'any decoding of Yjs updates, SVS state vectors or NDN names',
];

const AGENTS_MD = `# Ownly workspace snapshot

Raw, read-only copy of one workspace's locally stored data, taken only when
the user clicks "Download snapshot" on the Diagnostics page (or runs the headless CLI).
Snapshot export does not run during normal operation; persisted data is not
decoded or replayed. Live observations on the Diagnostics page are not included.

## Files

- \`manifest.json\`: format/version, created_at, workspace name (= SVS group /
  boot-state key) and slug, storage kind, \`context\` (environment, build,
  local username/identity name, router connection state, when directly
  readable), \`databases[]\` (name, storage location, project id, table JSONL
  paths and row counts; \`null\` = table/db absent), \`skipped_databases[]\`
  (local databases whose workspace ownership is ambiguous and were not read),
  \`errors[]\` (read failures), \`omitted[]\`.
- \`stats.json\`: allow-listed workspace stats fields (no key material).
- \`boot_state.json\` + \`.bin\`: persisted boot-sync row, keyed by
  \`manifest.boot_group\` (\`<workspace>/32=boot\`).
- \`db/<index>/<table>.jsonl\`: one JSON object per exported row in store
  order. The manifest maps these paths to local database names:
  \`<slug>-root\` for the workspace root and \`<slug>-<21 chars>\` for a
  project. Tables: \`state\` (only rows of type \`svs\`), \`updates\` (one Yjs **v2** update per row,
  \`id\` + \`uuid\` (document id) + \`utime\`), \`fs_sync\`.
- Byte values are never inlined: the field becomes \`{"$bin": "<path>"}\` and
  that file holds the exact stored bytes. NDN names inside stay TLV-encoded;
  strings are verbatim. SQLite rows add \`_rowid\` and name the update column
  \`update_bin\` (IndexedDB: \`update\`). ZIP entries are stored, not deflated.

## Not included

Edits still in the in-memory bundler (not yet persisted to \`updates\`) are
absent: no existing API exposes them as raw bytes without encoding. Live
Y.Doc/SVS memory, keys/credentials, the ndnd packet store and history outbox
(keyed by identity log scope, shared across workspaces) are also absent.

## Handling

- Yjs: rows of one \`uuid\` form one document; apply the \`$bin\` bytes with
  \`Y.applyUpdateV2\` in ascending \`id\` (order-independent in Yjs, but \`id\`
  is insertion order). Root database documents describe projects and files;
  project ids are the database suffix.
- SVS / boot state: \`$bin\` bytes are stored NDN TLV exactly as persisted
  (state vector entries); decode with any NDN TLV library.
- Missing data: an absent table or database is \`null\`/missing in
  \`manifest.json\`; read failures are listed in \`errors[]\`. Tables are read
  one at a time, so rows written during export may be inconsistent between
  tables.
- Provenance: rows show what this device has stored, not who published what
  or when it was published.
`;

export type SnapshotOptions = {
  storage: SnapshotStorage;
  /** Workspace name as stored (e.g. /ndn/org/wksp) */
  workspace: string;
  /** Values already available at click time (environment, build, connection...) */
  context: Record<string, unknown>;
};

function slugOf(name: string): string {
  if (name[0] === '/') name = name.slice(1);
  return name.replace(/-/g, '--').replace(/\//g, '-');
}

/** Build the snapshot ZIP and return its bytes. */
export async function exportWorkspaceSnapshot(opts: SnapshotOptions): Promise<Uint8Array> {
  const { storage, workspace } = opts;
  const enc = new TextEncoder();
  const writer = new zip.ZipWriter(new zip.Uint8ArrayWriter(), { level: 0 });
  const add = (path: string, data: Uint8Array | string) =>
    writer.add(path, new zip.Uint8ArrayReader(typeof data === 'string' ? enc.encode(data) : data));

  // Replace byte fields with references to raw files.
  const externalize = async (row: RawRow, prefix: string): Promise<RawRow> => {
    const out: RawRow = {};
    for (const [index, [k, v]] of Object.entries(row).entries()) {
      if (v instanceof Uint8Array || v instanceof ArrayBuffer) {
        const path = `${prefix}.${index}.bin`;
        await add(path, v instanceof ArrayBuffer ? new Uint8Array(v) : v);
        out[k] = { $bin: path };
      } else {
        out[k] = v;
      }
    }
    return out;
  };

  const slug = slugOf(workspace);
  const esc = slug.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  const errors: { what: string; error: string }[] = [];
  const attempt = async <T>(what: string, fn: () => Promise<T>): Promise<T | null> => {
    try {
      return await fn();
    } catch (e) {
      errors.push({ what, error: String(e) });
      return null;
    }
  };

  // Workspace stats: allow-listed fields only.
  const stats = await attempt('ownly/workspaces', async () => {
    const statsRow = await storage.readRow('ownly', 'workspaces', 'name', workspace);
    if (!statsRow) {
      return null;
    }
    const src = (
      typeof statsRow.stats === 'string' ? JSON.parse(statsRow.stats) : statsRow
    ) as Record<string, unknown>;
    return Object.fromEntries(STATS_ALLOW.filter((k) => k in src).map((k) => [k, src[k]]));
  });

  // Persisted boot-sync state (IndexedDB 'ownly-boot'.state keyed by group; SQLite boot_state.group_name).
  const bootTable = storage.kind === 'sqlite' ? 'boot_state' : 'state';
  const bootGroup = `${workspace}/32=boot`;
  const bootRow = await attempt(`ownly-boot/${bootTable}`, () =>
    storage.readRow('ownly-boot', bootTable, 'group_name', bootGroup),
  );
  if (bootRow) {
    await add('boot_state.json', JSON.stringify(await externalize(bootRow, 'boot_state'), null, 2));
  }

  const databases = [];
  const skipped: { name: string; reason: string }[] = [];
  const candidates =
    (await attempt('list databases', () => storage.listDbs(new RegExp(`^${esc}-(root|.{21})$`)))) ??
    [];
  const dbNames = [];
  for (const db of candidates) {
    // `<slug>-<16 chars>-root` is also the root database of a child workspace.
    if (db !== `${slug}-root` && db.endsWith('-root')) {
      skipped.push({ name: db, reason: 'ambiguous workspace ownership' });
      continue;
    }
    dbNames.push(db);
  }
  for (const [index, db] of dbNames.entries()) {
    const tables: Record<string, { path: string; rows: number } | null> = {};
    for (const table of PROJ_TABLES) {
      const rows = await attempt(`${db}/${table}`, async () => {
        if (table === 'state') {
          const row = await storage.readRow(db, table, 'type', 'svs');
          return row ? [row] : [];
        }
        return storage.readTable(db, table);
      });
      if (!rows) {
        tables[table] = null;
        continue;
      }
      const path = `db/${index}/${table}.jsonl`;
      const lines = [];
      for (const [i, row] of rows.entries()) {
        lines.push(JSON.stringify(await externalize(row, `db/${index}/${table}/${i}`)) + '\n');
      }
      await add(path, lines.join(''));
      tables[table] = { path, rows: rows.length };
    }
    const location = storage.kind === 'sqlite' ? `${db}.db` : `IndexedDB:${db}`;
    databases.push({ name: db, location, project: db.slice(slug.length + 1), tables });
  }

  if (stats) {
    await add('stats.json', JSON.stringify(stats, null, 2));
  }
  await add('AGENTS.md', AGENTS_MD);
  await add(
    'manifest.json',
    JSON.stringify(
      {
        format: SNAPSHOT_FORMAT,
        version: SNAPSHOT_FORMAT_VERSION,
        created_at: new Date().toISOString(),
        workspace,
        slug,
        storage: storage.kind,
        context: opts.context,
        stats: stats ? 'stats.json' : null,
        boot_state: bootRow ? 'boot_state.json' : null,
        boot_group: bootGroup,
        databases,
        skipped_databases: skipped,
        errors,
        omitted: OMITTED,
      },
      null,
      2,
    ),
  );
  return await writer.close();
}
