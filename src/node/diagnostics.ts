/**
 * Ownly headless raw workspace snapshot.
 *
 * Usage: node dist/diagnostics.js </workspace/name> [output.zip]
 *
 * Reads the headless SQLite files in the current directory read-only and
 * writes the same archive format as the browser menu action.
 */

/// <reference types="node" />
/// <reference types="../services.d.ts" />

import fs from 'fs';
import path from 'path';

import { exportWorkspaceSnapshot } from '../services/diagnostics/snapshot';
import { NodeSnapshotStorage } from '../services/diagnostics/storage_node';

async function main() {
  const workspace = process.argv[2];
  if (!workspace) {
    console.error('Usage: node dist/diagnostics.js </workspace/name> [output.zip]');
    process.exit(1);
  }
  const out =
    process.argv[3] ?? `ownly-snapshot-${new Date().toISOString().replace(/[:.]/g, '-')}.zip`;
  const bytes = await exportWorkspaceSnapshot({
    storage: new NodeSnapshotStorage('.'),
    workspace,
    context: {
      environment: 'node',
      build_version: __BUILD_VERSION__,
      node_version: process.version,
    },
  });
  fs.writeFileSync(out, bytes);
  console.log(path.resolve(out));
}

main().catch((e) => {
  console.error('FATAL:', e);
  process.exit(1);
});
