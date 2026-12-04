import { exportWorkspaceSnapshot } from './snapshot';
import { IDBSnapshotStorage } from './storage_browser';

/** Export the stored data of a workspace as a raw snapshot ZIP and save it locally. */
export async function downloadWorkspaceSnapshot(
  workspace: string,
  username: string,
): Promise<string> {
  const bytes = await exportWorkspaceSnapshot({
    storage: new IDBSnapshotStorage(),
    workspace,
    context: {
      environment: 'browser',
      username,
      build_version: __BUILD_VERSION__,
      user_agent: globalThis.navigator?.userAgent ?? null,
      connection: globalThis._ndnd_conn_state ?? null,
    },
  });
  const fileName = `ownly-snapshot-${new Date().toISOString().replace(/[:.]/g, '-')}.zip`;
  const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type: 'application/zip' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
  return fileName;
}
