import Dexie from 'dexie';

import type { RawRow, SnapshotStorage } from './storage';

function openExisting(name: string): Promise<IDBDatabase | null> {
  // Abort creation in the same transaction; never issue a delete request.
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(name);
    let missing = false;
    request.onupgradeneeded = () => {
      missing = true;
      request.transaction!.abort();
    };
    request.onerror = () => (missing ? resolve(null) : reject(request.error));
    request.onsuccess = () => {
      const db = request.result;
      db.onversionchange = () => db.close();
      resolve(db);
    };
  });
}

async function read<T>(
  name: string,
  table: string,
  query: (s: IDBObjectStore) => IDBRequest<T>,
): Promise<T | null> {
  const db = await openExisting(name);
  if (!db) return null;
  try {
    if (!db.objectStoreNames.contains(table)) return null;
    return await new Promise<T>((resolve, reject) => {
      const request = query(db.transaction(table, 'readonly').objectStore(table));
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

export class IDBSnapshotStorage implements SnapshotStorage {
  readonly kind = 'indexeddb';

  async listDbs(pattern: RegExp) {
    return (await Dexie.getDatabaseNames()).filter((n) => pattern.test(n)).sort();
  }

  readTable(db: string, table: string) {
    return read<RawRow[]>(db, table, (s) => s.getAll());
  }

  async readRow(db: string, table: string, _keyColumn: string, key: string) {
    return (await read<RawRow | undefined>(db, table, (s) => s.get(key))) ?? null;
  }
}
