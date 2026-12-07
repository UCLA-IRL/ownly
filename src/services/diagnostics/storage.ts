/** A stored row exactly as returned by the database driver. */
export type RawRow = Record<string, unknown>;

/**
 * Read-only access to locally stored Ownly data.
 * Implementations must never create, upgrade, write or delete databases.
 */
export interface SnapshotStorage {
  /** 'indexeddb' (browser) or 'sqlite' (headless Node) */
  readonly kind: string;
  /** Existing database names matching a pattern */
  listDbs(pattern: RegExp): Promise<string[]>;
  /** All rows of a table; null if the database or table does not exist */
  readTable(db: string, table: string): Promise<RawRow[] | null>;
  /** One row by primary key; null if absent */
  readRow(db: string, table: string, keyColumn: string, key: string): Promise<RawRow | null>;
}
