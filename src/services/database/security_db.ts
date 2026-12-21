import Dexie, { type Table } from 'dexie';

export interface RevocationStoreJS {
  insert(name: Uint8Array, wire: Uint8Array): Promise<1 | 0 | -1>;
  get(name: Uint8Array): Promise<Uint8Array | undefined>;
  list(prefix: Uint8Array): Promise<Uint8Array[]>;
}

export interface SecurityStore extends RevocationStoreJS {
  remember_cert(workspace: string, member: string, name: string, wire: Uint8Array): Promise<void>;
  get_cert(name: string): Promise<Uint8Array | undefined>;
  list_certs(workspace: string, member: string): Promise<string[]>;
  queue(workspace: string, name: string, wire: Uint8Array): Promise<void>;
  pending(workspace: string): Promise<Uint8Array[]>;
  complete(name: string): Promise<void>;
}

type RecordEntry = { name: Uint8Array; wire: Uint8Array };
type CertificateEntry = { name: string; workspace: string; member: string; wire: Uint8Array };
type OutboxEntry = { name: string; workspace: string; wire: Uint8Array };

function equalWire(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((value, i) => value === b[i]);
}

/** Persistent security evidence and publication retries, separate from keychain. */
export class SecurityDb extends Dexie implements SecurityStore {
  records!: Table<RecordEntry, Uint8Array>;
  certificates!: Table<CertificateEntry, string>;
  outbox!: Table<OutboxEntry, string>;

  constructor(name = 'ownly-security') {
    super(name);
    this.version(1).stores({
      records: 'name',
      certificates: 'name, workspace, [workspace+member]',
      outbox: 'name, workspace',
    });
  }

  async insert(name: Uint8Array, wire: Uint8Array): Promise<1 | 0 | -1> {
    return this.transaction('rw', this.records, async () => {
      const current = await this.records.get(name);
      if (current) return equalWire(current.wire, wire) ? 0 : -1;
      await this.records.add({ name, wire });
      return 1;
    });
  }

  async get(name: Uint8Array): Promise<Uint8Array | undefined> {
    return (await this.records.get(name))?.wire;
  }

  async list(prefix: Uint8Array): Promise<Uint8Array[]> {
    const rows = await this.records.toArray();
    return rows
      .filter(({ name }) => name.length >= prefix.length && prefix.every((value, i) => value === name[i]))
      .map(({ wire }) => wire);
  }

  async remember_cert(workspace: string, member: string, name: string, wire: Uint8Array): Promise<void> {
    await this.transaction('rw', this.certificates, async () => {
      const current = await this.certificates.get(name);
      if (current) {
        if (current.workspace !== workspace || current.member !== member || !equalWire(current.wire, wire)) {
          throw new Error(`Conflicting certificate already retained: ${name}`);
        }
        return;
      }
      await this.certificates.add({ name, workspace, member, wire });
    });
  }

  async get_cert(name: string): Promise<Uint8Array | undefined> {
    return (await this.certificates.get(name))?.wire;
  }

  async list_certs(workspace: string, member: string): Promise<string[]> {
    const rows = await (member
      ? this.certificates.where('[workspace+member]').equals([workspace, member])
      : this.certificates.where('workspace').equals(workspace)).toArray();
    return rows.map(({ name }) => name).sort();
  }

  async queue(workspace: string, name: string, wire: Uint8Array): Promise<void> {
    await this.transaction('rw', this.outbox, async () => {
      const current = await this.outbox.get(name);
      if (current) {
        if (current.workspace !== workspace || !equalWire(current.wire, wire)) {
          throw new Error(`Conflicting revocation publication: ${name}`);
        }
        return;
      }
      await this.outbox.add({ workspace, name, wire });
    });
  }

  async pending(workspace: string): Promise<Uint8Array[]> {
    return (await this.outbox.where('workspace').equals(workspace).toArray()).map(({ wire }) => wire);
  }

  async complete(name: string): Promise<void> {
    await this.outbox.delete(name);
  }
}
