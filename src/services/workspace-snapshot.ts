import * as Y from 'yjs';
import { byteify, unbyteify, fromHex } from '@/utils/url';
import type { SvsProvider } from './svs-provider';
import type { WorkspaceProjManager } from './workspace-proj';
import type { IBlobVersion, IProjectFile, NamedCK } from './types';
import type { FileTarget, BatchEntry } from './workspace-objects';

// Reserved for snapshot encryption, never published as a YDoc.
export const snapshotId = 'ownly-snapshots-v3';
const rootDocs = ['proj', 'invite', 'chat'];
const validId = (id: string) => typeof id === 'string' && /^[A-Za-z0-9_-]{21}$/.test(id);
export type Announcement = NamedCK | (NamedCK & { file: string; uuid: string });
type Rotation = {
  issued: FileTarget[];
  snapshotPending?: boolean;
  pending?: { batch?: string; entries: BatchEntry[] };
};
type Header = { version: number; scope: string; rows: [string, number][]; fileKeys: FileTarget[] };

// Only the small index is JSON. Append the Yjs update bytes without base64.
function pack(scope: string, docs: Map<string, Uint8Array>, fileKeys: FileTarget[]) {
  const header = byteify({
    version: 3,
    scope,
    rows: [...docs].map(([uuid, update]) => [uuid, update.length]),
    fileKeys,
  });
  const bytes = new Uint8Array(
    4 + header.length + [...docs.values()].reduce((n, update) => n + update.length, 0),
  );
  new DataView(bytes.buffer).setUint32(0, header.length);
  bytes.set(header, 4);
  let offset = 4 + header.length;
  for (const update of docs.values()) {
    bytes.set(update, offset);
    offset += update.length;
  }
  return bytes;
}

function unpack(scope: string, bytes: Uint8Array) {
  let offset = 4 + new DataView(bytes.buffer, bytes.byteOffset, bytes.length).getUint32(0);
  if (offset > bytes.length) throw new Error('Short snapshot header');
  const header = unbyteify<Header>(bytes.subarray(4, offset));
  if (
    header.version !== 3 ||
    header.scope !== scope ||
    !Array.isArray(header.rows) ||
    !Array.isArray(header.fileKeys) ||
    (scope === 'root' && header.fileKeys.length)
  )
    throw new Error('Invalid group snapshot');
  const docs = new Map<string, Uint8Array>();
  for (const [uuid, length] of header.rows) {
    const valid = scope === 'root' ? rootDocs.includes(uuid) : uuid === 'root' || validId(uuid);
    if (
      !valid ||
      docs.has(uuid) ||
      !Number.isSafeInteger(length) ||
      length <= 0 ||
      offset + length > bytes.length
    )
      throw new Error('Invalid snapshot row');
    const update = bytes.slice(offset, offset + length);
    Y.decodeUpdateV2(update);
    docs.set(uuid, update);
    offset += length;
  }
  if (offset !== bytes.length || !docs.has(scope === 'root' ? 'proj' : 'root'))
    throw new Error('Incomplete group snapshot');
  return { docs, fileKeys: header.fileKeys };
}

type Group = {
  scope: string;
  provider: SvsProvider;
  refresh: (refs?: Map<string, Announcement>) => Promise<void>;
  running: Promise<void>;
  // Track failures independently. Undefined means the queue itself could not be read.
  pending: Set<string | undefined>;
  publishing: Promise<void>;
  needsSnapshot: boolean;
  ownerRetry?: ReturnType<typeof setTimeout>;
  retry?: ReturnType<typeof setTimeout>;
};

export class WorkspaceSnapshots {
  private readonly groups = new Map<string, Group>();
  private stopped = false;
  private readonly publications = new Set<Promise<void>>();

  get pending() {
    return [...this.groups.values()].some((group) => group.pending.size > 0);
  }

  get running() {
    return Promise.all([
      ...this.publications,
      ...[...this.groups.values()].flatMap((group) => [group.running, group.publishing]),
    ]);
  }

  constructor(
    private readonly root: SvsProvider,
    private readonly projects: WorkspaceProjManager,
    private readonly isMaster: () => boolean,
  ) {}

  async start(owner: boolean) {
    await this.attach('root', this.root);
    this.projects.watchProviders(owner, this.attach);
    this.projects.objects.onKeysReady = () => {
      for (const group of this.groups.values()) {
        // Welcome and Commit arrive on root. An already-open project can
        // otherwise wait indefinitely for another publication to retry.
        if (group.scope !== 'root')
          void group.provider.svs
            .retry_pending_decrypts?.()
            .catch((err) => console.warn('Could not retry project updates', group.scope, err));
        void group.refresh();
      }
    };
  }

  private attach = async (scope: string, provider: SvsProvider) => {
    if (this.stopped) return;
    const group: Group = {
      scope,
      provider,
      pending: new Set(),
      needsSnapshot: false,
      publishing: Promise.resolve(),
      running: Promise.resolve(),
      refresh: (refs) => {
        if (!this.stopped) group.running = group.running.then(() => this.restore(group, refs));
        return group.running;
      },
    };
    this.groups.set(scope, group);
    if (scope !== 'root') provider.onProjectUpdate = () => this.retryOwner(group);
    this.retryOwner(group);
    provider.onObjectRef = group.refresh;
    void group.refresh();
  };

  async stop() {
    this.stopped = true;
    this.projects.stopWatching();
    this.projects.objects.onKeysReady = undefined;
    for (const group of this.groups.values()) {
      group.provider.onObjectRef = undefined;
      clearTimeout(group.retry);
      clearTimeout(group.ownerRetry);
      group.provider.onProjectUpdate = undefined;
    }
    await this.running;
  }

  // Session changes must not hold the root MLS handler waiting on project I/O.
  schedule() {
    const task = this.publish().catch((err) =>
      console.warn('Owner snapshot publication failed', err),
    );
    this.publications.add(task);
    void task.finally(() => this.publications.delete(task));
  }

  async publish() {
    if (!this.isMaster() || this.stopped)
      throw new Error('Only the master owner can publish snapshots');
    const session = await this.projects.objects.session();
    const tasks = [this.publishGroup('root', session)];
    for (const { uuid } of this.projects.getProjects()) {
      tasks.push(this.projects.getById(uuid).then(() => this.publishGroup(uuid, session)));
    }
    const results = await Promise.allSettled(tasks);
    for (const result of results) if (result.status === 'rejected') throw result.reason;
  }

  // Serialize owner work per group. A stalled project cannot stall root or a peer.
  private publishGroup(scope: string, session: string, repair = false) {
    const group = this.groups.get(scope);
    if (!group) throw new Error('Snapshot group unavailable');
    const task = group.publishing.then(() => this.capture(group, session, repair));
    group.publishing = task.catch(() => this.retryOwner(group, !repair));
    return task;
  }

  private retryOwner(group: Group, snapshot = false) {
    if (this.stopped || !this.isMaster()) return;
    if (group.scope !== 'root' && !this.projects.getProjects().some((p) => p.uuid === group.scope))
      return;
    group.needsSnapshot ||= snapshot;
    if (group.ownerRetry) return;
    group.ownerRetry = setTimeout(async () => {
      group.ownerRetry = undefined;
      if (this.stopped || !this.isMaster()) return;
      const repair = !group.needsSnapshot;
      group.needsSnapshot = false;
      try {
        const session = this.projects.objects.currentSession;
        if (session) await this.publishGroup(group.scope, session, repair);
      } catch (err) {
        console.warn('Retrying owner publication', group.scope, err);
        this.retryOwner(group, !repair);
      }
    }, 30000);
  }

  private async capture(group: Group, session: string, repair: boolean) {
    const { scope, provider } = group;
    const objects = this.projects.objects;
    const check = () => {
      objects.check(session);
      if (!this.isMaster() || this.stopped) throw new Error('Snapshot publisher changed');
      if (scope !== 'root' && !this.projects.getProjects().some((p) => p.uuid === scope))
        throw new Error('Project removed');
    };
    check();
    const slot = 'rotation/' + session;
    const saved = await provider.stateGet(slot);
    const state: Rotation = saved ? unbyteify(saved) : { issued: [] };
    const save = () => provider.statePut(slot, byteify(state));
    if (state.snapshotPending) repair = false;
    if (repair && scope === 'root') return;
    // A restart may find the snapshot marker before the first batch was sealed.
    const first =
      !repair && (!saved || !!state.snapshotPending) && !state.pending && !state.issued.length;
    if (!repair && !state.snapshotPending) {
      state.snapshotPending = true;
      await save();
    }
    const docs = new Map<string, Uint8Array>();
    const files: FileTarget[] = [];
    const capture = async (uuid: string) => {
      const doc = await provider.copyDoc(uuid);
      docs.set(uuid, Y.encodeStateAsUpdateV2(doc));
      return doc;
    };
    if (scope === 'root') {
      for (const uuid of rootDocs) await capture(uuid);
    } else {
      const directory = await capture('root');
      for (const file of directory.getMap<IProjectFile>('file_list').values()) {
        if (file.path.endsWith('/') || docs.has(file.uuid) || (repair && !file.is_blob)) continue;
        if (!validId(file.uuid)) throw new Error('Invalid document ID');
        const doc = await capture(file.uuid);
        if (!file.is_blob) continue;
        const latest = doc.getArray<IBlobVersion>('blobs').get(0);
        if (!latest?.key || latest.key.session === session) continue;
        files.push({ scope, uuid: file.uuid, name: latest.name, key: latest.key });
      }
    }
    const fileKeys =
      scope === 'root' ? [] : await this.rotate(group, files, session, check, first, state, save);
    if (repair) return;
    check();
    const { name, key } = await objects.publishSnapshot(
      provider,
      scope,
      snapshotId,
      pack(scope, docs, fileKeys),
      session,
    );
    check();
    await this.announce(provider, name, key);
    delete state.snapshotPending;
    await save();
  }

  private async announce(provider: SvsProvider, name: string, key: Announcement) {
    await provider.svs.pub_object_ref(byteify([name, key]));
  }

  // Persist only sealed entries. Retries reuse the original names and ciphertext.
  private async rotate(
    group: Group,
    files: FileTarget[],
    session: string,
    check: () => void,
    first: boolean,
    state: Rotation,
    save: () => Promise<void>,
  ) {
    const { scope, provider } = group;
    const objects = this.projects.objects;
    const source = provider.svs.data_prefix;
    const batchPrefix = this.projects.group + '/' + scope + '/CK-BATCH/';
    // Only reuse work for batches in this project's namespace.
    if (state.pending?.batch && !state.pending.batch.startsWith(batchPrefix)) delete state.pending;
    const issued = new Map<string, FileTarget>();
    for (const item of state.issued) {
      if (item.key.batch) {
        if (!item.key.batch.startsWith(batchPrefix)) continue;
        item.key.source = source;
      }
      issued.set(item.name, item);
    }
    const waiting = new Set(state.pending?.entries.map((entry) => entry.name));
    const pending: BatchEntry[] = [];
    for (const file of files) {
      if (issued.has(file.name) || waiting.has(file.name)) continue;
      try {
        pending.push(await objects.rewrap(provider, file, session));
      } catch (err) {
        check();
        this.retryOwner(group);
        console.warn('Deferring file key', file.name, err);
      }
    }

    const send = async () => {
      const { entries, batch } = state.pending!;
      const refs = entries.map(({ name, uuid, id }) => ({
        name,
        scope,
        uuid,
        key: objects.reference({ name, scope, uuid }, id, session, source, batch),
      }));
      // Network I/O may have outlived the revision or its directory entry.
      const directory = await provider.copyDoc('root');
      const live = new Set(
        [...directory.getMap<IProjectFile>('file_list').values()]
          .filter((f) => f.is_blob)
          .map((f) => f.uuid),
      );
      for (const entry of entries) {
        const doc = await provider.copyDoc(entry.uuid);
        if (
          !live.has(entry.uuid) ||
          doc.getArray<IBlobVersion>('blobs').get(0)?.name !== entry.name
        ) {
          delete state.pending;
          await save();
          throw new Error('File changed during key rotation');
        }
      }
      check();
      if (batch) {
        await provider.publishNamedBlob(batch, byteify({ session, entries }), true);
      } else {
        const ref = refs[0];
        await provider.publishNamedBlob(ref.key.name, fromHex(entries[0].wrapped), true);
        check();
        await this.announce(provider, ref.key.name, { ...ref.key, file: ref.name, uuid: ref.uuid });
      }
      check();
      for (const ref of refs) {
        issued.set(ref.name, ref);
        state.issued.push(ref);
      }
      delete state.pending;
      await save();
    };

    if (state.pending) await send();
    if (first && pending.length) {
      const batch = batchPrefix + crypto.randomUUID() + '/v=' + Date.now();
      state.pending = { batch, entries: pending };
      await save();
      await send();
    } else {
      for (const entry of pending) {
        state.pending = { entries: [entry] };
        await save();
        await send();
      }
    }
    return files.flatMap((file) => issued.get(file.name) ?? []);
  }

  refresh() {
    return Promise.all([...this.groups.values()].map((group) => group.refresh()));
  }

  // Per-group queues let a slow project retry without blocking other groups.
  private async restore(group: Group, incoming?: Map<string, Announcement>) {
    const { scope, provider, pending } = group;
    const objects = this.projects.objects;
    // A new publication must not retry unrelated failures ahead of the timer.
    if (!incoming) pending.clear();
    const refs = incoming ?? await provider.pendingObjectRefs().catch((err) => {
      console.warn('Could not load pending object references', scope, err);
      pending.add(undefined);
      return [];
    });
    for (const [name, key] of refs) {
      if (this.stopped) return;
      if (!key || typeof key !== 'object' || !objects.hasKey(key.session)) continue;
      pending.delete(name);
      try {
        if ('file' in key) {
          let verified: NamedCK | undefined;
          if (
            scope !== 'root' &&
            name === key.name &&
            validId(key.uuid) &&
            typeof key.file === 'string'
          ) {
            const target = { scope, uuid: key.uuid, name: key.file };
            verified = await objects.rememberLate(provider, target, key);
          }
          await provider.finishObjectRef(name, verified);
          continue;
        }
        if (!objects.isSnapshot(scope, name) || (await provider.stateGet('applied/' + name))) {
          await provider.finishObjectRef(name);
          continue;
        }
        pending.add(name);
        const target = { scope, uuid: snapshotId, name };
        const { docs, fileKeys } = unpack(scope, await objects.openSnapshot(provider, target, key));
        for (const file of fileKeys) {
          if (
            file.scope !== scope ||
            !validId(file.uuid) ||
            !docs.has(file.uuid) ||
            file.key.session !== key.session
          )
            throw new Error('Invalid file CK reference');
          const doc = new Y.Doc();
          Y.applyUpdateV2(doc, docs.get(file.uuid)!);
          if (doc.getArray<IBlobVersion>('blobs').get(0)?.name !== file.name)
            throw new Error('Wrong snapshot file revision');
          await objects.rememberWrapping(file, file.key);
        }
        if (this.stopped || !objects.hasKey(key.session)) return;
        await provider.mergeSnapshot(docs);
        await provider.finishObjectRef(name, key);
        pending.delete(name);
      } catch (err) {
        console.warn('Could not restore snapshot', scope, err);
        pending.add(name);
      }
    }
    if (!pending.size) {
      clearTimeout(group.retry);
      group.retry = undefined;
    } else if (!this.stopped && !group.retry) {
      group.retry = setTimeout(() => {
        group.retry = undefined;
        void group.refresh();
      }, 30000);
    }
  }
}
