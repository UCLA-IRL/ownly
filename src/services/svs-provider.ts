import * as Y from 'yjs';
import * as awareProto from 'y-protocols/awareness.js';

import * as utils from '@/utils';

import type { AwarenessApi, SvsAloApi, WorkspaceAPI, RefreshPongPub, RefreshPingPub, SvsAloSub, MlsRefPub } from '@/services/ndn';
import type { AwarenessLocalState } from '@/services/types';
import { snapshotId as legacySnapshotDoc, type Announcement } from './workspace-snapshot';
import type { ProjDb } from '@/services/database/proj_db';
import { Bundler } from "@/utils/bundler.ts";

const objectRefPrefix = 'object-ref/';

type MlsRefHandler = (pubs: MlsRefPub[]) => Promise<void>;

export function describeYDoc(uuid: string, doc: Y.Doc) {
  return {
    uuid,
    integratedClients: doc.store.clients.size,
    missing: [...(doc.store.pendingStructs?.missing ?? [])].map(([client, clock]) => ({ client, clock })),
    pendingStructBytes: doc.store.pendingStructs?.update.length ?? 0,
    pendingDeleteBytes: doc.store.pendingDs?.length ?? 0,
  };
}

/** Yjs documents and object references backed by an SVS sync group. */
export class SvsProvider {
  // Maps uuids to doc, bundler, and awareness
  private readonly docs = new Map<string, Y.Doc>();
  private readonly bundlers = new Map<string, Bundler>;
  private readonly aware = new Map<string, awareProto.Awareness>();

  private readonly persistDirty = new Set<string>();
  private lastCompaction = 0;
  private isCompacting = false;

  private onMlsKpRef: MlsRefHandler = async () => {};
  private onMlsWelcomeRef: MlsRefHandler = async () => {};
  private onMlsCommitRef: MlsRefHandler = async () => {};
  private mlsCallbacksReady = false;
  private pendingMlsKpRefs: MlsRefPub[] = [];
  private pendingMlsWelcomeRefs: MlsRefPub[] = [];
  private pendingMlsCommitRefs: MlsRefPub[] = [];
  private mlsDispatchTail: Promise<void> = Promise.resolve();
  onObjectRef?: (refs?: Map<string, Announcement>) => void;
  onProjectUpdate?: () => void;
  private subscribed = false;
  private started = false;
  private destroyed = false;
  private startPromise: Promise<void> | null = null;

  private readonly refreshPingSubs = new Set<SvsAloSub<RefreshPingPub>>();
  private readonly refreshPongSubs = new Set<SvsAloSub<RefreshPongPub>>();

  private constructor(
    private readonly db: ProjDb,
    private readonly wksp: WorkspaceAPI,
    public readonly svs: SvsAloApi,
    private readonly project: string,
  ) {}

  public setMlsCallbacks(cb: {
    onMlsKpRef?: MlsRefHandler;
    onMlsWelcomeRef?: MlsRefHandler;
    onMlsCommitRef?: MlsRefHandler;
  }) {
    if (cb.onMlsKpRef) this.onMlsKpRef = cb.onMlsKpRef;
    if (cb.onMlsWelcomeRef) this.onMlsWelcomeRef = cb.onMlsWelcomeRef;
    if (cb.onMlsCommitRef) this.onMlsCommitRef = cb.onMlsCommitRef;
  }

  /**
   * Deliver MLS references buffered during startup. Call this only after the
   * consumer has restored its persisted MLS state.
   */
  public async activateMlsCallbacks(): Promise<void> {
    if (this.mlsCallbacksReady) return;
    this.mlsCallbacksReady = true;
    await this.enqueueMlsDispatch(async () => this.flushPendingMlsRefs());
  }

  private enqueueMlsDispatch(task: () => Promise<void>): Promise<void> {
    const run = this.mlsDispatchTail.then(task, task);
    // Keep one rejected callback from preventing later MLS publications from
    // being handled, while still returning the error to the current caller.
    this.mlsDispatchTail = run.catch(() => {});
    return run;
  }

  private withMlsProgress(pubs: MlsRefPub[]): MlsRefPub[] {
    return pubs.map((pub) => ({
      ...pub,
      markProcessed: async () => { await this.svs.mark_processed?.(pub); },
    }));
  }

  private async flushPendingMlsRefs() {
    const kp = this.pendingMlsKpRefs.splice(0);
    const w = this.pendingMlsWelcomeRefs.splice(0);
    const c = this.pendingMlsCommitRefs.splice(0);

    if (kp.length) await this.onMlsKpRef(kp);
    if (w.length) await this.onMlsWelcomeRef(w);
    if (c.length) await this.onMlsCommitRef(c);
    // Buffered MLS callbacks run after the original Go receive callback, so
    // explicitly retry any publications their newly installed keys unlocked.
    await this.svs.retry_pending_decrypts?.();
  }

  /**
   * Create a new SVS provider for a project.
   *
   * @param wksp Workspace API
   * @param project Project name
   */
  public static async create(wksp: WorkspaceAPI, project: string): Promise<SvsProvider> {
    const provider = await SvsProvider.createPaused(wksp, project);
    try {
      await provider.start();
      return provider;
    } catch (e) {
      // Preserve the startup error; cleanup is best effort because a partially
      // constructed provider is never returned to the caller.
      await provider.destroy().catch(() => {});
      throw e;
    }
  }

  /** Create a provider whose local database is ready but whose SVS loop is paused. */
  public static async createPaused(wksp: WorkspaceAPI, project: string): Promise<SvsProvider> {
    const { db, svs } = await SvsProvider.createComponents(wksp, project);
    return new SvsProvider(db, wksp, svs, project);
  }

  /**
   * Create the SVS instance for the provider.
   * The SVS instance will not be started.
   *
   * @param wksp Workspace API
   * @param project Project name
   */
  public static async createComponents(
    wksp: WorkspaceAPI,
    project: string,
  ): Promise<{
    db: ProjDb;
    svs: SvsAloApi;
  }> {
    const slug = utils.escapeUrlName(wksp.group);
    const db = new _o.ProjDb(`${slug}-${project}`);

    const [istate, publishState] = await Promise.all([
      db.stateGet('svs'),
      db.stateGet('svs-publisher'),
    ]);
    const svs = await wksp.svs_alo(
      `${wksp.group}/${project}`,
      istate,
      async (state: Uint8Array) => {
        await db.statePut('svs', state);
      },
      {
        state: publishState,
        persist: async (state: Uint8Array) => { await db.statePut('svs-publisher', state); },
      },
    );

    return { db, svs };
  }

  /**
   * Destroy the provider.
   * This will stop the SVS instance and clean up all documents.
   */
  public async destroy() {
    if (this.destroyed) return;
    this.destroyed = true;

    // If destruction races startup, wait until start settles before stopping
    // the Go wrapper and closing its database.
    await this.startPromise?.catch(() => {});

    try {
      // Older checked-in WASM builds block if stop() is called before start().
      // Newer wrappers advertise that they can safely release an unstarted ALO.
      if (this.started || this.svs.safe_stop_unstarted) {
        await this.svs.stop();
      }
    } finally {
      this.started = false;
      // Stop network delivery before releasing objects used by its callbacks.
      for (const doc of this.docs.values()) {
        doc.destroy();
      }
      for (const bundler of this.bundlers.values()) {
        bundler.dispose();
      }
      this.docs.clear();
      this.bundlers.clear();
      this.aware.clear();
      await this.db.close();
    }
  }

  /**
   * Start the provider.
   * This will subscribe to updates and load persisted data.
   */
  public async start(): Promise<void> {
    if (this.destroyed) throw new Error('Cannot start a destroyed SVS provider');
    if (this.started) return;
    if (!this.startPromise) {
      this.startPromise = this.startInternal().finally(() => {
        this.startPromise = null;
      });
    }
    await this.startPromise;
  }

  private async startInternal(): Promise<void> {
    if (!this.subscribed) await this.svs.subscribe({
      on_object_ref: async (refs) => {
        // Commit the work before ALO records progress, even if the project is still opening.
        const stored = new Map<string, Announcement>();
        try {
          for (const ref of refs) {
            let entry: [string, Announcement];
            try {
              entry = utils.unbyteify(ref);
            } catch (err) {
              console.warn('Invalid object reference', err);
              continue;
            }
            if (!Array.isArray(entry) || entry.length !== 2) continue;
            if (await this.storeObjectRef(...entry)) stored.set(...entry);
          }
        } finally {
          // A later write failure must not strand the references already saved.
          if (stored.size) this.onObjectRef?.(stored);
        }
      },

      on_yjs_delta: async (pubs) => {
        try {
          // Persist the updates to database
          await this.persist(
            pubs.map((pub) => ({
              uuid: pub.uuid,
              update: pub.binary,
            })),
          );

          // Filter and group updates for loaded documents
          const apply = new Map<string, Uint8Array[]>(); // uuid -> [update]
          for (const pub of pubs) {
            if (this.docs.has(pub.uuid)) {
              const applyList = apply.get(pub.uuid) || [];
              applyList.push(pub.binary);
              apply.set(pub.uuid, applyList);
            }
          }

          // Apply updates to loaded documents in transaction
          for (const [uuid, applyList] of apply) {
            const doc = this.docs.get(uuid);
            doc?.transact(() => {
              for (const update of applyList) {
                Y.applyUpdateV2(doc, update, this);
              }
            }, this);
          }
          if (pubs.some((p) => p.uuid === legacySnapshotDoc)) this.onObjectRef?.();
          if (pubs.some((p) => p.uuid === 'root' || /^[A-Za-z0-9_-]{21}$/.test(p.uuid)))
            this.onProjectUpdate?.();
        } catch (e) {
          console.error('Failed to apply update', e);
          throw e; // Keep failed durable writes unprocessed.
        }
      },

      on_mls_kp_ref: async (pub) => {
        pub = this.withMlsProgress(pub);
        try {
          if (!this.mlsCallbacksReady) { this.pendingMlsKpRefs.push(...pub); return; }
          await this.enqueueMlsDispatch(async () => this.onMlsKpRef(pub));
        } catch (e) {
          console.error('MLS kp callback failed', e);
        }
      },

      on_mls_welcome_ref: async (pub) => {
        pub = this.withMlsProgress(pub);
        try {
          if (!this.mlsCallbacksReady) { this.pendingMlsWelcomeRefs.push(...pub); return; }
          await this.enqueueMlsDispatch(async () => this.onMlsWelcomeRef(pub));
        } catch (e) {
          console.error('MLS welcome callback failed', e);
        }
      },

      on_mls_commit_ref: async (pub) => {
        pub = this.withMlsProgress(pub);
        try {
          if (!this.mlsCallbacksReady) { this.pendingMlsCommitRefs.push(...pub); return; }
          await this.enqueueMlsDispatch(async () => this.onMlsCommitRef(pub));
        } catch (e) {
          console.error('MLS commit callback failed', e);
        }
      },

      on_refresh_ping: async (pubs) => {
        await this.emitBatch(this.refreshPingSubs, pubs);
      },

      on_refresh_pong: async (pubs) => {
        await this.emitBatch(this.refreshPongSubs, pubs);
      },

    });
    this.subscribed = true;
    await this.svs.start();
    this.started = true;
  }

  private async storeObjectRef(name: string, key: Announcement) {
    if (typeof name !== 'string' || typeof key?.session !== 'string') return false;
    await this.db.statePut(objectRefPrefix + name, utils.byteify(key));
    return true;
  }

  // Import old announcements without opening a live YDoc.
  private async importLegacyRefs() {
    const updates = await this.db.updateGetAll(legacySnapshotDoc);
    if (!updates.length) return;
    const doc = new Y.Doc();
    for (const { update } of updates) Y.applyUpdateV2(doc, update);
    for (const [name, key] of doc.getMap<Announcement>('objects')) {
      // Older installs recorded only a one-byte marker for applied snapshots.
      if ((await this.db.stateGet('applied/' + name))?.length === 1)
        await this.db.statePut('applied/' + name, utils.byteify([name, key]));
      else await this.storeObjectRef(name, key);
    }
    await this.db.updateDeleteTill(legacySnapshotDoc, updates[updates.length - 1].id!);
  }

  public async pendingObjectRefs() {
    await this.importLegacyRefs();
    const rows = await this.db.stateList(objectRefPrefix);
    const refs = new Map<string, Announcement>();
    for (const { type, state } of rows)
      refs.set(type.slice(objectRefPrefix.length), utils.unbyteify<Announcement>(state));
    return refs;
  }

  public async finishObjectRef(name: string, verified?: Announcement) {
    // Keep the reference for peer SOS before retiring the pending fetch.
    if (verified) await this.db.statePut('applied/' + name, utils.byteify([name, verified]));
    await this.db.stateDelete(objectRefPrefix + name);
  }

  public async stateGet(type: string): Promise<Uint8Array | undefined> {
    return await this.db.stateGet(type);
  }

  public async getRecoveryStatus() {
    const transport = await this.svs.get_recovery_status?.();
    const docs = [...this.docs.values()];
    return {
      known: !!transport,
      pending: transport?.pending ?? 0,
      missingSessions: transport?.missing_sessions ?? [],
      receivedAt: transport?.received_at ?? 0,
      pendingDocuments: docs.filter((doc) => doc.store.pendingStructs || doc.store.pendingDs).length,
      hasContent: docs.some((doc) => doc.store.clients.size > 0),
    };
  }

  public async getDiagnostics() {
    return {
      ...await this.getRecoveryStatus(),
      documents: [...this.docs.entries()].map(([uuid, doc]) => describeYDoc(uuid, doc)),
    };
  }
  public async statePut(type: string, state: Uint8Array): Promise<void> {
    await this.db.statePut(type, state);
  }

  public onRefreshPing(cb: SvsAloSub<RefreshPingPub>): () => void {
    this.refreshPingSubs.add(cb);
    return () => this.refreshPingSubs.delete(cb);
  }

  public onRefreshPong(cb: SvsAloSub<RefreshPongPub>): () => void {
    this.refreshPongSubs.add(cb);
    return () => this.refreshPongSubs.delete(cb);
  }

  private async emitBatch<T>(subs: Set<SvsAloSub<T>>, pubs: T[]): Promise<void> {
    if (pubs.length === 0) return;
    for (const cb of subs) {
      try {
        await cb(pubs);
      } catch (e) {
        console.error('Failed to handle refresh publication batch', e);
      }
    }
  }

  /**
   * Export the currently persisted Yjs updates for a document as a single
   * merged update. This matches the built-in Go snapshot compression path more
   * closely than rebuilding a fresh full-state update from a temporary doc.
   *
   * @param uuid UUID of the document
   */
  public async exportDocSnapshot(uuid: string): Promise<Uint8Array> {
    const updates = await this.db.updateGetAll(uuid);
    if (updates.length === 0) return new Uint8Array();
    if (updates.length === 1) return updates[0].update;
    return Y.mergeUpdatesV2(updates.map((update) => update.update));
  }

  /** Republish this group's merged Yjs updates and applied object references. */
  public async republishEncryptedState(): Promise<void> {
    const uuids = await this.db.updateListUUID();
    for (const uuid of uuids) {
      if (uuid === legacySnapshotDoc) continue;
      const merged = await this.exportDocSnapshot(uuid);
      if (!(merged instanceof Uint8Array) || merged.byteLength === 0) continue;
      await this.svs.pub_yjs_delta(uuid, merged);
    }
    for (const { state } of await this.db.stateList('applied/')) {
      if (state.length > 1) await this.svs.pub_object_ref(state);
    }
  }

  /**
   * Get a Yjs document from the project.
   *
   *  @param uuid UUID of the document
   */
  public async getDoc(uuid: string): Promise<Y.Doc> {
    let doc = this.docs.get(uuid);
    if (doc) return doc;

    let bundler = this.bundlers.get(uuid);
    if (!bundler) {
      bundler = new Bundler(Y.mergeUpdatesV2,async (update) => {
        // Publish update to SVS
        await this.svs.pub_yjs_delta(uuid, update);
        // Persist the update to IndexedDB
        return await this.persist([{ uuid, update }]);
      });
      // save doc-specific bundler
      this.bundlers.set(uuid, bundler);
    }
    // create new document since it doesn't already exist
    doc = new Y.Doc();
    this.docs.set(uuid, doc);

    // Load updates from IndexedDB
    await this.readInto(doc, uuid);

    // Subscribe to updates
    doc.on('updateV2', async (update, origin) => {
      // Ignore updates from self
      if (origin === this) return;

      // Add update to the bundler which will eventually publish to SVS and store in IndexedDB
      await bundler.produce(update);
    });

    // Cleanup on document destroy
    doc.once('destroy', () => {
      bundler.dispose();
      this.docs.delete(uuid);
      this.bundlers.delete(uuid);
      this.aware.delete(uuid);
    });

    return doc;
  }

  /** A detached copy includes pending local edits without taking ownership of an open editor. */
  public async copyDoc(uuid: string) {
    const doc = new Y.Doc();
    await this.readInto(doc, uuid);
    const live = this.docs.get(uuid);
    if (live) Y.applyUpdateV2(doc, Y.encodeStateAsUpdateV2(live));
    return doc;
  }

  /** Persist and apply updates that have already been published without echoing them. */
  public async mergeSnapshot(docs: Map<string, Uint8Array>) {
    await this.persist([...docs].map(([uuid, update]) => ({ uuid, update })));
    for (const [uuid, update] of docs) {
      const doc = this.docs.get(uuid);
      if (doc) Y.applyUpdateV2(doc, update, this);
    }
  }

  /**
   * Load updates from persistence into a document.
   *
   * @param doc Document to load into
   * @param uuid UUID of the document
   */
  public async readInto(doc: Y.Doc, uuid: string): Promise<void> {
    const updates = await this.db.updateGetAll(uuid);
    doc.transact(() => {
      for (const update of updates) {
        Y.applyUpdateV2(doc, update.update, this);
      }
    }, this);
  }

  /**
   * Publish a blob object to the group
   *
   * @param uuid UUID of the document
   * @param blob Blob to publish
   *
   * @returns Name of the published blob
   */
  public async publishBlob(uuid: string, blob: Uint8Array): Promise<string> {
    const name = `${this.svs.data_prefix}/32=blob/${uuid}/v=${Date.now()}`;
    await this.publishNamedBlob(name, blob);
    return name;
  }

  private isProjectFile(name: string) {
    const prefix = this.wksp.group + '/' + this.project + '/FILE/';
    return this.project !== 'root' && name.startsWith(prefix) &&
      /^[A-Za-z0-9_-]{21}\/(?:[a-f0-9-]{36}\/)?v=[0-9]+$/.test(name.slice(prefix.length));
  }

  private isSharedObject(name: string) {
    const base = this.wksp.group + '/' + this.project + '/';
    return this.isProjectFile(name) || (name.startsWith(base) &&
      /^CK\/[a-f0-9]{32}\/ENCRYPTED-BY\/(?:[a-f0-9]{2})+\/v=[0-9]+$/.test(name.slice(base.length)));
  }

  public async publishNamedBlob(name: string, blob: Uint8Array, reuse = false) {
    const shared = this.isSharedObject(name);
    if (!shared && !name.startsWith(this.svs.data_prefix + '/')) {
      throw new Error('Object is outside this Sync publisher or project file prefix');
    }
    // A cached pre-upgrade WASM would silently publish an unreachable file.
    if ((shared || name.includes('/CK-BATCH/')) && !this.svs.epoch_keys) {
      throw new Error('Encrypted publishing requires the updated Ownly WASM. Reload Ownly.');
    }
    await this.wksp.produce(name, blob, reuse);
    await this.svs.pub_blob_fetch(name, undefined);
  }

  /**
   * Consume a blob object from the network.
   * Strictly speaking, this has nothing to do with SVS, it's a pure network operation.
   */
  public async consumeBlob(name: string, source?: string, mode?: 'signed' | 'header') {
    try {
      return await this.wksp.consume(name, undefined, mode);
    } catch (err) {
      // A peer may be online while the repo is offline or still fetching.
      if (!source || !this.svs.file_forwarding_hint || !this.isSharedObject(name)) throw err;
      return await this.wksp.consume(name, source, mode);
    }
  }

  // Flush a doc's pending Yjs bundle to IndexedDB and SVS
  public async flushDoc(uuid: string): Promise<void> {
    const bundler = this.bundlers.get(uuid);
    if (bundler) await bundler.issue();
  }

  /**
   * Get the awareness instance for a document.
   * If an awareness exists, the same instance will be returned.
   *
   * @param uuid UUID of the document
   */
  public async getAwareness(uuid: string): Promise<awareProto.Awareness> {
    const doc = this.docs.get(uuid);
    if (!doc) throw new Error('Document not loaded');

    let aware = this.aware.get(uuid);
    if (aware) return aware;

    aware = await NdnAwareness.create(this.wksp, this.svs, uuid, doc);
    this.aware.set(uuid, aware);

    return aware;
  }

  /**
   * Check if a FS file is in sync with the document.
   *
   * @param uuid UUID of the document
   * @param mtime Last modified time of the file
   *
   * @returns Last update time if sync is needed, or null if no sync is needed
   */
  public async needsSync(uuid: string, mtime: number): Promise<number | null> {
    // Node can return fractional mtime
    mtime = Math.round(mtime);

    // Get last update time for the document
    const lastUpdate = await this.db.updateLast(uuid);
    if (!lastUpdate) return null;

    // If the file was modified by someone else, we need to sync
    const lastSync = await this.db.fsSyncGet(uuid);
    if (lastSync?.mtime !== mtime) return lastUpdate.utime;

    // Check if the document was modified after the last sync
    if (lastUpdate.utime !== lastSync.utime) return lastUpdate.utime;

    // No sync needed
    return null;
  }

  /**
   * Mark a FS file as in sync with the document.
   *
   * @param uuid UUID of the document
   * @param utime Last update time of the document that was synced
   * @param mtime Last modified time of the file
   */
  public async markSynced(uuid: string, utime: number, mtime: number): Promise<void> {
    // Node can return fractional mtime
    mtime = Math.round(mtime);

    // Mark the document as synced
    await this.db.fsSyncPut({ uuid, utime, mtime });
  }

  /**
   * Persist one or more updates to database.
   * Checks if the document needs compaction.
   */
  private async persist(updates: { uuid: string; update: Uint8Array }[]) {
    const utime = utils.monotonicEpoch();
    const id = await this.db.updatePutAll(updates.map((update) => ({ ...update, utime })));

    // Mark the document as dirty
    for (const { uuid } of updates) {
      this.persistDirty.add(uuid);
    }

    // Compact the database every few updates
    if (this.isCompacting || id - this.lastCompaction < 500) return;
    this.isCompacting = true;
    globalThis.setTimeout(() => this.compact(id), 10); // background
  }

  /**
   * Compact the database.
   * The caller MUST set isCompacting to true before calling this.
   *
   * @todo Move this to a web worker
   */
  private async compact(id: number) {
    try {
      // For the first compaction, check all documents
      if (this.lastCompaction === 0) {
        for (const uuid of await this.db.updateListUUID()) {
          this.persistDirty.add(uuid);
        }
      }

      // Check all dirty documents
      for (const uuid of this.persistDirty) {
        this.persistDirty.delete(uuid);

        // Check if we need to compact this document
        const count = await this.db.updateCount(uuid);
        if (count > 100) {
          let maxId = 0; // last update id we merged

          const updates = await this.db.updateGetAll(uuid);
          for (const update of updates) {
            maxId = Math.max(maxId, update.id!);
          }

          const merged = updates.length === 1
            ? updates[0].update
            : Y.mergeUpdatesV2(updates.map((update) => update.update));

          // Merge updates and delete old ones in a transaction
          const utime = utils.monotonicEpoch();
          await this.db.updatePutAll([{ uuid, utime, update: merged }]);
          await this.db.updateDeleteTill(uuid, maxId);
        }
      }

      this.lastCompaction = id;
    } catch (err) {
      console.error('Failed to compact database', err);
    } finally {
      this.isCompacting = false;
    }
  }
}

/**
 * Yjs awareness backed by an NDN sync group.
 */
class NdnAwareness extends awareProto.Awareness {
  private throttle: number | NodeJS.Timeout = 0;
  private readonly throttleSet: Set<number> = new Set();

  public static async create(
    wksp: WorkspaceAPI,
    svs: SvsAloApi,
    uuid: string,
    doc: Y.Doc,
  ): Promise<NdnAwareness> {
    const ndnAwareness = await svs.awareness(uuid);
    await ndnAwareness.start();

    // Create the awareness instance
    const me = new NdnAwareness(doc);

    // Unhook on document destroy
    doc.once('destroy', async () => {
      me.destroy();
      globalThis.clearTimeout(me.throttle);
      await me.flush(ndnAwareness); // last update
      await ndnAwareness.stop();
    });

    // Make our own color here based on username
    const username = wksp.name ?? 'Unknown';
    const hash1 = utils.cyrb64(username + ':1');
    const hash2 = utils.cyrb64(username + ':2');
    const r = (hash1[0] % 128) + 127;
    const g = (hash1[1] % 128) + 127;
    const b = (hash2[0] % 128) + 127;

    // Set the local user state
    const userState: AwarenessLocalState['user'] = {
      name: username, // common
      color: `#${r.toString(16).padStart(2, '0')}${g.toString(16).padStart(2, '0')}${b.toString(16).padStart(2, '0')}`, // milkdown+monaco
    };
    me.setLocalStateField('user', userState);

    // Check for updates
    me.on('update', ({ added, updated, removed }: any, source: 'local' | 'remote') => {
      // Inject styles for remote updates
      if (source !== 'local') {
        for (const client of added) {
          const state = me.getStates().get(client) as AwarenessLocalState | undefined;
          me.injectStyles(client, state?.user);
        }
        return;
      }

      // Throttle updates
      for (const client of added.concat(updated).concat(removed)) {
        me.throttleSet.add(client);
      }
      if (!me.throttle) {
        me.throttle = globalThis.setTimeout(() => me.flush(ndnAwareness), 250);
      }
    });

    // Subscribe to remote updates
    ndnAwareness.subscribe((pub) => {
      try {
        awareProto.applyAwarenessUpdate(me, pub, 'remote');
      } catch (e) {
        console.error(e);
      }
    });

    return me;
  }

  private async flush(ndnAwareness: AwarenessApi) {
    const updates = Array.from(this.throttleSet);
    const updatesBin = awareProto.encodeAwarenessUpdate(this, updates);
    this.throttle = 0;
    this.throttleSet.clear();
    await ndnAwareness.publish(updatesBin);
  }

  private injectStyles(client: number, user: AwarenessLocalState['user'] | undefined) {
    if (!user?.color) return;
    if (!/^#[0-9a-f]{6}$/i.test(user.color)) {
      console.error('Invalid color', user.name, user.color);
      return;
    }

    if (awarenessHaveStyles.has(client)) return;
    awarenessHaveStyles.add(client);

    if (!awarenessStyles) return;

    // Monaco editor colors (see CodeEditor.vue)
    awarenessStyles.textContent += `
      .yRemoteSelection.yRemoteSelection-${client} {
        background-color: ${user.color};
      }
      .yRemoteSelectionHead.yRemoteSelectionHead-${client} {
        border-color: ${user.color};
      }
      .yRemoteSelectionHead.yRemoteSelectionHead-${client}::after {
        content: "${user.name}";
        background-color: ${user.color};
        color: black;
      }
    `;
  }
}

// Awareness styles go to the head
const awarenessHaveStyles = new Set<number>();
let awarenessStyles: HTMLStyleElement;
if (globalThis.document) {
  awarenessStyles = document.createElement('style');
  globalThis.document.head.appendChild(awarenessStyles);
}
