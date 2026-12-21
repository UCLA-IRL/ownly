import * as Y from 'yjs';
import * as awareProto from 'y-protocols/awareness.js';

import * as utils from '@/utils';

import type { AwarenessApi, SvsAloApi, WorkspaceAPI, RefreshPongPub, RefreshPingPub, SvsAloSub, MlsRefPub } from '@/services/ndn';
import type { AwarenessLocalState } from '@/services/types';
import type { ProjDb } from '@/services/database/proj_db';
import { Bundler } from "@/utils/bundler.ts";
import { GlobalBus } from '@/services/event-bus';

/**
 * Yjs documents backed by an SVS sync group.
 */
type MlsRefHandler = (pubs: MlsRefPub[]) => Promise<void>;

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
  private subscribed = false;
  private started = false;
  private destroyed = false;
  private startPromise: Promise<void> | null = null;
  private invitePublishTail: Promise<void> = Promise.resolve();
  private inviteRetryTimer: ReturnType<typeof setInterval> | undefined;
  private inviteRetryRunning = false;

  private readonly refreshPingSubs = new Set<SvsAloSub<RefreshPingPub>>();
  private readonly refreshPongSubs = new Set<SvsAloSub<RefreshPongPub>>();

  private constructor(
    private readonly db: ProjDb,
    private readonly wksp: WorkspaceAPI,
    public readonly svs: SvsAloApi,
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
    try {
      await this.enqueueMlsDispatch(async () => this.flushPendingMlsRefs());
      // Retrying Go publications can dispatch MLS callbacks back here. Do not
      // await that retry while holding the MLS dispatch queue.
      await this.svs.retry_pending_decrypts?.();
    }
    catch (error) { this.mlsCallbacksReady = false; throw error; }
  }

  private enqueueMlsDispatch(task: () => Promise<void>): Promise<void> {
    const run = this.mlsDispatchTail.then(task, task);
    // Keep one rejected callback from preventing later MLS publications from
    // being handled, while still returning the error to the current caller.
    this.mlsDispatchTail = run.catch(() => {});
    return run;
  }

  private async flushPendingMlsRefs() {
    const kp = this.pendingMlsKpRefs.splice(0);
    const w = this.pendingMlsWelcomeRefs.splice(0);
    const c = this.pendingMlsCommitRefs.splice(0);

    if (kp.length) await this.onMlsKpRef(kp);
    if (w.length) await this.onMlsWelcomeRef(w);
    if (c.length) await this.onMlsCommitRef(c);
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
    return new SvsProvider(db, wksp, svs);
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

    const istate = await db.stateGet('svs');
    const svs = await wksp.svs_alo(
      `${wksp.group}/${project}`,
      istate,
      async (state: Uint8Array) => {
        await db.statePut('svs', state);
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
    clearInterval(this.inviteRetryTimer);

    // If destruction races startup, wait until start settles before stopping
    // the Go wrapper and closing its database.
    await this.startPromise?.catch(() => {});
    // Startup may install the retry interval while destruction awaits it.
    clearInterval(this.inviteRetryTimer);
    await this.invitePublishTail;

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
        } catch (e) {
          console.error('Failed to apply update', e);
          throw e;
        }
      },

      on_mls_kp_ref: async (pub) => {
        try {
          if (!this.mlsCallbacksReady) { this.bufferMlsRefs(this.pendingMlsKpRefs, pub); throw new Error('MLS callbacks are not initialized'); }
          await this.enqueueMlsDispatch(async () => this.onMlsKpRef(pub));
        } catch (e) {
          console.error('MLS kp callback failed', e);
          throw e;
        }
      },

      on_mls_welcome_ref: async (pub) => {
        try {
          if (!this.mlsCallbacksReady) { this.bufferMlsRefs(this.pendingMlsWelcomeRefs, pub); throw new Error('MLS callbacks are not initialized'); }
          await this.enqueueMlsDispatch(async () => this.onMlsWelcomeRef(pub));
        } catch (e) {
          console.error('MLS welcome callback failed', e);
          throw e;
        }
      },

      on_mls_commit_ref: async (pub) => {
        try {
          if (!this.mlsCallbacksReady) { this.bufferMlsRefs(this.pendingMlsCommitRefs, pub); throw new Error('MLS callbacks are not initialized'); }
          await this.enqueueMlsDispatch(async () => this.onMlsCommitRef(pub));
        } catch (e) {
          console.error('MLS commit callback failed', e);
          throw e;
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
    this.inviteRetryTimer = setInterval(() => {
      if (this.inviteRetryRunning) return;
      this.inviteRetryRunning = true;
      void this.retryInvitePublication().catch((error) => GlobalBus.emit('wksp-error', error))
        .finally(() => { this.inviteRetryRunning = false; });
    }, 2000);
    await this.retryInvitePublication();
  }

  public async stateGet(type: string): Promise<Uint8Array | undefined> {
    return await this.db.stateGet(type);
  }

  private bufferMlsRefs(target: MlsRefPub[], incoming: MlsRefPub[]): void {
    for (const pub of incoming) {
      if (target.length >= 1024) return;
      if (!target.some((item) => item.publisher === pub.publisher && item.boot_time === pub.boot_time && item.seq_num === pub.seq_num)) target.push(pub);
    }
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

  /**
   * Republish the merged encrypted Yjs history of every persisted document in
   * this SVS group.
   */
  public async republishEncryptedState(): Promise<void> {
    const uuids = await this.db.updateListUUID();
    for (const uuid of uuids) {
      const merged = await this.exportDocSnapshot(uuid);
      if (!(merged instanceof Uint8Array) || merged.byteLength === 0) continue;
      await this.svs.pub_yjs_delta(uuid, merged);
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
        if (uuid === 'invite') return this.publishInviteUpdate(update);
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
    if (uuid === 'invite') {
      const pending = await this.db.stateGet('invite-publication-retry');
      if (pending?.byteLength) {
        await this.persist([{ uuid, update: pending }]);
        Y.applyUpdateV2(doc, pending, this);
      }
    }

    // Subscribe to updates
    doc.on('updateV2', async (update, origin) => {
      // Ignore updates from self
      if (origin === this) return;

      // Add update to the bundler which will eventually publish to SVS and store in IndexedDB
      try { await bundler.produce(update); }
      catch (error) { GlobalBus.emit('wksp-error', error instanceof Error ? error : new Error(String(error))); }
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
    // Seems okay to use ms time as version for now.
    const version = Date.now();

    // Place all blobs under the data prefix.
    const name = `${this.svs.data_prefix}/32=blob/${uuid}/v=${version}`;
    await this.wksp.produce(name, blob);

    // Publish name to sync group for repo to pick up
    await this.svs.pub_blob_fetch(name, undefined);

    return name;
  }

  /**
   * Consume a blob object from the network.
   * Strictly speaking, this has nothing to do with SVS, it's a pure network operation.
   */
  public async consumeBlob(name: string) {
    return await this.wksp.consume(name);
  }

  // Flush a doc's pending Yjs bundle to IndexedDB and SVS
  public async flushDoc(uuid: string): Promise<void> {
    if (uuid === 'invite') {
      const doc = this.docs.get(uuid);
      if (!doc) throw new Error('Invitation document is not loaded');
      await this.publishInviteUpdate(Y.encodeStateAsUpdateV2(doc));
      return;
    }
    const bundler = this.bundlers.get(uuid);
    if (bundler) await bundler.issue();
  }

  public async persistDoc(uuid: string): Promise<void> {
    const doc = this.docs.get(uuid);
    if (!doc) throw new Error(`Document is not loaded: ${uuid}`);
    if (uuid === 'invite') {
      await this.enqueueInviteWork(async () => { await this.stageInviteUpdate(Y.encodeStateAsUpdateV2(doc)); });
      return;
    }
    await this.persist([{ uuid, update: Y.encodeStateAsUpdateV2(doc) }]);
  }

  private enqueueInviteWork(task: () => Promise<void>): Promise<void> {
    const run = this.invitePublishTail.then(() => {
      if (this.destroyed) throw new Error('Cannot publish through a destroyed SVS provider');
      return task();
    });
    this.invitePublishTail = run.catch(() => {});
    return run;
  }

  private async stageInviteUpdate(update: Uint8Array): Promise<Uint8Array> {
    const pending = await this.db.stateGet('invite-publication-retry');
    const merged = pending?.byteLength ? Y.mergeUpdatesV2([pending, update]) : update;
    await this.db.statePut('invite-publication-retry', merged);
    await this.persist([{ uuid: 'invite', update: merged }]);
    const doc = this.docs.get('invite');
    if (doc) Y.applyUpdateV2(doc, merged, this);
    return merged;
  }

  private publishInviteUpdate(update: Uint8Array): Promise<void> {
    return this.enqueueInviteWork(async () => {
      const merged = await this.stageInviteUpdate(update);
      await this.svs.pub_yjs_delta('invite', merged);
      await this.db.statePut('invite-publication-retry', new Uint8Array());
    });
  }

  private async retryInvitePublication(): Promise<void> {
    if (this.destroyed) return;
    const update = await this.db.stateGet('invite-publication-retry');
    if (!this.destroyed && update?.byteLength) await this.publishInviteUpdate(update);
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
