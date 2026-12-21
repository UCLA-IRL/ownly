import * as Y from 'yjs';
import Dexie from 'dexie';

import { SecurityDb } from '../../src/services/database/security_db';
import { StoreDexie } from '../../src/services/database/store_js';
import ndn from '../../src/services/ndn';
import { WorkspaceInviteManager } from '../../src/services/workspace-invite';
import { SvsProvider } from '../../src/services/svs-provider';
import { IDBProjDb } from '../../src/services/database/proj_db_browser';
import { IDBStatsDb } from '../../src/services/database/stats_browser';
import { OpenMlsLiteClient, type OpenMlsLiteGroup } from '../../src/services/openmls-lite';
import { encodeMlsIdentity } from '../../src/services/mls-identity';
import type { SvsAloApi, WorkspaceAPI } from '../../src/services/ndn';
import type { IWkspStats } from '../../src/services/types';

const run = new URLSearchParams(location.search).get('run') ?? crypto.randomUUID();
const connections: SecurityDb[] = [];
const projectDatabases = new Set<string>();
const createStore = (name: string) => {
  const db = new SecurityDb(`ownly-test-${run}-${name}`);
  connections.push(db);
  return db;
};

function check(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

const host = globalThis as typeof globalThis & {
  __newRevocationTestStore: typeof createStore;
  __runMemberRemovalFlow: (api: typeof ndn.api, workspace: WorkspaceAPI, svs: SvsAloApi, member: string, cert: Uint8Array, mls: boolean, recover: boolean, expectedFailure?: 'enumeration' | 'owner') => Promise<unknown>;
  __failRecordWrites: (db: SecurityDb) => () => void;
  __failCertificateReads: (db: SecurityDb) => () => void;
  __runInvitePublicationRetry: (workspace: WorkspaceAPI, svs: SvsAloApi, resume: () => void) => Promise<void>;
  __assertInviteUpdate: (binary: Uint8Array) => void;
  __newPacketStore: (name: string) => StoreDexie;
  __failPacketWrites: (store: StoreDexie) => () => void;
  __newBootCheckpointStore: (name: string) => { persist: (group: string, wire: Uint8Array) => Promise<void>; load: (group: string) => Promise<Uint8Array | undefined>; fail_writes: (key: string) => () => void };
  __membershipGate: (api: typeof ndn.api, workspace: string, member: string) => { certificate: (workspace: string, member: string, cert: string) => Promise<boolean>; wait: () => Promise<void>; close: () => void };
  __runGoTests: (url: string, filter: string) => Promise<void>;
  __testIndexedDb: () => Promise<number>;
  __testBackendStartup: () => Promise<void>;
  __testMlsTransitions: (ownerCert: Uint8Array, memberCert: Uint8Array) => Promise<number>;
  __testInviteAdmissionRecovery: (ownerCert: Uint8Array) => Promise<number>;
  __testLateCertificateRetry: (api: typeof ndn.api, workspace: WorkspaceAPI, svs: SvsAloApi, member: string, certificate: string, security: SecurityDb) => Promise<number>;
  __cleanupSecurityTests: () => Promise<void>;
  __securityTestReady: boolean;
};

host.__newRevocationTestStore = createStore;
host.__newPacketStore = (name) => {
  const databaseName = `ownly-test-${run}-packets-${name}`;
  projectDatabases.add(databaseName);
  return new StoreDexie(databaseName);
};
host.__failPacketWrites = (store) => {
  const db = (store as unknown as { db: Dexie }).db;
  const fail = () => { Dexie.currentTransaction?.abort(); };
  db.table('packets').hook('creating').subscribe(fail);
  return () => db.table('packets').hook('creating').unsubscribe(fail);
};
host.__runInvitePublicationRetry = async (workspace, svs, resume) => {
  const databaseName = `ownly-test-${run}-invite-retry`;
  projectDatabases.add(databaseName);
  const db = new IDBProjDb(databaseName);
  const provider = Reflect.construct(SvsProvider, [db, workspace, svs]) as SvsProvider;
  const publish = provider as unknown as { publishInviteUpdate: (binary: Uint8Array) => Promise<void> };
  const first = new Y.Doc();
  const second = new Y.Doc();
  try {
    first.getMap('members').set('first', true);
    second.getMap('members').set('second', true);
    let failed = false;
    try { await publish.publishInviteUpdate(Y.encodeStateAsUpdateV2(first)); } catch { failed = true; }
    check(failed && (await db.stateGet('invite-publication-retry'))?.byteLength, 'failed membership publication was lost');
    resume();
    await publish.publishInviteUpdate(Y.encodeStateAsUpdateV2(second));
    check(!(await db.stateGet('invite-publication-retry'))?.byteLength, 'successful membership publication remained queued');
  } finally {
    first.destroy(); second.destroy();
    await provider.destroy();
  }
};
host.__assertInviteUpdate = (binary) => {
  const received = new Y.Doc();
  try {
    Y.applyUpdateV2(received, binary);
    check(received.getMap('members').get('first') && received.getMap('members').get('second'), 'later publication discarded an earlier failed membership update');
  } finally { received.destroy(); }
};
host.__testBackendStartup = async () => {
  await ndn.setup();
  check(typeof ndn.api.on_workspace_certificate === 'function', 'main WASM lacks the certificate intake callback');
  check(typeof ndn.api.begin_member_removal === 'function', 'main WASM lacks the removal coordination API');
  check((await ndn.api.list_revocations('/ndn/test/research')).length === 0, 'fresh main WASM store was not empty');
  let denied = false;
  try { await ndn.api.check_revocation_owner(); } catch { denied = true; }
  check(denied, 'main WASM allowed revocation without an active owner workspace');
  for (const connection of Dexie.connections) projectDatabases.add(connection.name);
};

host.__testMlsTransitions = async (ownerCert, memberCert) => {
  const previousApi = ndn.api;
  const previousServices = globalThis._o;
  let assertions = 0;
  const assert = (condition: unknown, message: string) => { check(condition, message); assertions++; };
  type ManagerState = {
    mlsClient: OpenMlsLiteClient | null; mlsGroup: OpenMlsLiteGroup | null;
    wsmeta: IWkspStats;
    seenMlsPub: Set<string>;
    onMlsCommitRefs: (pubs: unknown[]) => Promise<void>;
    onMlsWelcomeRefs: (pubs: unknown[]) => Promise<void>;
    onMlsKpRefs: (pubs: unknown[]) => Promise<void>;
  };
  const clients: OpenMlsLiteClient[] = [];
  const devices: Record<string, string> = {
    'owner-A': '11111111-1111-4111-8111-111111111111',
    'member-B': '22222222-2222-4222-8222-222222222222',
    'member-C': '33333333-3333-4333-8333-333333333333',
    'owner-D': '44444444-4444-4444-8444-444444444444',
    'owner-E': '55555555-5555-4555-8555-555555555555',
  };
  const providers: SvsProvider[] = [];
  const managers: WorkspaceInviteManager[] = [];
  const failed = async (task: () => Promise<unknown>) => { try { await task(); return false; } catch { return true; } };
  const makeClient = async (owner: boolean, device: string) => {
    const client = await OpenMlsLiteClient.create(owner ? ownerCert : memberCert, encodeMlsIdentity(owner ? '/ndn/alice' : '/ndn/bob', devices[device]));
    clients.push(client);
    return client;
  };
  const fixture = async (owner: boolean) => {
    const name = `ownly-test-${run}-mls-transition-${crypto.randomUUID()}`;
    projectDatabases.add(name); projectDatabases.add(`${name}-stats`);
    const stats = new IDBStatsDb(`${name}-stats`);
    globalThis._o = { ...previousServices, stats };
    ndn.api = { reconcile_workspace_certs: async () => {} } as typeof ndn.api;
    const db = new IDBProjDb(name);
    const blobs = new Map<string, Uint8Array>();
    const published: Uint8Array[] = [];
    const consumed: string[] = [];
    let rejectWelcome = false;
    const workspace = {
      name: owner ? '/ndn/alice' : '/ndn/bob', group: '/ndn/alice/research',
      export_workspace_cert: async () => owner ? ownerCert : memberCert,
      set_encrypt_key: async () => {},
      set_encrypt_keys: async () => {},
      consume: async (blob: string) => { consumed.push(blob); return { data: blobs.get(blob)!, name: blob }; },
      produce: async (blob: string, wire: Uint8Array) => { blobs.set(blob, wire); published.push(wire.slice()); },
    } as WorkspaceAPI;
    const svs = {
      data_prefix: '/ndn/alice/research/root', pub_blob_fetch: async () => '',
      pub_yjs_delta: async () => {}, pub_mls_commit_ref: async () => '',
      pub_mls_kp_ref: async () => '',
      pub_mls_welcome_ref: async () => { if (rejectWelcome) throw new Error('injected Welcome publication failure'); return ''; },
      retry_pending_decrypts: async () => {},
    } as unknown as SvsAloApi;
    const provider = Reflect.construct(SvsProvider, [db, workspace, svs]) as SvsProvider;
    providers.push(provider);
    const metadata = { name: workspace.group, label: 'test', owner, isMasterDevice: owner, deviceId: devices[owner ? 'owner-A' : 'member-B'], psk: '11'.repeat(32), dsk: '22'.repeat(32) } as IWkspStats;
    const doc = await provider.getDoc('invite');
    doc.getMap('owner-control').set('masterDeviceId', devices['owner-A']);
    doc.getMap('invite-map').set('/ndn/bob', { name: '/ndn/bob' });
    await provider.persistDoc('invite');
    let manager = Reflect.construct(WorkspaceInviteManager, [workspace, metadata, provider, doc]) as WorkspaceInviteManager;
    const observers = manager as unknown as { removalObserver: () => void; ownerControlObserver: () => void };
    doc.getMap('removed-members').observe(observers.removalObserver);
    doc.getMap('invite-map').observe(observers.removalObserver);
    doc.getMap('owner-control').observe(observers.ownerControlObserver);
    managers.push(manager);
    const state = () => manager as unknown as ManagerState;
    const restart = async () => {
      await manager.destroy();
      const restoredMetadata = await stats.get(workspace.group) ?? {
        name: workspace.group, label: 'test', owner, isMasterDevice: owner, deviceId: devices[owner ? 'owner-A' : 'member-B'],
        psk: '11'.repeat(32), dsk: '22'.repeat(32),
      } as IWkspStats;
      manager = await WorkspaceInviteManager.create(workspace, restoredMetadata, provider);
      managers.push(manager);
    };
    const abortWrites = (table: Dexie.Table, key?: string) => {
      const abort = (primaryKey: unknown) => { if (!key || primaryKey === key) Dexie.currentTransaction?.abort(); };
      const abortUpdate = (_changes: unknown, primaryKey: unknown) => abort(primaryKey);
      table.hook('creating').subscribe(abort);
      table.hook('updating').subscribe(abortUpdate);
      return () => { table.hook('creating').unsubscribe(abort); table.hook('updating').unsubscribe(abortUpdate); };
    };
    const requestJoins = () => Promise.allSettled([
      manager.requestMlsJoin(), manager.requestOwnerRecoveryMlsJoin('/ndn/helper'),
    ]);
    const onAdvance = (callback: (sessionId: string) => Promise<void>) => manager.setOnOwnerSessionAdvanced(callback);
    const join = (welcome: Uint8Array, sessionId: string) => manager.joinMlsFromWelcome(welcome, sessionId);
    const setMaster = async (deviceId: string) => {
      doc.getMap('owner-control').set('masterDeviceId', deviceId);
      await provider.persistDoc('invite');
    };
    return { db, stats, blobs, published, consumed, state, restart, abortWrites, requestJoins, onAdvance, join, setMaster, rejectWelcome: (value: boolean) => { rejectWelcome = value; } };
  };
  const ref = (invitee: string, session: string, seq: number) => ({ publisher: '/32=owner', boot_time: 1, seq_num: seq, invitee, session_id: session, blob_name: `blob-${seq}` });
  const session = (group: OpenMlsLiteGroup) => `${Array.from(group.groupIdBytes(), (byte) => byte.toString(16).padStart(2, '0')).join('')}:${group.epoch()}`;
  try {
    const commitFixture = await fixture(false);
    const owner = await makeClient(true, 'owner-A');
    const member = await makeClient(false, 'member-B');
    const ownerGroup = owner.createGroup();
    const joined = ownerGroup.addMembers([member.keyPackage()]); ownerGroup.mergePendingCommit();
    commitFixture.state().mlsClient = member;
    commitFixture.state().mlsGroup = member.joinFromWelcome(joined.welcome);
    const extra = await makeClient(false, 'member-C');
    const next = ownerGroup.addMembers([extra.keyPackage()]); ownerGroup.mergePendingCommit();
    const commitRef = ref('__mls_commit_broadcast__', session(ownerGroup), 1);
    commitFixture.blobs.set(commitRef.blob_name, next.commit);
    const authorizedSession = session(commitFixture.state().mlsGroup!);
    for (const [index, target] of ['__mls_reset__', '/ndn/bob'].entries()) {
      const denied = { ...ref(target, session(ownerGroup), 30 + index), publisher: '/ndn/charlie' };
      await commitFixture.state().onMlsCommitRefs([denied]);
      assert(session(commitFixture.state().mlsGroup!) === authorizedSession && !commitFixture.state().wsmeta.revoked, 'ordinary publisher changed terminal MLS state');
      assert(!(await commitFixture.db.stateGet('mls/terminal-action/v1'))?.byteLength, 'unauthorized terminal reference created a journal');
      const deniedReceipt = `mls/terminal-receipt/v1/${encodeURIComponent(`${denied.publisher}|${denied.boot_time}|${denied.seq_num}`)}`;
      assert(!(await commitFixture.db.stateGet(deniedReceipt))?.byteLength, 'unauthorized terminal reference created a completion receipt');
    }
    const statsTable = (commitFixture.stats as unknown as { db: Dexie }).db.table('workspaces');
    const restoreStats = commitFixture.abortWrites(statsTable);
    assert(await failed(() => commitFixture.state().onMlsCommitRefs([commitRef])), 'failed Commit persistence was acknowledged');
    assert(!!(await commitFixture.db.stateGet('mls/transition/v1'))?.byteLength, 'Commit recovery journal was lost');
    assert(!commitFixture.state().seenMlsPub.has(`${commitRef.publisher}|${commitRef.boot_time}|${commitRef.seq_num}`), 'failed Commit was marked applied');
    const joinRequests = await commitFixture.requestJoins();
    assert(joinRequests.every((result) => result.status === 'rejected' && String(result.reason).includes('pending MLS transition')), 'concurrent join request changed pending MLS transition state');
    restoreStats();
    await commitFixture.restart();
    assert(commitFixture.state().mlsGroup?.epoch() === ownerGroup.epoch(), 'Commit restart changed the epoch');
    await commitFixture.state().onMlsCommitRefs([commitRef]);
    assert(!(await commitFixture.db.stateGet('mls/transition/v1'))?.byteLength, 'Commit recovery did not complete');
    const removalRef = ref('/ndn/bob', session(ownerGroup), 4);
    const commitStateTable = (commitFixture.db as unknown as { db: Dexie }).db.table('state');
    const restoreTerminal = commitFixture.abortWrites(commitStateTable, 'mls/terminal-action/v1');
    assert(await failed(() => commitFixture.state().onMlsCommitRefs([removalRef])), 'failed terminal marker persistence was acknowledged');
    restoreTerminal();
    assert(commitFixture.state().mlsGroup?.epoch() === ownerGroup.epoch(), 'failed terminal marker write changed MLS state');
    const restoreRemovalStats = commitFixture.abortWrites(statsTable);
    assert(await failed(() => commitFixture.state().onMlsCommitRefs([removalRef])), 'failed local removal persistence was acknowledged');
    assert(!!(await commitFixture.db.stateGet('mls/terminal-action/v1'))?.byteLength, 'local removal failure lost its write-ahead action');
    const terminalJoinRequests = await commitFixture.requestJoins();
    assert(terminalJoinRequests.every((result) => result.status === 'rejected' && String(result.reason).includes('pending terminal MLS action')), 'terminal recovery allowed a competing user join');
    restoreRemovalStats();
    const terminalReceiptKey = `mls/terminal-receipt/v1/${encodeURIComponent(`${removalRef.publisher}|${removalRef.boot_time}|${removalRef.seq_num}`)}`;
    const restoreTerminalReceipt = commitFixture.abortWrites(commitStateTable, terminalReceiptKey);
    assert(await failed(() => commitFixture.restart()), 'failed terminal receipt persistence was acknowledged');
    restoreTerminalReceipt();
    assert(!!(await commitFixture.db.stateGet('mls/terminal-action/v1'))?.byteLength, 'terminal receipt failure discarded recovery action');
    await commitFixture.restart();
    assert((await commitFixture.stats.get('/ndn/alice/research'))?.revoked, 'self-removal retry did not persist revoked state');
    assert(!commitFixture.state().mlsGroup, 'self-removal reload restored the revoked MLS group');
    const rejoinOwner = await makeClient(true, 'owner-D');
    const rejoinMember = await makeClient(false, 'member-B');
    const rejoinGroup = rejoinOwner.createGroup();
    const rejoin = rejoinGroup.addMembers([rejoinMember.keyPackage()]); rejoinGroup.mergePendingCommit();
    commitFixture.state().mlsClient = rejoinMember;
    commitFixture.state().wsmeta.revoked = false;
    await commitFixture.join(rejoin.welcome, session(rejoinGroup));
    await commitFixture.restart();
    await commitFixture.state().onMlsCommitRefs([removalRef]);
    assert(commitFixture.state().mlsGroup?.epoch() === rejoinGroup.epoch() && !(await commitFixture.stats.get('/ndn/alice/research'))?.revoked, 'old self-removal replay destroyed explicit rejoin');
    await commitFixture.restart();
    assert(await failed(() => commitFixture.state().onMlsCommitRefs([{ ...removalRef, session_id: 'altered-session' }])), 'conflicting terminal source metadata was acknowledged');
    await commitFixture.state().onMlsCommitRefs([{ ...removalRef, seq_num: 14 }]);
    assert(!commitFixture.state().mlsGroup && (await commitFixture.stats.get('/ndn/alice/research'))?.revoked, 'old receipt suppressed a new removal source');
    rejoinGroup.free();
    ownerGroup.free();

    const welcomeFixture = await fixture(false);
    const welcomeOwner = await makeClient(true, 'owner-D');
    const welcomeMember = await makeClient(false, 'member-B');
    const welcomeGroup = welcomeOwner.createGroup();
    const admission = welcomeGroup.addMembers([welcomeMember.keyPackage()]); welcomeGroup.mergePendingCommit();
    welcomeFixture.state().mlsClient = welcomeMember;
    const welcomeRef = ref(encodeMlsIdentity('/ndn/bob', devices['member-B']), session(welcomeGroup), 2);
    welcomeFixture.blobs.set(welcomeRef.blob_name, admission.welcome);
    const restoreWelcomeStats = welcomeFixture.abortWrites((welcomeFixture.stats as unknown as { db: Dexie }).db.table('workspaces'));
    assert(await failed(() => welcomeFixture.state().onMlsWelcomeRefs([welcomeRef])), 'failed Welcome persistence was acknowledged');
    assert(!!(await welcomeFixture.db.stateGet('mls/transition/v1'))?.byteLength, 'Welcome recovery journal was lost');
    restoreWelcomeStats();
    await welcomeFixture.restart();
    assert(welcomeFixture.state().mlsGroup?.epoch() === welcomeGroup.epoch(), 'Welcome could not recover without consuming its KeyPackage again');
    const consumedWelcomes = welcomeFixture.consumed.length;
    await welcomeFixture.state().onMlsWelcomeRefs([{ ...welcomeRef, seq_num: 6 }]);
    assert(welcomeFixture.consumed.length === consumedWelcomes && welcomeFixture.state().mlsGroup?.epoch() === welcomeGroup.epoch(), 'republished Welcome attempted a second join');
    const alternateOwner = await makeClient(true, 'owner-A');
    const alternateGroup = alternateOwner.createGroup();
    const alternateAdmission = alternateGroup.addMembers([welcomeFixture.state().mlsClient!.keyPackage()]); alternateGroup.mergePendingCommit();
    const alternateRef = ref(welcomeRef.invitee, session(alternateGroup), 10);
    welcomeFixture.blobs.set(alternateRef.blob_name, alternateAdmission.welcome);
    await welcomeFixture.state().onMlsWelcomeRefs([alternateRef]);
    assert(session(welcomeFixture.state().mlsGroup!) === session(welcomeGroup) && welcomeFixture.consumed.length === consumedWelcomes, 'a different-group Welcome replaced active MLS state');
    alternateGroup.free();
    const acceptedResetRef = ref('__mls_reset__', session(welcomeGroup), 11);
    assert(welcomeFixture.state().wsmeta.psk && welcomeFixture.state().wsmeta.dsk, 'reset fixture lost its normal workspace fallback credentials');
    const welcomeStateTable = (welcomeFixture.db as unknown as { db: Dexie }).db.table('state');
    const resetReceiptKey = `mls/terminal-receipt/v1/${encodeURIComponent(`${acceptedResetRef.publisher}|${acceptedResetRef.boot_time}|${acceptedResetRef.seq_num}`)}`;
    const restoreResetReceipt = welcomeFixture.abortWrites(welcomeStateTable, resetReceiptKey);
    assert(await failed(() => welcomeFixture.state().onMlsCommitRefs([acceptedResetRef])), 'failed reset receipt persistence was acknowledged');
    restoreResetReceipt();
    const failTerminalClear = (changes: Record<string, unknown>, key: unknown) => {
      if (key === 'mls/terminal-action/v1' && changes.state instanceof Uint8Array && changes.state.byteLength === 0) Dexie.currentTransaction?.abort();
    };
    welcomeStateTable.hook('updating').subscribe(failTerminalClear);
    assert(await failed(() => welcomeFixture.restart()), 'failed terminal action clearing was acknowledged');
    welcomeStateTable.hook('updating').unsubscribe(failTerminalClear);
    assert(!!(await welcomeFixture.db.stateGet(resetReceiptKey))?.byteLength && !!(await welcomeFixture.db.stateGet('mls/terminal-action/v1'))?.byteLength, 'terminal clear failure lost completion evidence');
    await welcomeFixture.restart();
    assert(!welcomeFixture.state().mlsGroup && !(await welcomeFixture.db.stateGet('mls/terminal-action/v1'))?.byteLength, 'reset recovery did not complete before startup');
    const afterResetOwner = await makeClient(true, 'owner-A');
    const afterResetMember = await makeClient(false, 'member-B');
    const afterResetGroup = afterResetOwner.createGroup();
    const afterResetJoin = afterResetGroup.addMembers([afterResetMember.keyPackage()]); afterResetGroup.mergePendingCommit();
    welcomeFixture.state().mlsClient?.free();
    welcomeFixture.state().mlsClient = afterResetMember;
    await welcomeFixture.join(afterResetJoin.welcome, session(afterResetGroup));
    await welcomeFixture.restart();
    await welcomeFixture.state().onMlsCommitRefs([acceptedResetRef]);
    assert(session(welcomeFixture.state().mlsGroup!) === session(afterResetGroup), 'old reset replay destroyed rejoined MLS group');
    await welcomeFixture.state().onMlsCommitRefs([{ ...acceptedResetRef, seq_num: 12 }]);
    assert(!welcomeFixture.state().mlsGroup, 'completed reset receipt suppressed a new reset source');
    afterResetGroup.free();
    welcomeGroup.free();

    const kpFixture = await fixture(true);
    const kpOwner = await makeClient(true, 'owner-A');
    const kpMember = await makeClient(false, 'member-B');
    kpFixture.state().mlsClient = kpOwner; kpFixture.state().mlsGroup = kpOwner.createGroup();
    const previousMember = await makeClient(false, 'member-C');
    kpFixture.state().mlsGroup!.addMembers([previousMember.keyPackage()]);
    kpFixture.state().mlsGroup!.mergePendingCommit();
    const beforeAdmissionEpoch = kpFixture.state().mlsGroup!.epoch();
    const kpRef = { ...ref(encodeMlsIdentity('/ndn/bob', devices['member-B']), 'prejoin', 3), publisher: '/ndn/bob' };
    kpFixture.blobs.set(kpRef.blob_name, kpMember.keyPackage());
    const invalidRecoveryRef = { ...kpRef, seq_num: 5, session_id: `device-recovery:${devices['member-C']}`, blob_name: 'invalid-key-package' };
    kpFixture.blobs.set(invalidRecoveryRef.blob_name, new Uint8Array([1, 2, 3]));
    const oldGroup = kpFixture.state().mlsGroup!;
    const baselineIdentities = oldGroup.memberIdentities().join('|');
    await kpFixture.state().onMlsKpRefs([invalidRecoveryRef]);
    assert(kpFixture.state().mlsGroup?.memberIdentities().join('|') === baselineIdentities && !kpFixture.published.length, 'invalid replacement KeyPackage changed membership or published a removal');
    const restoreJournal = kpFixture.abortWrites((kpFixture.db as unknown as { db: Dexie }).db.table('state'), 'mls/transition/v1');
    assert(await failed(() => kpFixture.state().onMlsKpRefs([kpRef])), 'failed admission journal was acknowledged');
    assert(kpFixture.state().mlsGroup?.epoch() === beforeAdmissionEpoch, 'admission journal failure did not roll back MLS');
    restoreJournal(); kpFixture.rejectWelcome(true);
    assert(await failed(() => kpFixture.state().onMlsKpRefs([kpRef])), 'failed Welcome publication was acknowledged');
    const original = kpFixture.published.map((wire) => wire.join());
    assert(original.length === 2 && !!(await kpFixture.db.stateGet('mls/transition/v1'))?.byteLength, 'original admission bytes were not journaled');
    kpFixture.rejectWelcome(false);
    const transitionTable = (kpFixture.db as unknown as { db: Dexie }).db.table('state');
    const receiptKey = `mls/admission-receipt/v1/${encodeURIComponent(`${kpRef.publisher}|${kpRef.boot_time}|${kpRef.seq_num}`)}`;
    const restoreReceipt = kpFixture.abortWrites(transitionTable, receiptKey);
    assert(await failed(() => kpFixture.restart()), 'failed admission receipt persistence was acknowledged');
    restoreReceipt();
    assert(!!(await kpFixture.db.stateGet('mls/transition/v1'))?.byteLength && !(await kpFixture.db.stateGet(receiptKey))?.byteLength, 'failed receipt persistence lost the transition retry');
    const failClear = (changes: Record<string, unknown>, key: unknown) => {
      if (key === 'mls/transition/v1' && changes.state instanceof Uint8Array && changes.state.byteLength === 0) Dexie.currentTransaction?.abort();
    };
    transitionTable.hook('updating').subscribe(failClear);
    assert(await failed(() => kpFixture.restart()), 'failed journal clearing was acknowledged');
    transitionTable.hook('updating').unsubscribe(failClear);
    assert(!!(await kpFixture.db.stateGet('mls/transition/v1'))?.byteLength, 'failed journal clearing lost the retry');
    await kpFixture.restart();
    assert(kpFixture.state().mlsGroup?.epoch() === beforeAdmissionEpoch + 1n, 'admission was merged twice after restart');
    assert(kpFixture.published.slice(2).every((wire, index) => wire.join() === original[index % 2]), 'admission retry regenerated commit or Welcome bytes');
    assert(!(await kpFixture.db.stateGet('mls/transition/v1'))?.byteLength, 'admission journal remained after publication');
    await kpFixture.restart();
    const replayEpoch = kpFixture.state().mlsGroup!.epoch();
    const consumedBeforeReplay = kpFixture.consumed.length;
    kpFixture.blobs.delete(kpRef.blob_name);
    await kpFixture.state().onMlsKpRefs([kpRef]);
    assert(kpFixture.state().mlsGroup!.epoch() === replayEpoch && kpFixture.consumed.length === consumedBeforeReplay, 'replayed KeyPackage source required a new blob fetch or mutated MLS');
    await kpFixture.restart();
    assert(await failed(() => kpFixture.state().onMlsKpRefs([{ ...kpRef, blob_name: 'conflicting-source-blob' }])), 'conflicting processed-source metadata was acknowledged');
    assert(kpFixture.state().mlsGroup!.epoch() === replayEpoch, 'conflicting source mutated MLS');
    const freshMember = await makeClient(false, 'owner-D');
    const freshRef = { ...ref(encodeMlsIdentity('/ndn/bob', devices['owner-D']), 'prejoin', 9), publisher: '/ndn/bob' };
    kpFixture.blobs.set(freshRef.blob_name, freshMember.keyPackage());
    await kpFixture.state().onMlsKpRefs([freshRef]);
    assert(kpFixture.state().mlsGroup!.epoch() === replayEpoch + 1n, 'completed source receipt suppressed a fresh device admission');

    const recoveryFixture = await fixture(true);
    const recoveryOwner = await makeClient(true, 'owner-A');
    const recoveryOldMember = await makeClient(false, 'member-C');
    const recoveryNewMember = await makeClient(false, 'member-B');
    recoveryFixture.state().mlsClient = recoveryOwner;
    recoveryFixture.state().mlsGroup = recoveryOwner.createGroup();
    recoveryFixture.state().mlsGroup!.addMembers([recoveryOldMember.keyPackage()]);
    recoveryFixture.state().mlsGroup!.mergePendingCommit();
    const recoveryEpoch = recoveryFixture.state().mlsGroup!.epoch();
    const advanced: string[] = [];
    recoveryFixture.onAdvance(async (sessionId) => { advanced.push(sessionId); });
    const recoveryRef = {
      ...ref(encodeMlsIdentity('/ndn/bob', devices['member-B']), `device-recovery:${devices['member-C']}`, 7),
      publisher: '/ndn/bob',
    };
    recoveryFixture.blobs.set(recoveryRef.blob_name, recoveryNewMember.keyPackage());
    await recoveryFixture.state().onMlsKpRefs([recoveryRef]);
    assert(recoveryFixture.state().mlsGroup?.epoch() === recoveryEpoch + 2n, 'device recovery did not admit replacement and remove old leaf');
    assert(advanced.length === 2 && advanced[0].endsWith(`:${recoveryEpoch + 1n}`) && advanced[1].endsWith(`:${recoveryEpoch + 2n}`), 'old-device removal epoch was not propagated after admission');
    assert(!recoveryFixture.state().mlsGroup?.memberIdentities().includes(encodeMlsIdentity('/ndn/bob', devices['member-C'])), 'old device remained after successful recovery');
    const resetRef = ref('__mls_reset__', session(recoveryFixture.state().mlsGroup!), 15);
    const retainedResetGroup = session(recoveryFixture.state().mlsGroup!);
    await recoveryFixture.state().onMlsCommitRefs([resetRef]);
    await recoveryFixture.setMaster(devices['owner-D']);
    await recoveryFixture.restart();
    await recoveryFixture.state().onMlsCommitRefs([resetRef]);
    assert(session(recoveryFixture.state().mlsGroup!) === retainedResetGroup, 'reset ignored as master was reinterpreted after role change');

    const batchFixture = await fixture(false);
    const batchOwner = await makeClient(true, 'owner-A');
    const batchMember = await makeClient(false, 'member-B');
    const batchGroup = batchOwner.createGroup();
    const initialBatch = batchGroup.addMembers([batchMember.keyPackage()]); batchGroup.mergePendingCommit();
    batchFixture.state().mlsClient = batchMember;
    batchFixture.state().mlsGroup = batchMember.joinFromWelcome(initialBatch.welcome);
    const batchExtra = await makeClient(false, 'member-C');
    const firstBatch = batchGroup.addMembers([batchExtra.keyPackage()]); batchGroup.mergePendingCommit();
    const firstRef = { ...ref('__mls_commit_broadcast__', session(batchGroup), 21), boot_time: 2 };
    const batchOwnerDevice = await makeClient(true, 'owner-D');
    const secondBatch = batchGroup.addMembers([batchOwnerDevice.keyPackage()]); batchGroup.mergePendingCommit();
    const secondRef = ref('__mls_commit_broadcast__', session(batchGroup), 22);
    batchFixture.blobs.set(firstRef.blob_name, firstBatch.commit);
    batchFixture.blobs.set(secondRef.blob_name, secondBatch.commit);
    await batchFixture.state().onMlsCommitRefs([secondRef, firstRef]);
    assert(session(batchFixture.state().mlsGroup!) === session(batchGroup), 'future-first batch prevented the available earlier MLS commit');

    const recoveredOwner = await makeClient(true, 'owner-E');
    const ownerRequest = ref(encodeMlsIdentity('/ndn/alice', devices['owner-E']), 'owner-recovery:/ndn/bob', 40);
    batchFixture.blobs.set(ownerRequest.blob_name, recoveredOwner.keyPackage());
    const beforeOwnerRecovery = batchFixture.state().mlsGroup!.epoch();
    const beforeRecoveryFetch = batchFixture.consumed.length;
    await batchFixture.state().onMlsKpRefs([{ ...ownerRequest, publisher: '/ndn/charlie', seq_num: 41 }]);
    assert(batchFixture.state().mlsGroup!.epoch() === beforeOwnerRecovery && batchFixture.consumed.length === beforeRecoveryFetch, 'non-owner request authorized owner recovery');
    await batchFixture.state().onMlsKpRefs([ownerRequest]);
    assert(batchFixture.state().mlsGroup!.epoch() === beforeOwnerRecovery + 1n && batchFixture.published.length === 2, 'owner-authorized member recovery helper stopped working');
    batchGroup.free();
    return assertions;
  } finally {
    for (const manager of managers) await manager.destroy();
    for (const provider of providers) await provider.destroy();
    // Managers own the clients installed in their state; free only the helper clients.
    for (const client of clients) { try { client.free(); } catch { /* already released by a manager */ } }
    ndn.api = previousApi; globalThis._o = previousServices;
  }
};

host.__testInviteAdmissionRecovery = async (ownerCert) => {
  const previousApi = ndn.api;
  const previousServices = globalThis._o;
  let assertions = 0;
  const assert = (condition: unknown, message: string) => { check(condition, message); assertions++; };
  const providers: SvsProvider[] = [];
  const managers: WorkspaceInviteManager[] = [];
  const replicas: Y.Doc[] = [];
  type AdmissionState = {
    onWorkspaceCertificate: (member: string, certificate: string) => boolean;
    retryAdmissionPersistence: () => Promise<void>;
    withMembershipChange: (task: () => Promise<void>) => Promise<void>;
  };
  const failed = async (task: () => Promise<unknown>) => { try { await task(); return ''; } catch (error) { return String(error); } };
  const fixture = async () => {
    const name = `ownly-test-${run}-admission-${crypto.randomUUID()}`;
    projectDatabases.add(name); projectDatabases.add(`${name}-stats`);
    globalThis._o = { ...previousServices, stats: new IDBStatsDb(`${name}-stats`) };
    ndn.api = { reconcile_workspace_certs: async () => {} } as typeof ndn.api;
    let invitation: () => Promise<void> = async () => {};
    let rejectPublication = false;
    const replica = new Y.Doc(); replicas.push(replica);
    const workspace = {
      name: '/ndn/alice', group: '/ndn/alice/research', export_workspace_cert: async () => ownerCert,
      set_encrypt_key: async () => {},
      sign_and_pub_invitation: async () => { await invitation(); return new Uint8Array([1]); },
    } as unknown as WorkspaceAPI;
    const svs = {
      pub_yjs_delta: async (_uuid: string, wire: Uint8Array) => {
        if (rejectPublication) throw new Error('injected invite publication failure');
        Y.applyUpdateV2(replica, wire);
      }, retry_pending_decrypts: async () => {},
    } as unknown as SvsAloApi;
    const db = new IDBProjDb(name);
    const provider = Reflect.construct(SvsProvider, [db, workspace, svs]) as SvsProvider;
    providers.push(provider);
    let doc = await provider.getDoc('invite');
    const deviceId = '11111111-1111-4111-8111-111111111111';
    doc.getMap('owner-control').set('masterDeviceId', deviceId);
    doc.getMap('removed-members').set('/ndn/bob', true);
    await provider.flushDoc('invite');
    const metadata = { name: workspace.group, label: 'test', owner: true, isMasterDevice: true, deviceId } as IWkspStats;
    let manager = await WorkspaceInviteManager.create(workspace, metadata, provider);
    managers.push(manager);
    await manager.bootstrapOwnerMls();
    await provider.flushDoc('invite');
    const state = () => manager as unknown as AdmissionState;
    const abort = (tableName: string, key?: string) => {
      const table = (db as unknown as { db: Dexie }).db.table(tableName);
      const creating = (_primaryKey: unknown, row: { type?: string }) => { if (!key || row.type === key) Dexie.currentTransaction?.abort(); };
      const updating = (_changes: unknown, primaryKey: unknown) => { if (!key || primaryKey === key) Dexie.currentTransaction?.abort(); };
      table.hook('creating').subscribe(creating); table.hook('updating').subscribe(updating);
      return () => { table.hook('creating').unsubscribe(creating); table.hook('updating').unsubscribe(updating); };
    };
    const restart = async () => {
      await manager.destroy();
      const restored = await globalThis._o.stats.get(workspace.group);
      manager = await WorkspaceInviteManager.create(workspace, restored!, provider);
      managers.push(manager);
      doc = await provider.getDoc('invite');
    };
    return {
      db, provider, replica, state, restart, abort,
      manager: () => manager, doc: () => doc,
      invite: (callback: () => Promise<void>) => { invitation = callback; },
      rejectPublication: (value: boolean) => { rejectPublication = value; },
    };
  };
  try {
    const blocked = await fixture();
    let rejectInvitation!: (error: Error) => void;
    blocked.invite(() => new Promise((_resolve, reject) => { rejectInvitation = reject; }));
    const pendingInvite = failed(() => blocked.manager().tryInvite({ name: '/ndn/bob' }));
    await new Promise((resolve) => setTimeout(resolve, 600));
    assert(blocked.replica.getMap('removed-members').get('/ndn/bob') && !blocked.replica.getMap('invite-map').has('/ndn/bob'), 'blocked invitation published premature re-admission to another owner');
    const receiver = Reflect.construct(WorkspaceInviteManager, [
      { name: '/ndn/alice', group: '/ndn/alice/research' }, { owner: false }, {}, blocked.replica,
    ]) as unknown as AdmissionState;
    assert(!receiver.onWorkspaceCertificate('/ndn/bob', 'retained-certificate'), 'another owner activated a certificate before admission completed');
    rejectInvitation(new Error('injected invitation rejection'));
    assert((await pendingInvite).includes('injected invitation rejection'), 'invitation failure was hidden');
    assert(blocked.doc().getMap('removed-members').get('/ndn/bob') && !blocked.doc().getMap('invite-map').has('/ndn/bob'), 'failed invitation changed membership');

    const queueFailure = await fixture();
    const restoreQueue = queueFailure.abort('state', 'invite-publication-retry');
    assert((await failed(() => queueFailure.manager().tryInvite({ name: '/ndn/bob' }))).includes('admission remains blocked'), 'failed admission queue write was not reported as blocked partial work');
    assert(!queueFailure.state().onWorkspaceCertificate('/ndn/bob', 'certificate'), 'failed admission persistence enabled certificate activation');
    const historyBeforeRetry = new Y.Doc();
    for (const row of await queueFailure.db.updateGetAll('invite')) Y.applyUpdateV2(historyBeforeRetry, row.update);
    assert(!historyBeforeRetry.getMap('invite-map').has('/ndn/bob'), 'admission history committed before durable publication intent');
    historyBeforeRetry.destroy(); restoreQueue();
    await queueFailure.state().withMembershipChange(() => queueFailure.state().retryAdmissionPersistence());
    assert(queueFailure.state().onWorkspaceCertificate('/ndn/bob', 'certificate') && queueFailure.replica.getMap('invite-map').has('/ndn/bob'), 'serialized persistence retry did not complete admission');

    const historyFailure = await fixture();
    const restoreHistory = historyFailure.abort('updates');
    assert((await failed(() => historyFailure.manager().tryInvite({ name: '/ndn/bob' }))).includes('admission remains blocked'), 'failed admission history write was acknowledged');
    assert(!!(await historyFailure.db.stateGet('invite-publication-retry'))?.byteLength, 'history failure lost durable admission publication intent');
    assert(!historyFailure.state().onWorkspaceCertificate('/ndn/bob', 'certificate'), 'history failure enabled certificate activation');
    restoreHistory(); await historyFailure.restart();
    assert(historyFailure.doc().getMap('invite-map').has('/ndn/bob') && !historyFailure.doc().getMap('removed-members').get('/ndn/bob'), 'restart did not restore queued admission before enabling callbacks');
    await historyFailure.provider.flushDoc('invite');
    assert(historyFailure.replica.getMap('invite-map').has('/ndn/bob'), 'restarted admission intent was not published');

    const publicationFailure = await fixture();
    publicationFailure.rejectPublication(true);
    assert((await failed(() => publicationFailure.manager().tryInvite({ name: '/ndn/bob' }))).includes('admission saved locally'), 'saved but unpublished admission was not reported explicitly');
    assert(publicationFailure.doc().getMap('invite-map').has('/ndn/bob') && publicationFailure.state().onWorkspaceCertificate('/ndn/bob', 'certificate'), 'publication failure rolled back durable admission');
    assert(!!(await publicationFailure.db.stateGet('invite-publication-retry'))?.byteLength && !publicationFailure.replica.getMap('invite-map').has('/ndn/bob'), 'partial admission lost retry ownership or reached replica despite failed publication');
    publicationFailure.rejectPublication(false); await publicationFailure.restart();
    await publicationFailure.provider.flushDoc('invite');
    assert(publicationFailure.replica.getMap('invite-map').has('/ndn/bob') && !(await publicationFailure.db.stateGet('invite-publication-retry'))?.byteLength, 'partial admission did not converge after restart/retry');
    return assertions;
  } finally {
    for (const manager of managers) await manager.destroy();
    for (const provider of providers) await provider.destroy();
    for (const replica of replicas) replica.destroy();
    ndn.api = previousApi; globalThis._o = previousServices;
  }
};

host.__testLateCertificateRetry = async (api, workspace, svs, member, certificate, security) => {
  const previousApi = ndn.api;
  const previousServices = globalThis._o;
  const name = `ownly-test-${run}-late-retry-${crypto.randomUUID()}`;
  projectDatabases.add(name); projectDatabases.add(`${name}-stats`);
  globalThis._o = { ...previousServices, stats: new IDBStatsDb(`${name}-stats`) };
  let unavailable = true;
  let attempts = 0;
  const observed: string[] = [];
  ndn.api = {
    ...api,
    revoke_cert: async (...args) => {
      attempts++;
      if (unavailable) throw new Error('injected owner credentials unavailable before outbox insertion');
      return api.revoke_cert(...args);
    },
  };
  const db = new IDBProjDb(name);
  const provider = Reflect.construct(SvsProvider, [db, workspace, svs]) as SvsProvider;
  const doc = await provider.getDoc('invite');
  doc.getMap('owner-control').set('masterDeviceId', 'owner-A');
  doc.getMap('removed-members').set(member, true);
  await provider.persistDoc('invite');
  let manager: WorkspaceInviteManager | undefined;
  type State = { membershipTail: Promise<void>; onWorkspaceCertificate: (identity: string, cert: string) => boolean; certificateRevocationRetries: Map<string, string> };
  try {
    await api.on_workspace_certificate(async (_workspace, identity, cert) => {
      observed.push(`${identity}:${cert}:${!!manager}`);
      return manager ? (manager as unknown as State).onWorkspaceCertificate(identity, cert) : false;
    });
    manager = await WorkspaceInviteManager.create(workspace, {
      name: workspace.group, label: 'test', owner: true, isMasterDevice: true, deviceId: 'owner-A',
    } as IWkspStats, provider);
    await api.reconcile_workspace_certs();
    await (manager as unknown as State).membershipTail;
    check(attempts >= 1 && observed.length >= 1, 'retained late certificate did not reach authorization and revocation');
    check(!(await api.list_revocations(workspace.group)).length && !(await security.pending(workspace.group)).length, 'pre-outbox failure unexpectedly installed or queued a record');
    check((manager as unknown as State).certificateRevocationRetries.has(certificate), 'pre-outbox failure lost its retry trigger');
    unavailable = false;
    const deadline = Date.now() + 6000;
    while ((manager as unknown as State).certificateRevocationRetries.has(certificate) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    check(attempts >= 2 && !(manager as unknown as State).certificateRevocationRetries.size, 'periodic serialized retry did not finish after credentials recovered');
    check((await api.list_revocations(workspace.group)).some((record) => record.cert_name === certificate && record.status === 'effective'), 'late certificate retry did not install effective durable revocation');
    return 5;
  } finally {
    await manager?.destroy();
    await provider.destroy();
    ndn.api = previousApi; globalThis._o = previousServices;
  }
};
host.__failRecordWrites = (db) => {
  const fail = () => { Dexie.currentTransaction?.abort(); };
  db.records.hook('creating').subscribe(fail);
  return () => db.records.hook('creating').unsubscribe(fail);
};
host.__failCertificateReads = (db) => {
  const fail = () => { throw new Error('injected certificate catalog read failure'); };
  db.certificates.hook('reading').subscribe(fail);
  return () => db.certificates.hook('reading').unsubscribe(fail);
};
host.__newBootCheckpointStore = (name) => {
  const databaseName = `ownly-test-${run}-boot-${name}`;
  projectDatabases.add(databaseName);
  const db = new IDBProjDb(databaseName);
  return {
    persist: async (group, wire) => { await db.statePut(group, wire); },
    load: async (group) => db.stateGet(group),
    fail_writes: (key) => {
      const state = (db as unknown as { db: Dexie }).db.table('state');
      const creating = (_primaryKey: unknown, row: { type?: string }) => {
        if (row.type === key) Dexie.currentTransaction?.abort();
      };
      const updating = (_changes: unknown, primaryKey: unknown) => {
        if (primaryKey === key) Dexie.currentTransaction?.abort();
      };
      state.hook('creating').subscribe(creating);
      state.hook('updating').subscribe(updating);
      return () => {
        state.hook('creating').unsubscribe(creating);
        state.hook('updating').unsubscribe(updating);
      };
    },
  };
};
host.__membershipGate = (api, workspace, member) => {
  const previous = ndn.api;
  ndn.api = api;
  const source = new Y.Doc();
  source.getMap('removed-members').set(member, true);
  source.getMap('owner-control').set('masterDeviceId', 'owner-A');
  const replica = new Y.Doc();
  Y.applyUpdateV2(replica, Y.encodeStateAsUpdateV2(source));
  const manager = Reflect.construct(WorkspaceInviteManager, [
    { name: '/ndn/alice', group: workspace },
    { name: workspace, owner: true, isMasterDevice: true, deviceId: 'owner-A' }, {}, replica,
  ]) as WorkspaceInviteManager;
  const state = manager as unknown as { onWorkspaceCertificate: (member: string, cert: string) => boolean; membershipTail: Promise<void> };
  return {
    certificate: async (_workspace, identity, certificate) => state.onWorkspaceCertificate(identity, certificate),
    wait: async () => state.membershipTail,
    close: () => { replica.destroy(); source.destroy(); ndn.api = previous; },
  };
};
host.__runMemberRemovalFlow = async (api, workspace, svs, member, cert, mls, recover, expectedFailure) => {
  const previous = ndn.api;
  const previousServices = globalThis._o;
  ndn.api = api;
  const databaseName = `ownly-test-${run}-membership-${crypto.randomUUID()}`;
  projectDatabases.add(databaseName);
  projectDatabases.add(`${databaseName}-stats`);
  globalThis._o = { ...previousServices, stats: new IDBStatsDb(`${databaseName}-stats`) };
  const db = new IDBProjDb(databaseName);
  const provider = Reflect.construct(SvsProvider, [db, workspace, svs]) as SvsProvider;
  let doc = await provider.getDoc('invite');
  doc.getMap('invite-map').set(member, { name: member });
  doc.getMap('owner-control').set('masterDeviceId', 'owner-A');
  const metadata = { name: workspace.group, label: 'test', owner: true, isMasterDevice: true, deviceId: 'owner-A' } as IWkspStats;
  let manager = Reflect.construct(WorkspaceInviteManager, [
    workspace, metadata, provider, doc,
  ]) as WorkspaceInviteManager;
  const observeManager = () => {
    const state = manager as unknown as { removalObserver: () => void; ownerControlObserver: () => void };
    doc.getMap('removed-members').observe(state.removalObserver);
    doc.getMap('invite-map').observe(state.removalObserver);
    doc.getMap('owner-control').observe(state.ownerControlObserver);
  };
  observeManager();
  let memberClient: OpenMlsLiteClient | undefined;
  if (mls) {
    const ownerClient = await OpenMlsLiteClient.create(await workspace.export_workspace_cert(), encodeMlsIdentity('/ndn/alice', 'owner-A'));
    memberClient = await OpenMlsLiteClient.create(cert, encodeMlsIdentity(member, 'member-B'));
    const group = ownerClient.createGroup();
    group.addMembers([memberClient.keyPackage()]);
    group.mergePendingCommit();
    const state = manager as unknown as { mlsClient: OpenMlsLiteClient; mlsGroup: OpenMlsLiteGroup };
    state.mlsClient = ownerClient;
    state.mlsGroup = group;
  }
  try {
    let failStats: (() => never) | undefined;
    if (recover) {
      // Failing this real IndexedDB write occurs after the MLS commit and its
      // recovery snapshot are durable, before commit publication.
      failStats = () => { throw new Error('injected stats persistence failure'); };
      const statsDb = globalThis._o.stats as unknown as { db: Dexie };
      statsDb.db.table('workspaces').hook('creating').subscribe(failStats);
    }
    let result = await manager.removeMember(member);
    if (expectedFailure) {
      check(expectedFailure === 'enumeration' ? result.enumerationFailed : result.missingOwnerKey, 'preflight failure was not classified');
      check(!!result.error && !result.mlsCommitted && !result.membershipRemoved, 'preflight failure committed removal');
      check(doc.getMap('invite-map').has(member) && !doc.getMap('removed-members').has(member), 'preflight failure changed membership');
      check(!(await db.stateGet('member-removal/retry/v1'))?.byteLength, 'preflight failure queued irreversible work');
      return result;
    }
    if (recover) {
      check(result.mlsCommitted && !!result.error, 'committed partial removal was hidden');
      const pending = await db.stateGet('member-removal/retry/v1');
      check(pending?.byteLength, 'MLS removal retry was not durable');
      const original = JSON.parse(new TextDecoder().decode(pending));
      const state = manager as unknown as { mlsGroup: OpenMlsLiteGroup };
      const epoch = state.mlsGroup.epoch();
      const statsDb = globalThis._o.stats as unknown as { db: Dexie };
      statsDb.db.table('workspaces').hook('creating').unsubscribe(failStats!);
      await manager.destroy();
      const restoredDoc = await provider.getDoc('invite');
      doc = restoredDoc;
      manager = Reflect.construct(WorkspaceInviteManager, [workspace, metadata, provider, restoredDoc]) as WorkspaceInviteManager;
      observeManager();
      const resumed = manager as unknown as { restorePendingRemovalGroup: (pending: unknown) => Promise<void>; mlsGroup: OpenMlsLiteGroup };
      await resumed.restorePendingRemovalGroup(original);
      check(resumed.mlsGroup.epoch() === epoch, 'restart applied the same removal twice');
      result = await manager.removeMember(member);
      check(!result.error && result.failed === 0, 'restart did not finish the queued removal');
      check(!(await db.stateGet('member-removal/retry/v1'))?.byteLength, 'completed removal remained queued');
    }
    check(!doc.getMap('invite-map').has(member), 'removed member remained authorized');
    check(doc.getMap('removed-members').get(member), 'replicated removal marker missing');
    const restored = new Y.Doc();
    for (const update of await db.updateGetAll('invite')) Y.applyUpdateV2(restored, update.update);
    check(restored.getMap('removed-members').get(member), 'membership removal was not durable');
    restored.destroy();
    if (mls) {
      check(result.mlsCommitted, 'MLS removal did not commit');
      check((await db.stateGet('mls/storage/v1'))?.byteLength, 'MLS state was not persisted');
    }
    return result;
  } finally {
    ndn.api = previous;
    globalThis._o = previousServices;
    memberClient?.free();
    await manager.destroy();
    await provider.destroy();
  }
};

host.__runGoTests = async (url, filter) => {
  const go = new Go();
  go.argv = ['security.test.wasm', '-test.v', '-test.run', filter];
  let exitCode = -1;
  go.exit = (code) => { exitCode = code; };
  const { instance } = await WebAssembly.instantiateStreaming(fetch(url), go.importObject);
  await go.run(instance);
  check(exitCode === 0, `Go WASM tests exited with ${exitCode}`);
};

host.__testIndexedDb = async () => {
  let assertions = 0;
  const assert = (condition: unknown, message: string) => { check(condition, message); assertions++; };
  const db = createStore('indexeddb');
  const other = createStore('indexeddb');
  const name = new Uint8Array([8, 1, 65]);
  const wire = new Uint8Array([1, 2, 3]);
  const results = await Promise.all(Array.from({ length: 16 }, (_, i) => (i % 2 ? db : other).insert(name, wire)));
  assert(results.filter((value) => value === 1).length === 1, 'concurrent insertion was not atomic');
  assert(results.filter((value) => value === 0).length === 15, 'identical replay was not idempotent');
  assert(await db.insert(name, new Uint8Array([9])) === -1, 'conflicting record overwrote the first wire');
  db.close(); other.close();
  const reopened = createStore('indexeddb');
  assert((await reopened.get(name))?.join() === wire.join(), 'record did not survive reopen');
  assert((await reopened.list(new Uint8Array([8, 1, 66]))).length === 0, 'enumeration crossed a name prefix');

  const failure = () => { Dexie.currentTransaction?.abort(); };
  reopened.records.hook('creating').subscribe(failure);
  let rejected = false;
  try { await reopened.insert(new Uint8Array([8, 1, 66]), wire); } catch { rejected = true; }
  reopened.records.hook('creating').unsubscribe(failure);
  assert(rejected, 'failed transaction was reported as success');
  assert((await reopened.list(new Uint8Array())).length === 1, 'failed transaction leaked a record');

  const workspace = '/ndn/alice/research';
  const member = '/ndn/bob';
  const cert1 = `${workspace}${member}/KEY/key1/anchor/v=1`;
  const cert2 = `${workspace}${member}/KEY/key1/anchor/v=2`;
  const cert3 = `${workspace}${member}/KEY/key2/anchor/v=1`;
  await Promise.all([cert1, cert2, cert3].map((cert) => reopened.remember_cert(workspace, member, cert, wire)));
  assert((await reopened.list_certs(workspace, member)).length === 3, 'certificate key/version history was collapsed');
  assert((await reopened.list_certs('/ndn/alice/other', member)).length === 0, 'certificate listing crossed workspaces');
  assert((await reopened.get_cert(cert2))?.join() === wire.join(), 'exact certificate wire was lost');
  await reopened.queue(workspace, 'record-name', wire);
  reopened.close();
  const restarted = createStore('indexeddb');
  assert((await restarted.pending(workspace))[0]?.join() === wire.join(), 'outbox did not retain the original signed wire');
  await restarted.complete('record-name');
  assert((await restarted.pending(workspace)).length === 0, 'completed publication remained queued');
  return assertions;
};

host.__cleanupSecurityTests = async () => {
  const names = new Set(connections.map((db) => db.name));
  for (const db of connections) db.close();
  for (const name of names) await new SecurityDb(name).delete();
  for (const connection of [...Dexie.connections]) if (projectDatabases.has(connection.name)) connection.close();
  for (const name of projectDatabases) await Dexie.delete(name);
};
host.__securityTestReady = true;
document.querySelector('#status')!.textContent = 'Security test host ready';
