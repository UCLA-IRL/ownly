/// <reference types="golang-wasm-exec" />

import * as Y from 'yjs';

import { StoreDexie, type StoreJS } from '@/services/database/store_js';
import { KeyChainDexie, type KeyChainJS } from '@/services/database/keychain_js';
import { GlobalBus } from '@/services/event-bus';
import type { FastJoinInvitation } from '@/services/fast-join';
import { SecurityDb, type SecurityStore } from '@/services/database/security_db';

/* eslint-disable no-var */
declare global {
  var _ndnd_store_js: StoreJS;
  var _ndnd_keychain_js: KeyChainJS;
  var _ownly_security_js: SecurityStore;
  var _yjs_merge_updates: (updates: Uint8Array[]) => Uint8Array;
  var _ndnd_conn_change_js: (connected: boolean, router: string) => void;
  var _ndnd_conn_state: { connected: boolean; router: string };

  // [0]: wksp name, [1]: requester name, [2]: should be suppressed (because the request has already been dealt with)
  var _access_requests: [string,string,boolean][];

  var set_ndn: undefined | ((ndn: NDNAPI) => void);
  var ndn_api: NDNAPI;
  var ownly_ndn_setup: Promise<NDNAPI> | undefined;
}
/* eslint-enable no-var */

interface NDNAPI {
  /** Check if there is a valid testbed key in the keychain */
  has_testbed_key(): Promise<boolean>;
  /** Check if the testbed certificate is expiring soon (within a week) */
  is_testbed_cert_expiring_soon(): Promise<boolean>;
  /** Get the full testbed key name */
  get_testbed_key(): Promise<string>;
  /** List locally managed identity keys and authenticated peer identities */
  list_identity_keys(): Promise<{
    identity: string;
    local: IdentityKeyInfo[];
    peers: IdentityKeyInfo[];
  }>;
  /** List wkspKey certificates for a member in the active workspace. */
  list_workspace_certs(identity: string): Promise<string[]>;
  /** Generate a new managed identity key pair */
  generate_identity_key(): Promise<IdentityKeyInfo>;
  /** Import an existing identity key pair (MarshalSecret format) */
  import_identity_key(secret: Uint8Array): Promise<IdentityKeyInfo>;
  /** Import the ephemeral identity carried by a fast-join link */
  import_fast_join_identity(
    secret: Uint8Array,
    cert: Uint8Array,
    ownerCert: Uint8Array,
  ): Promise<IdentityKeyInfo>;
  /** Import peer self-signed certificates */
  import_peer_certs(blobs: Uint8Array[]): Promise<IdentityKeyInfo[]>;
  /** Delete a managed identity or peer entry */
  delete_identity_entry(certName: string): Promise<void>;
  /** Export a managed identity key pair as MarshalSecret */
  export_identity_secret(keyName: string): Promise<Uint8Array>;
  /** Export authenticated peer certificates */
  export_peer_certs(names: string[]): Promise<Uint8Array[]>;
  /** Export your identity certificate (self-signed) */
  export_identity_cert(): Promise<Uint8Array>;
  /** Export a managed identity certificate by name */
  export_identity_cert_by_name(certName: string): Promise<Uint8Array>;

  /** Install locally, then publish an owner-signed final member revocation. */
  revoke_cert(certName: string, reason: number, invalidityTime: number): Promise<RevocationPublication>;
  check_revocation_owner(): Promise<void>;
  /** Hold certificate issuance while removal changes membership and MLS. */
  begin_member_removal(): Promise<() => void>;
  /** Enumerate accepted records independently of target-certificate availability. */
  list_revocations(workspace: string): Promise<Array<{
    cert_name: string;
    reason: number;
    invalidity_time: number;
    cert_hash: string;
    status: RevocationStatus;
  }>>;
  /** Register a callback for cert-revoked events. */
  on_cert_revoked(cb: (certName: string, record: {
    reason: number;
    invalidity_time: number;
    cert_hash: string;
    status: RevocationStatus;
  }) => void): Promise<void>;

  /** Connect to the global NDN testbed */
  connect_testbed(): Promise<void>;

  /** NDNCERT email verfication challenge */
  ndncert_email(email: string, code: (status: string) => Promise<string>): Promise<void>;
  /** NDNCERT dns verification challenge */
  ndncert_dns(
    domain: string,
    confirm: (recordName: string, recordValue: string, status: string) => Promise<string>,
  ): Promise<void>;

  /** Join Workspace (generate keys etc.) */
  join_workspace(
    wksp: string,
    create: boolean,
    payload: Uint8Array | null,
  ): Promise<string>;
  /** Check if the user has owner permissions on the workspace */
  is_workspace_owner(wksp: string): Promise<boolean>;

  /** Wait until a user key is ready for the workspace */
  wait_user_key(wksp: string): Promise<void>;

  /** Set callbacks to load and persist boot sync state */
  load_boot_state(
    load: (group: string) => Promise<Uint8Array | undefined>,
    persist: (group: string, state: Uint8Array) => Promise<void>,
  ): Promise<void>;
  /** Callback for owner receiving participant boot-join app payload */
  on_boot_join_payload(
    cb: (
      workspace: string,
      preCertFullName: string,
      preCertKeyName: string,
      payload: Uint8Array,
    ) => Promise<boolean>,
  ): Promise<void>;
  on_workspace_certificate(cb: (workspace: string, member: string, certName: string) => Promise<boolean>): Promise<void>;
  reconcile_workspace_certs(): Promise<void>;

  /** Get a Workspace API */
  get_workspace(name: string, ignore: boolean): Promise<WorkspaceAPI>;
}

export type RevocationStatus = 'unobserved-certificate' | 'effective' | 'exempt-by-not-before';
export type RevocationPublication = {
  record_name: string;
  installed: boolean;
  effective: boolean;
  published: boolean;
  pending: boolean;
  conflict?: boolean;
  error?: string;
};

export type IdentityKeyInfo = {
  identity: string;
  keyName: string;
  certName: string;
  hasPrivate: boolean;
  source: 'local' | 'peer';
};

export interface WorkspaceAPI {
  /** Name of this user / node */
  name: string;
  /** Overall prefix of workspace */
  group: string;
  /** Export the current local workspace certificate */
  export_workspace_cert(): Promise<Uint8Array>;

  /** Set the encryption keys */
  set_encrypt_keys(psk: Uint8Array, dsk: Uint8Array): Promise<void>;
  set_encrypt_key(sessionId: string, key: Uint8Array): Promise<void>;

  /** Start the workspace */
  start(): Promise<void>;
  /** Stop the workspace */
  stop(): Promise<void>;

  /** Produce an NDN object under a given name */
  produce(name: string, data: Uint8Array): Promise<void>;
  /** Consume an NDN object with a name */
  consume(name: string): Promise<{ data: Uint8Array; name: string }>;
  /** Register a refresh request handler for SOS */
  set_on_refresh_req(responder: string, cb: (requestId: string, requester: string) => Promise<void>): Promise<void>;
  /** Send a directed SOS refresh request Interest */
  send_refresh_req(name: string): Promise<'ok' | 'fail'>;
  /** Disabled: rejects without registering an unauthenticated reset handler. */
  set_on_mls_rst_req(responder: string, cb: (requestId: string, requester: string) => Promise<void>): Promise<void>;
  /** Disabled: rejects without sending a remote reset request. */
  send_mls_rst_req(name: string): Promise<'ok' | 'fail'>;

  /** SVS ALO instance */
  svs_alo(
    group: string,
    state: Uint8Array | undefined,
    persist_state: (state: Uint8Array) => Promise<void>,
  ): Promise<SvsAloApi>;

  /** Sign and publish an invitation for a given NDN name */
  sign_and_pub_invitation(invitee: string): Promise<Uint8Array>;
  /** Remove workspace-scoped peer identity state for an invitee */
  forget_peer_identity(invitee: string): Promise<void>;
  /** Create a self-contained fast-join invitation for a given NDN name */
  make_fast_join_invitation(invitee: string): Promise<FastJoinInvitation>;

  /** Wait for DSK to appear for the given key */
  wait_for_dsk(key: Uint8Array): Promise<Uint8Array>;
}

export type MlsRefPub = {
  invitee: string;
  blob_name: string;
  session_id: string;
  publisher: string;
  boot_time: number;
  seq_num: number;
};

/** API of the SVS ALO instance */
export interface SvsAloApi {
  /** Sync prefix of the instance */
  sync_prefix: string;
  /** Data prefix of the instance */
  data_prefix: string;
  /** Whether stop() is safe before start() has completed */
  safe_stop_unstarted?: boolean;

  /** Start the SVS instance */
  start(): Promise<void>;
  /** Stop the SVS instance */
  stop(): Promise<void>;
  /** Set the error callback */
  set_on_error(): void;
  /** Get list of names in the group */
  names(): Promise<string[]>;

  /** Publish chat message to SVS ALO */
  pub_yjs_delta(uuid: string, binary: Uint8Array): Promise<void>;
  /** Publish refresh ping command */
  pub_refresh_ping(request_id: string, requester: string, sentAt: string): Promise<string>;
  /** Publish refresh pong command */
  pub_refresh_pong(request_id: string, requester: string, responder: string, freshness: number, sentAt: string): Promise<string>;
  /** Publish blob fetch command */
  pub_blob_fetch(name: string, encapsulate: Uint8Array | undefined): Promise<string>;
  /** Publish request for the DSK */
  pub_dsk_request(): Promise<Uint8Array>;
  /** Publish ack for the DSK response */
  pub_dsk_ack(key: Uint8Array): Promise<void>;

  /** Publish MLS key package for a new member */
  pub_mls_kp_ref(invitee: string, blobName: string, sessionId: string): Promise<string>;
  /** Publish MLS welcome message for a new member */
  pub_mls_welcome_ref(invitee: string, blobName: string, sessionId: string): Promise<string>;
  /** Publish MLS commit message for a group change */
  pub_mls_commit_ref(invitee: string, blobName: string, sessionId: string): Promise<string>;
  /** Retry encrypted publications that were waiting for an MLS session key */
  retry_pending_decrypts?(): Promise<void>;

  /** Set SVS ALO subscription callbacks */
  subscribe(params: {
    on_yjs_delta: SvsAloSub<{ uuid: string; binary: Uint8Array }>;
    on_mls_kp_ref?: SvsAloSub<MlsRefPub>;
    on_mls_welcome_ref?: SvsAloSub<MlsRefPub>;
    on_mls_commit_ref?: SvsAloSub<MlsRefPub>;
    on_refresh_ping?: SvsAloSub<RefreshPingPub>;
    on_refresh_pong?: SvsAloSub<RefreshPongPub>;
  }): Promise<void>;

  /** Awareness instance piggybacking on this SVS instance */
  awareness(uuid: string): Promise<AwarenessApi>;
}

/** Subscription to SVS ALO */
export type SvsAloSub<T> = (pub: T[]) => Promise<void>;

/** Metadata of received publication */
export type SvsAloPubInfo = {
  publisher: string;
  boot_time: number;
  seq_num: number;
};

export type RefreshPingPub = SvsAloPubInfo & {
  request_id: string;
  requester: string;
  sent_at: string;
};

export type RefreshPongPub = SvsAloPubInfo & {
  request_id: string;
  requester: string;
  responder: string;
  freshness: number;
  sent_at: string;
};

/** API for Awareness */
export interface AwarenessApi {
  /** Start the awareness */
  start(): Promise<void>;
  /** Stop the awareness */
  stop(): Promise<void>;
  /** Publish new data */
  publish(data: Uint8Array): Promise<void>;
  /** Subscribe to data */
  subscribe(cb: (pub: Uint8Array) => void): Promise<void>;
}

/**
 * Named Data Networking Service
 */
class NDNService {
  public api!: NDNAPI;
  private readonly bootAuthorizers = new Map<string, (keyName: string) => Promise<boolean>>();
  private readonly certificateHandlers = new Map<string, (member: string, certName: string) => Promise<boolean>>();

  registerWorkspaceSecurity(
    workspace: string,
    authorize: (keyName: string) => Promise<boolean>,
    certificate: (member: string, certName: string) => Promise<boolean>,
  ): () => void {
    this.bootAuthorizers.set(workspace, authorize);
    this.certificateHandlers.set(workspace, certificate);
    return () => {
      if (this.bootAuthorizers.get(workspace) === authorize) this.bootAuthorizers.delete(workspace);
      if (this.certificateHandlers.get(workspace) === certificate) this.certificateHandlers.delete(workspace);
    };
  }

  constructor() {}

  async setup() {
    if (this.api) return;
    if (globalThis.ndn_api) {
      this.api = globalThis.ndn_api;
      await this.registerCallbacks();
      return;
    }

    globalThis.ownly_ndn_setup ??= this.initBackend().catch((err) => {
      globalThis.ownly_ndn_setup = undefined;
      throw err;
    });
    this.api = await globalThis.ownly_ndn_setup;
    globalThis.ownly_ndn_setup = undefined;
    await this.registerCallbacks();
  }

  private async initBackend(): Promise<NDNAPI> {
    // Provide JS APIs
    globalThis._ndnd_store_js = new StoreDexie('store');
    if (typeof window !== 'undefined') globalThis._ownly_security_js = new SecurityDb();
    if (!globalThis._ownly_security_js) throw new Error('Security storage is not configured');
    const keychainShim = new KeyChainDexie();
    globalThis._ndnd_keychain_js = keychainShim;
    globalThis._yjs_merge_updates = Y.mergeUpdatesV2;
    globalThis._ndnd_conn_change_js = _ndnd_conn_change_js;
    globalThis._ndnd_conn_state = { connected: false, router: String() };
    globalThis._access_requests = new Array<[string,string,boolean]>();

    // Run the keychain auto-purge BEFORE handing the shim to upstream
    // keychain.NewKeyChainJS. That constructor immediately calls list()
    // and re-inserts every persisted file via InsertFile. On a polluted
    // profile (hundreds of thousands of duplicate .key rows from the
    // upstream KeyChainJS.InsertKey write-on-dedup-hit bug) this would
    // take so long that the JS set_ndn promise times out with "NDN API
    // not set" and the backend never finishes initializing.
    try {
      if (typeof window !== 'undefined') await keychainShim.preWasmInit();
    } catch (err) {
      console.error('Keychain pre-WASM purge failed; continuing with whatever is in the IDB', err);
    }

    // Load the Go WASM module
    const go = new Go();
    let result: WebAssembly.WebAssemblyInstantiatedSource;

    if (typeof window !== 'undefined') {
      result = await WebAssembly.instantiateStreaming(fetch('/main.wasm'), go.importObject);
    } else {
      const fsImport = 'fs/promises';
      const fs = await import(/* @vite-ignore */ fsImport);
      const buffer = await fs.readFile(import.meta.dirname + '/../../main.wasm');
      result = await WebAssembly.instantiate(buffer, go.importObject);
    }

    // Callback given by WebAssembly to set the NDN API
    const ndnPromise = new Promise<NDNAPI>((resolve, reject) => {
      const cancel = setTimeout(() => reject(new Error('NDN API not set')), 5000);
      globalThis.set_ndn = (ndn: NDNAPI) => {
        globalThis.set_ndn = undefined;
        globalThis.ndn_api = ndn;
        resolve(ndn);
        clearTimeout(cancel);
      };
    });

    go.run(result.instance).then(() => {
      GlobalBus.emit(
        'wksp-error',
        new Error('WASM backend crashed. Check JS console for logs and refresh the page.'),
      );
    });
    return await ndnPromise;
  }

  private async registerCallbacks() {
    const bootState = globalThis._o?.bootState;
    if (bootState && typeof this.api.load_boot_state === 'function') {
      try {
        await this.api.load_boot_state(
          async (group: string) => {
            const state = await bootState.get(group);
            return state?.length ? state : undefined;
          },
          async (group: string, state: Uint8Array) => {
            await bootState.put(group, state);
          },
        );
      } catch (err) {
        throw new Error(`Failed to register boot state persistence: ${String(err)}`);
      }
    }

    if (typeof this.api.on_boot_join_payload === 'function') {
      try {
        await this.api.on_boot_join_payload(
          async (
            workspace: string,
            _preCertFullName: string,
            preCertKeyName: string,
          ) => {
            const authorize = this.bootAuthorizers.get(workspace);
            if (!authorize) throw new Error(`Workspace membership is not initialized: ${workspace}`);
            return await authorize(preCertKeyName);
          },
        );
      } catch (err) {
        throw new Error(`Failed to register boot join authorization: ${String(err)}`);
      }
    }

    await this.api.on_workspace_certificate(async (workspace, member, certName) => {
      const handler = this.certificateHandlers.get(workspace);
      return handler ? await handler(member, certName) : false;
    });

    if (typeof this.api.on_cert_revoked === 'function') {
      try {
        await this.api.on_cert_revoked(
          (certName: string, record: {
            reason: number;
            invalidity_time: number;
            cert_hash: string;
            status: RevocationStatus;
          }) => {
            GlobalBus.emit('cert-revoked', {
              reason: record.reason,
              invalidity_time: record.invalidity_time,
              cert_hash: record.cert_hash,
              cert_name: certName,
              status: record.status,
            });
          },
        );
      } catch (err) {
        console.error('Failed to register cert-revoked callback', err);
      }
    }
  }

}

function _ndnd_conn_change_js(connected: boolean, router: string) {
  try {
    router = new URL(router).host;
  } catch {}
  try {
    globalThis._ndnd_conn_state = { connected, router };
    GlobalBus.emit('conn-change');
  } catch {}
}

export default new NDNService();
