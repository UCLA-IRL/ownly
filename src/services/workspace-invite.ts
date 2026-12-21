import * as utils from '@/utils';
import * as Y from 'yjs';

import type { Router } from 'vue-router';
import ndn, { type WorkspaceAPI, type MlsRefPub } from '@/services/ndn';
import type { SvsProvider } from '@/services/svs-provider';
import type { IOwnerDeviceRecord, IProfile, IWkspStats } from '@/services/types';
import  { OpenMlsLiteClient, OpenMlsLiteGroup } from '@/services/openmls-lite';
import { accountIdentityPrefix, encodeMlsIdentity, parseMlsIdentity } from '@/services/mls-identity';
import { GlobalBus } from '@/services/event-bus';
import { bootJoinMember, newRemovalResult, revokeMemberCertificates, type MemberRemovalResult } from './member-revocation';
import {
  serializeFastJoinBundle,
  type FastJoinInvitation,
} from '@/services/fast-join';

const MLS_STORAGE_STATE_KEY = 'mls/storage/v1';
const MLS_GROUP_ID_STATE_KEY = 'mls/group-id/v1';
const MLS_PENDING_STORAGE_STATE_KEY = 'mls/pending-storage/v1';
const MLS_PENDING_KEY_PACKAGE_STATE_KEY = 'mls/pending-key-package/v1';
const MEMBER_REMOVAL_RETRY_KEY = 'member-removal/retry/v1';
const MLS_TRANSITION_STATE_KEY = 'mls/transition/v1';
const MLS_ADMISSION_RECEIPT_PREFIX = 'mls/admission-receipt/v1/';
const MLS_TERMINAL_ACTION_KEY = 'mls/terminal-action/v1';
const MLS_TERMINAL_RECEIPT_PREFIX = 'mls/terminal-receipt/v1/';
const MLS_RESET_SENTINEL = '__mls_reset__';
const MLS_PREJOIN_SESSION_ID = 'prejoin';
const MLS_COMMIT_BROADCAST = '__mls_commit_broadcast__';
const MLS_OWNER_RECOVERY_SESSION_PREFIX = 'owner-recovery:';
const MLS_DEVICE_RECOVERY_SESSION_PREFIX = 'device-recovery:';
const OWNER_CONTROL_MAP = 'owner-control';
const OWNER_MASTER_DEVICE_ID_KEY = 'masterDeviceId';
const OWNER_DEVICES_MAP = 'owner-devices';
type MlsSessionInfo = { groupIdHex: string; epoch: bigint };
type PendingMemberRemoval = {
  member: string;
  commit?: string;
  groupId?: string;
  snapshot?: string;
  merged?: boolean;
};
type PendingMlsTransition = {
  source: string;
  kind: 'commit' | 'welcome' | 'admission';
  snapshot: string;
  groupId: string;
  sessionId: string;
  invitee?: string;
  commit?: string;
  welcome?: string;
  recovery?: boolean;
  reference?: MlsRefPub;
  keyPackage?: string;
};
type MlsAdmissionReceipt = {
  reference: MlsRefPub;
  keyPackage: string;
  invitee: string;
  sessionId: string;
  commit: string;
  welcome: string;
  recovery: boolean;
};
type MlsTerminalAction = {
  reference: MlsRefPub;
  action: 'reset' | 'revoke' | 'ignore-reset';
};

class InvalidMlsReference extends Error {}

export class WorkspaceInviteManager {
  private readonly inviteeProfiles: Y.Map<IProfile>;
  private readonly ownerControl: Y.Map<string>;
  private readonly ownerDevices: Y.Map<IOwnerDeviceRecord>;
  private readonly removedMembers: Y.Map<boolean>;
  private releaseSecurityCallbacks: (() => void) | null = null;
  private membershipTail: Promise<void> = Promise.resolve();
  private readonly pendingAdmissions = new Set<string>();
  private readonly pendingAdmissionPersistence = new Set<string>();
  private lastAdmissionRetryError = '';
  private pendingRemoval: PendingMemberRemoval | undefined;
  private pendingMlsTransition: PendingMlsTransition | undefined;
  private pendingMlsTerminalAction: MlsTerminalAction | undefined;
  private removalRetryTimer: ReturnType<typeof setInterval> | undefined;
  private removalRetryRunning = false;
  private lastRemovalRetryError = '';
  private destroyed = false;
  private readonly pendingCertificateRevocations = new Set<string>();
  private readonly certificateRevocationRetries = new Map<string, string>();
  private readonly terminalCertificateRevocations = new Set<string>();
  private readonly certificateRevocationErrors = new Map<string, string>();
  private readonly removalObserver = () => {
    if (this.wsmeta.owner) {
      void ndn.api.reconcile_workspace_certs().catch((error) => GlobalBus.emit('wksp-error', error));
    }
  };
  private mlsClient: OpenMlsLiteClient | null = null;
  private mlsGroup: OpenMlsLiteGroup | null = null;
  private mlsInitPromise: Promise<void> | null = null;
  private pendingKeyPackage: Uint8Array | null = null;
  private restoredPendingMlsClient = false;
  private pendingCommitRefs: MlsRefPub[] = [];
  private pendingOwnerRecoveryKpRefs: MlsRefPub[] = [];
  private onOwnerSessionAdvanced: ((sessionId: string) => Promise<void>) | null = null;

  // Deduplicate MLS publications delivered through live and snapshot paths.
  private readonly seenMlsPub: Set<string> = new Set();
  private readonly ownerControlObserver = () => {
    void this.syncMasterDeviceFlag().catch((e) => {
      console.warn('Failed to sync master-device role from shared owner control', e);
    });
  };

  private constructor(
    private readonly api: WorkspaceAPI,
    private readonly wsmeta: IWkspStats,
    private readonly provider: SvsProvider,
    private readonly doc: Y.Doc,
  ) {
    this.inviteeProfiles = doc.getMap<IProfile>('invite-map');
    this.ownerControl = doc.getMap<string>(OWNER_CONTROL_MAP);
    this.ownerDevices = doc.getMap<IOwnerDeviceRecord>(OWNER_DEVICES_MAP);
    this.removedMembers = doc.getMap<boolean>('removed-members');

    // Only seed the owner entry from a device that is already designated as
    // master. A fresh owner follower must first join MLS and sync the real
    // shared invite state.
    if (!this.inviteeProfiles.has(api.name) && this.wsmeta.owner && this.wsmeta.isMasterDevice) {
      this.inviteeProfiles.set(api.name, { name: api.name, owner: true });
    }
  }

  public static async create(
    api: WorkspaceAPI,
    wsmeta: IWkspStats,
    provider: SvsProvider,
  ): Promise<WorkspaceInviteManager> {
    const doc = await provider.getDoc('invite');
    const mgr = new WorkspaceInviteManager(api, wsmeta, provider, doc);

    try {
      provider.setMlsCallbacks({
        onMlsKpRef: async (pubs) => mgr.withMembershipChange(async () => {
          await mgr.requireNoPendingRemoval(true);
          await mgr.onMlsKpRefs(pubs);
        }),
        onMlsWelcomeRef: async (pubs) => mgr.withMembershipChange(async () => {
          await mgr.requireNoPendingRemoval(true);
          await mgr.onMlsWelcomeRefs(pubs);
        }),
        onMlsCommitRef: async (pubs) => mgr.withMembershipChange(async () => {
          await mgr.requireNoPendingRemoval(true, true);
          await mgr.onMlsCommitRefs(pubs);
        }),
      });

      await mgr.initializeOwnerDeviceRole();
      mgr.pendingRemoval = await mgr.loadPendingRemoval();
      mgr.pendingMlsTransition = await mgr.loadMlsTransition();
      mgr.pendingMlsTerminalAction = await mgr.loadTerminalAction();
      if ([mgr.pendingRemoval, mgr.pendingMlsTransition, mgr.pendingMlsTerminalAction].filter(Boolean).length > 1) throw new Error('Conflicting persisted MLS operations');
      if (mgr.pendingMlsTerminalAction) await mgr.finishTerminalAction(mgr.pendingMlsTerminalAction);
      if (mgr.pendingMlsTransition) await mgr.finishMlsTransition(mgr.pendingMlsTransition);
      if (mgr.pendingRemoval && mgr.wsmeta.owner) {
        await mgr.restorePendingRemovalGroup(mgr.pendingRemoval);
        mgr.inviteeProfiles.delete(mgr.pendingRemoval.member);
        mgr.removedMembers.set(mgr.pendingRemoval.member, true);
        await provider.persistDoc('invite');
      }
      await mgr.restoreMlsStateOnStartup();
      if (mgr.pendingRemoval && mgr.wsmeta.owner && mgr.isMasterDevice()) {
        const result = await mgr.removeMemberLocked(mgr.pendingRemoval.member);
        if (result.error) GlobalBus.emit('wksp-error', new Error(result.error));
      }
      // Welcome and Commit references may have arrived while local MLS state was
      // being restored. Process them only after restoration is complete.
      if (!mgr.pendingRemoval) await provider.activateMlsCallbacks();

      mgr.releaseSecurityCallbacks = ndn.registerWorkspaceSecurity(api.group,
        async (keyName) => {
          if (!mgr.wsmeta.owner || !mgr.isMasterDevice()) return false;
          if (mgr.pendingMlsTerminalAction) throw new Error('Terminal MLS recovery has not completed');
          const member = bootJoinMember(api.group, keyName);
          if (member && (mgr.pendingAdmissions.has(member) || mgr.pendingRemoval?.member === member)) throw new Error('Membership change has not completed');
          if (!member || !mgr.inviteeProfiles.has(member) || mgr.removedMembers.get(member)) return false;
          await provider.persistDoc('invite');
          return true;
        },
        async (member, certificate) => mgr.onWorkspaceCertificate(member, certificate));
      mgr.removedMembers.observe(mgr.removalObserver);
      mgr.inviteeProfiles.observe(mgr.removalObserver);
      if (mgr.wsmeta.owner) await ndn.api.reconcile_workspace_certs();
      mgr.removalRetryTimer = setInterval(() => {
        if (mgr.pendingMlsTerminalAction && !mgr.removalRetryRunning) {
          mgr.removalRetryRunning = true;
          void mgr.withMembershipChange(async () => {
            if (mgr.pendingMlsTerminalAction) await mgr.finishTerminalAction(mgr.pendingMlsTerminalAction);
          }).then(() => provider.svs.retry_pending_decrypts?.())
            .catch((error) => GlobalBus.emit('wksp-error', error))
            .finally(() => { mgr.removalRetryRunning = false; });
          return;
        }
        if (mgr.pendingMlsTransition && !mgr.removalRetryRunning) {
          mgr.removalRetryRunning = true;
          void mgr.withMembershipChange(async () => {
            if (mgr.pendingMlsTransition) await mgr.finishMlsTransition(mgr.pendingMlsTransition);
          }).then(() => provider.svs.retry_pending_decrypts?.())
            .catch((error) => GlobalBus.emit('wksp-error', error))
            .finally(() => { mgr.removalRetryRunning = false; });
          return;
        }
        if (mgr.pendingAdmissionPersistence.size && !mgr.removalRetryRunning) {
          mgr.removalRetryRunning = true;
          void mgr.withMembershipChange(() => mgr.retryAdmissionPersistence())
            .catch((error) => {
              if (String(error) !== mgr.lastAdmissionRetryError) {
                mgr.lastAdmissionRetryError = String(error);
                GlobalBus.emit('wksp-error', error);
              }
            }).finally(() => { mgr.removalRetryRunning = false; });
          return;
        }
        if (mgr.certificateRevocationRetries.size && mgr.isMasterDevice() && !mgr.removalRetryRunning) {
          mgr.removalRetryRunning = true;
          void mgr.withMembershipChange(async () => {
            for (const [certificate, member] of mgr.certificateRevocationRetries) {
              try { await mgr.revokeLateCertificate(member, certificate); }
              catch (error) { mgr.reportLateRevocationError(certificate, error); }
            }
          }).catch((error) => GlobalBus.emit('wksp-error', error))
            .finally(() => { mgr.removalRetryRunning = false; });
          return;
        }
        if (!mgr.pendingRemoval || mgr.removalRetryRunning || !mgr.isMasterDevice()) return;
        const member = mgr.pendingRemoval.member;
        mgr.removalRetryRunning = true;
        void mgr.withMembershipChange(() => mgr.removeMemberLocked(member))
          .then((result) => {
            if (result.error && result.error !== mgr.lastRemovalRetryError) {
              mgr.lastRemovalRetryError = result.error;
              GlobalBus.emit('wksp-error', new Error(result.error));
            }
            if (!mgr.pendingRemoval) return provider.activateMlsCallbacks();
          }).catch((error) => console.warn('Member removal retry failed', error))
          .finally(() => { mgr.removalRetryRunning = false; });
      }, 2000);

      return mgr;
    } catch (e) {
      // Keep the original initialization error; this manager is not exposed if
      // its best-effort cleanup also fails.
      await mgr.destroy().catch(() => {});
      throw e;
    }
  }

  /**
   * Destroy the chat module
   */
  public async destroy() {
    if (this.destroyed) return;
    this.destroyed = true;
    clearInterval(this.removalRetryTimer);
    this.releaseSecurityCallbacks?.();
    this.releaseSecurityCallbacks = null;
    await this.membershipTail;
    this.removedMembers.unobserve(this.removalObserver);
    this.inviteeProfiles.unobserve(this.removalObserver);
    this.ownerControl.unobserve(this.ownerControlObserver);
    this.doc.destroy();
    this.mlsGroup?.free();
    this.mlsGroup = null;
    this.mlsClient?.free();
    this.mlsClient = null;
  }

  public setOnOwnerSessionAdvanced(cb: (sessionId: string) => Promise<void>) {
    this.onOwnerSessionAdvanced = cb;
  }

  private withMembershipChange<T>(task: () => Promise<T>): Promise<T> {
    const guarded = () => {
      if (this.destroyed) throw new Error('Workspace invitation manager was destroyed');
      return task();
    };
    const run = this.membershipTail.then(guarded, guarded);
    this.membershipTail = run.then(() => {}, () => {});
    return run;
  }

  private onWorkspaceCertificate(member: string, certificate: string): boolean {
    if (this.destroyed) return false;
    if (!this.removedMembers.get(member)) return this.inviteeProfiles.has(member) && !this.pendingAdmissions.has(member) && !this.pendingMlsTerminalAction && this.pendingRemoval?.member !== member;
    if (this.wsmeta.owner && this.isMasterDevice() && !this.terminalCertificateRevocations.has(certificate) && !this.pendingCertificateRevocations.has(certificate)) {
      this.certificateRevocationRetries.set(certificate, member);
      this.pendingCertificateRevocations.add(certificate);
      void this.withMembershipChange(() => this.revokeLateCertificate(member, certificate))
        .catch((error) => this.reportLateRevocationError(certificate, error))
        .finally(() => this.pendingCertificateRevocations.delete(certificate));
    }
    return false;
  }

  private reportLateRevocationError(certificate: string, error: unknown): void {
    const message = String(error);
    if (this.certificateRevocationErrors.get(certificate) === message) return;
    this.certificateRevocationErrors.set(certificate, message);
    GlobalBus.emit('wksp-error', error instanceof Error ? error : new Error(message));
  }

  private async revokeLateCertificate(member: string, certificate: string): Promise<void> {
    if (!this.removedMembers.get(member)) {
      this.certificateRevocationRetries.delete(certificate);
      this.certificateRevocationErrors.delete(certificate);
      return;
    }
    if (!this.wsmeta.owner || !this.isMasterDevice()) return;
    const result = await ndn.api.revoke_cert(certificate, 9, 0);
    if (result.effective) {
      this.certificateRevocationRetries.delete(certificate);
      this.certificateRevocationErrors.delete(certificate);
      if (result.pending) this.reportLateRevocationError(certificate, new Error(`Revocation is installed locally and queued for publication: ${certificate}`));
      return;
    }
    if (result.conflict || (result.installed && !result.pending)) {
      this.certificateRevocationRetries.delete(certificate);
      this.terminalCertificateRevocations.add(certificate);
      this.reportLateRevocationError(certificate, new Error(result.error ?? `Immutable revocation does not revoke the late certificate: ${certificate}`));
      return;
    }
    throw new Error(result.error ?? `Late certificate revocation is waiting for persistence: ${certificate}`);
  }

  private sharedMasterDeviceId(): string | undefined {
    const masterDeviceId = this.ownerControl.get(OWNER_MASTER_DEVICE_ID_KEY);
    const trimmed = masterDeviceId?.trim();
    return trimmed ? trimmed : undefined;
  }

  private workspaceOwnerAccountId(): string {
    const group = utils.normalizePath(this.api.group).replace(/\/+$/, '');
    const idx = group.lastIndexOf('/');
    if (idx <= 0) {
      throw new Error(`Cannot infer workspace owner from ${this.api.group}`);
    }
    return group.slice(0, idx);
  }

  private ownerRecoveryTarget(pub: MlsRefPub): string | null {
    if (!pub.session_id.startsWith(MLS_OWNER_RECOVERY_SESSION_PREFIX)) return null;
    const target = pub.session_id.slice(MLS_OWNER_RECOVERY_SESSION_PREFIX.length).trim();
    return target ? utils.normalizePath(target) : null;
  }

  private deviceRecoveryPreviousDeviceId(pub: MlsRefPub): string | null {
    if (!pub.session_id.startsWith(MLS_DEVICE_RECOVERY_SESSION_PREFIX)) return null;
    const deviceId = pub.session_id.slice(MLS_DEVICE_RECOVERY_SESSION_PREFIX.length).trim();
    return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(deviceId)
      ? deviceId
      : null;
  }

  private defaultOwnerDeviceLabel(deviceId: string): string {
    return `Device ${deviceId.slice(0, 8)}`;
  }

  private localOwnerDeviceRecord(now = Date.now()): IOwnerDeviceRecord {
    if (!this.wsmeta.owner || !this.wsmeta.deviceId) {
      throw new Error('Local device is not an owner device');
    }

    const existing = this.ownerDevices.get(this.wsmeta.deviceId);
    return {
      deviceId: this.wsmeta.deviceId,
      ownerId: this.api.name,
      label: existing?.label?.trim() || `Device ${this.wsmeta.deviceId.slice(0, 8)}`,
      registeredAt: existing?.registeredAt ?? now,
    };
  }

  private upsertLocalOwnerDeviceRecord(now = Date.now()): void {
    if (!this.wsmeta.owner || !this.wsmeta.deviceId) return;
    this.ownerDevices.set(this.wsmeta.deviceId, this.localOwnerDeviceRecord(now));
  }

  private canRegisterLocalOwnerDeviceRecord(): boolean {
    return !!this.wsmeta.owner &&
      !!this.wsmeta.deviceId &&
      (
        this.wsmeta.isMasterDevice ||
        this.wsmeta.mlsOwnerBootstrapped ||
        !!this.wsmeta.mlsKeys?.length ||
        !!this.mlsGroup
      );
  }

  private maybeRegisterLocalOwnerDeviceRecord(now = Date.now()): void {
    if (!this.canRegisterLocalOwnerDeviceRecord()) return;
    this.upsertLocalOwnerDeviceRecord(now);
  }

  private upsertOwnerDeviceFromMlsIdentity(identityValue: string, now = Date.now()): boolean {
    let identity: ReturnType<typeof parseMlsIdentity>;
    try {
      identity = parseMlsIdentity(identityValue);
    } catch {
      return false;
    }
    if (identity.accountId !== this.workspaceOwnerAccountId()) return false;

    const existing = this.ownerDevices.get(identity.deviceId);
    this.ownerDevices.set(identity.deviceId, {
      deviceId: identity.deviceId,
      ownerId: identity.accountId,
      label: existing?.label?.trim() || this.defaultOwnerDeviceLabel(identity.deviceId),
      registeredAt: existing?.registeredAt ?? now,
    });
    return true;
  }

  private reconcileOwnerDeviceRegistryFromMls(now = Date.now()): void {
    if (!this.wsmeta.owner || !this.mlsGroup) return;

    for (const identity of this.mlsGroup.memberIdentities()) {
      this.upsertOwnerDeviceFromMlsIdentity(identity, now);
    }
    this.maybeRegisterLocalOwnerDeviceRecord(now);
  }

  private removeOwnerDeviceRecordFromInvitee(invitee: string): void {
    let identity: ReturnType<typeof parseMlsIdentity>;
    try {
      identity = parseMlsIdentity(invitee);
    } catch {
      return;
    }
    if (identity.accountId !== this.workspaceOwnerAccountId()) return;
    this.ownerDevices.delete(identity.deviceId);
  }

  private isLocalRemovalTarget(invitee: string): boolean {
    if (invitee === this.api.name) return true;
    try {
      return invitee === this.currentMlsIdentity();
    } catch {
      return false;
    }
  }

  private async initializeOwnerDeviceRole(): Promise<void> {
    if (!this.wsmeta.owner || !this.wsmeta.deviceId) {
      await this.syncMasterDeviceFlag();
      return;
    }

    this.ownerControl.observe(this.ownerControlObserver);
    this.maybeRegisterLocalOwnerDeviceRecord();

    if (!this.sharedMasterDeviceId() && this.wsmeta.isMasterDevice) {
      this.ownerControl.set(OWNER_MASTER_DEVICE_ID_KEY, this.wsmeta.deviceId);
    }

    await this.syncMasterDeviceFlag();
  }

  private async syncMasterDeviceFlag(): Promise<void> {
    const nextIsMaster =
      !!this.wsmeta.owner &&
      !!this.wsmeta.deviceId &&
      this.sharedMasterDeviceId() === this.wsmeta.deviceId;

    if (this.wsmeta.isMasterDevice === nextIsMaster) return;

    this.wsmeta.isMasterDevice = nextIsMaster;
    await _o.stats.put(this.wsmeta.name, this.wsmeta);
    if (nextIsMaster && this.releaseSecurityCallbacks) await ndn.api.reconcile_workspace_certs();
  }

  public isMasterDevice(): boolean {
    return !!this.wsmeta.owner &&
      !!this.wsmeta.deviceId &&
      this.sharedMasterDeviceId() === this.wsmeta.deviceId;
  }

  public hasMlsGroup(): boolean {
    return !!this.mlsGroup;
  }

  public shouldAutoRecoverOwnerMls(): boolean {
    return !!this.wsmeta.owner && !this.isMasterDevice() && !this.mlsGroup;
  }

  public getMasterOwnerDevice(): IOwnerDeviceRecord | undefined {
    const masterDeviceId = this.sharedMasterDeviceId();
    return masterDeviceId ? this.ownerDevices.get(masterDeviceId) : undefined;
  }

  public getOwnerDevices(): IOwnerDeviceRecord[] {
    return Array
      .from(this.ownerDevices.values())
      .sort((a, b) => a.registeredAt - b.registeredAt || a.deviceId.localeCompare(b.deviceId));
  }

  public async setOwnerDeviceLabel(deviceId: string, label: string): Promise<void> {
    if (!this.wsmeta.owner) {
      throw new Error('Only owner devices can rename registered owner devices');
    }

    const existing = this.ownerDevices.get(deviceId);
    if (!existing) {
      throw new Error(`Owner device ${deviceId} is not registered`);
    }

    const trimmedLabel = label.trim();
    this.ownerDevices.set(deviceId, {
      ...existing,
      label: trimmedLabel || `Device ${deviceId.slice(0, 8)}`,
    });
  }

  public async transferMasterRole(deviceId: string): Promise<void> {
    return this.withMembershipChange(() => this.transferMasterRoleLocked(deviceId));
  }

  private async transferMasterRoleLocked(deviceId: string): Promise<void> {
    await this.requireNoPendingRemoval();
    if (!this.wsmeta.owner || !this.wsmeta.deviceId) {
      throw new Error('Only owner devices can transfer control');
    }

    const targetDeviceId = deviceId.trim();
    if (!targetDeviceId) {
      throw new Error('Missing target owner device ID');
    }

    const claimingLocalDevice = targetDeviceId === this.wsmeta.deviceId;
    if (!this.isMasterDevice() && !claimingLocalDevice) {
      throw new Error('Only the current master owner device can transfer control to another device');
    }
    if (claimingLocalDevice && !this.mlsGroup) {
      throw new Error('This owner device must join MLS before it can become master');
    }

    if (claimingLocalDevice) {
      this.maybeRegisterLocalOwnerDeviceRecord();
    }

    const target = this.ownerDevices.get(targetDeviceId);
    if (!target) {
      throw new Error(`Owner device ${targetDeviceId} is not registered`);
    }
    if (this.sharedMasterDeviceId() === targetDeviceId) {
      if (claimingLocalDevice) {
        await this.completeMlsRecoveryIfReadyLocked();
      }
      return;
    }

    this.ownerControl.set(OWNER_MASTER_DEVICE_ID_KEY, targetDeviceId);
    await this.syncMasterDeviceFlag();

    if (claimingLocalDevice) {
      try {
        await this.completeMlsRecoveryIfReadyLocked();
      } catch (err) {
        // Taking over is complete even if removal of the abandoned leaf must
        // be retried on a later startup.
        console.warn('Failed to clean replaced owner MLS device', err);
      }
    }
  }

  /** Remove the abandoned owner leaf once the replacement device is master. */
  public async completeMlsRecoveryIfReady(): Promise<void> {
    return this.withMembershipChange(() => this.completeMlsRecoveryIfReadyLocked());
  }

  private async completeMlsRecoveryIfReadyLocked(): Promise<void> {
    const previousDeviceId = this.wsmeta.mlsRecoveryPreviousDeviceId?.trim();
    if (!previousDeviceId || !this.mlsGroup) return;

    if (!this.wsmeta.owner) {
      this.wsmeta.mlsRecoveryPreviousDeviceId = undefined;
      await _o.stats.put(this.wsmeta.name, this.wsmeta);
      return;
    }

    // A recovered owner stays secondary until the user explicitly makes it
    // master. Only the master is allowed to remove the old owner leaf.
    if (!this.isMasterDevice()) return;

    if (previousDeviceId !== this.wsmeta.deviceId && this.ownerDevices.has(previousDeviceId)) {
      await this.removeOwnerDeviceLocked(previousDeviceId);
    }

    this.wsmeta.mlsRecoveryPreviousDeviceId = undefined;
    await _o.stats.put(this.wsmeta.name, this.wsmeta);
  }

  private assertOwnerCanMergeMls(action: string): void {
    if (!this.wsmeta.owner) return;
    if (this.isMasterDevice()) return;
    throw new Error(`Only the master owner device can ${action}`);
  }

  private async notifyOwnerSessionAdvanced(sessionId: string, allowRecoveryHelper = false): Promise<void> {
    if (!this.onOwnerSessionAdvanced) return;
    if (!allowRecoveryHelper && (!this.wsmeta.owner || !this.isMasterDevice())) return;
    await this.onOwnerSessionAdvanced(sessionId);
  }

  private pubKey(pub: MlsRefPub): string {
    return `${pub.publisher}|${pub.boot_time}|${pub.seq_num}`;
  }

  private admissionReference(pub: MlsRefPub): MlsRefPub {
    return {
      publisher: pub.publisher, boot_time: pub.boot_time, seq_num: pub.seq_num,
      invitee: pub.invitee, blob_name: pub.blob_name, session_id: pub.session_id,
    };
  }

  private sameAdmissionReference(a: MlsRefPub, b: MlsRefPub): boolean {
    return a.publisher === b.publisher && a.boot_time === b.boot_time && a.seq_num === b.seq_num &&
      a.invitee === b.invitee && a.blob_name === b.blob_name && a.session_id === b.session_id;
  }

  private validAdmissionReference(value: unknown): value is MlsRefPub {
    if (!value || typeof value !== 'object') return false;
    const ref = value as MlsRefPub;
    return typeof ref.publisher === 'string' && !!ref.publisher &&
      Number.isSafeInteger(ref.boot_time) && ref.boot_time >= 0 && Number.isSafeInteger(ref.seq_num) && ref.seq_num >= 0 &&
      typeof ref.invitee === 'string' && !!ref.invitee && typeof ref.blob_name === 'string' && !!ref.blob_name &&
      typeof ref.session_id === 'string';
  }

  private async loadAdmissionReceipt(source: string): Promise<MlsAdmissionReceipt | undefined> {
    const wire = await this.provider.stateGet(MLS_ADMISSION_RECEIPT_PREFIX + encodeURIComponent(source));
    if (!wire?.byteLength) return undefined;
    const receipt = JSON.parse(new TextDecoder().decode(wire)) as MlsAdmissionReceipt;
    const hex = (value: unknown) => typeof value === 'string' && /^(?:[0-9a-f]{2})+$/.test(value);
    if (!receipt || !this.validAdmissionReference(receipt.reference) || this.pubKey(receipt.reference) !== source ||
      !hex(receipt.keyPackage) || !hex(receipt.commit) || !hex(receipt.welcome) ||
      typeof receipt.invitee !== 'string' || !receipt.invitee || typeof receipt.recovery !== 'boolean' ||
      typeof receipt.sessionId !== 'string' || !this.parseMlsSessionId(receipt.sessionId)) {
      throw new Error('Invalid persisted MLS admission receipt');
    }
    return receipt;
  }

  private async persistAdmissionReceipt(transition: PendingMlsTransition): Promise<void> {
    const receipt: MlsAdmissionReceipt = {
      reference: transition.reference!, keyPackage: transition.keyPackage!,
      invitee: transition.invitee!, sessionId: transition.sessionId,
      commit: transition.commit!, welcome: transition.welcome!, recovery: !!transition.recovery,
    };
    const previous = await this.loadAdmissionReceipt(transition.source);
    if (previous) {
      if (!this.sameAdmissionReference(previous.reference, receipt.reference) ||
        previous.keyPackage !== receipt.keyPackage || previous.invitee !== receipt.invitee ||
        previous.sessionId !== receipt.sessionId || previous.commit !== receipt.commit ||
        previous.welcome !== receipt.welcome || previous.recovery !== receipt.recovery) {
        throw new Error('Conflicting persisted MLS admission receipt');
      }
      return;
    }
    await this.provider.statePut(MLS_ADMISSION_RECEIPT_PREFIX + encodeURIComponent(transition.source), new TextEncoder().encode(JSON.stringify(receipt)));
  }

  private parseTerminalAction(wire: Uint8Array, source?: string): MlsTerminalAction {
    const terminal = JSON.parse(new TextDecoder().decode(wire)) as MlsTerminalAction;
    if (!terminal || !this.validAdmissionReference(terminal.reference) ||
      terminal.reference.publisher !== '/32=owner' ||
      !['reset', 'revoke', 'ignore-reset'].includes(terminal.action) ||
      (source && this.pubKey(terminal.reference) !== source) ||
      (terminal.action !== 'revoke' && terminal.reference.invitee !== MLS_RESET_SENTINEL) ||
      (terminal.action === 'revoke' && terminal.reference.invitee === MLS_RESET_SENTINEL)) {
      throw new Error('Invalid persisted terminal MLS action');
    }
    return terminal;
  }

  private async loadTerminalAction(): Promise<MlsTerminalAction | undefined> {
    const wire = await this.provider.stateGet(MLS_TERMINAL_ACTION_KEY);
    return wire?.byteLength ? this.parseTerminalAction(wire) : undefined;
  }

  private async loadTerminalReceipt(source: string): Promise<MlsTerminalAction | undefined> {
    const wire = await this.provider.stateGet(MLS_TERMINAL_RECEIPT_PREFIX + encodeURIComponent(source));
    return wire?.byteLength ? this.parseTerminalAction(wire, source) : undefined;
  }

  private async finishTerminalAction(terminal: MlsTerminalAction): Promise<void> {
    const source = this.pubKey(terminal.reference);
    const receipt = await this.loadTerminalReceipt(source);
    if (receipt && (!this.sameAdmissionReference(receipt.reference, terminal.reference) || receipt.action !== terminal.action)) {
      throw new Error('Conflicting terminal MLS action receipt');
    }
    if (!receipt) {
      if (terminal.action === 'reset') await this.resetLocalMlsState(`remote group reset from ${terminal.reference.publisher}`, false);
      if (terminal.action === 'revoke') await this.revokeLocalWorkspaceAccess(`removed from MLS group by ${terminal.reference.publisher}`, false);
      await this.provider.statePut(MLS_TERMINAL_RECEIPT_PREFIX + encodeURIComponent(source), new TextEncoder().encode(JSON.stringify(terminal)));
    }
    await this.provider.statePut(MLS_TERMINAL_ACTION_KEY, new Uint8Array());
    this.pendingMlsTerminalAction = undefined;
    this.seenMlsPub.add(source);
    if (terminal.action === 'revoke') this.notifyLocalWorkspaceRevoked();
    if (terminal.action === 'reset' && (!this.wsmeta.owner || !this.isMasterDevice())) {
      try { await this.requestMlsJoinLocked(); }
      catch (error) { console.warn('Failed to republish MLS key package after reset', error); }
    }
  }

  private async processTerminalReference(pub: MlsRefPub): Promise<boolean> {
    if ((pub.invitee === MLS_RESET_SENTINEL || this.isLocalRemovalTarget(pub.invitee)) && pub.publisher !== '/32=owner') {
      console.warn('Ignoring terminal MLS reference without owner authority', pub);
      return true;
    }
    const source = this.pubKey(pub);
    this.pendingMlsTerminalAction ??= await this.loadTerminalAction();
    if (this.pendingMlsTerminalAction) {
      if (!this.sameAdmissionReference(this.pendingMlsTerminalAction.reference, pub)) {
        throw new Error('Complete the pending terminal MLS action first');
      }
      await this.finishTerminalAction(this.pendingMlsTerminalAction);
      return true;
    }
    const receipt = await this.loadTerminalReceipt(source);
    if (receipt) {
      if (!this.sameAdmissionReference(receipt.reference, pub)) throw new Error('Conflicting processed terminal MLS reference');
      return true;
    }
    let action: MlsTerminalAction['action'];
    if (pub.invitee === MLS_RESET_SENTINEL) action = this.wsmeta.owner && this.isMasterDevice() ? 'ignore-reset' : 'reset';
    else if (this.isLocalRemovalTarget(pub.invitee)) action = 'revoke';
    else return false;
    if (this.pendingMlsTransition || this.pendingRemoval) throw new Error('Complete the pending MLS operation first');
    const terminal = { reference: this.admissionReference(pub), action };
    await this.provider.statePut(MLS_TERMINAL_ACTION_KEY, new TextEncoder().encode(JSON.stringify(terminal)));
    this.pendingMlsTerminalAction = terminal;
    await this.finishTerminalAction(terminal);
    return true;
  }

  // SVS sequence numbers are comparable only within one publisher session.
  private static compareMlsRefPubs(a: MlsRefPub, b: MlsRefPub): number {
    if (a.boot_time !== b.boot_time) return a.boot_time - b.boot_time;
    if (a.publisher < b.publisher) return -1;
    if (a.publisher > b.publisher) return 1;
    return a.seq_num - b.seq_num;
  }

  private uniqueOrdered(pubs: MlsRefPub[]): MlsRefPub[] {
    const out: MlsRefPub[] = [];
    const batch = new Set<string>();
    for (const p of pubs) {
      if (!Number.isSafeInteger(p.boot_time) || p.boot_time < 0 || !Number.isSafeInteger(p.seq_num) || p.seq_num < 0) {
        throw new InvalidMlsReference('Unsafe MLS publication source numbers');
      }
      const key = this.pubKey(p);
      if (this.seenMlsPub.has(key) || batch.has(key)) continue;
      batch.add(key);
      out.push(p);
    }
    out.sort(WorkspaceInviteManager.compareMlsRefPubs);
    return out;
  }

  private orderedPendingCommits(): MlsRefPub[] {
    return [...this.pendingCommitRefs].sort(WorkspaceInviteManager.compareMlsRefPubs);
  }

  private orderedPendingOwnerRecoveryKeyPackages(): MlsRefPub[] {
    return [...this.pendingOwnerRecoveryKpRefs].sort(WorkspaceInviteManager.compareMlsRefPubs);
  }

  private enqueuePendingOwnerRecoveryKeyPackage(pub: MlsRefPub): void {
    const key = this.pubKey(pub);
    if (this.pendingOwnerRecoveryKpRefs.some((p) => this.pubKey(p) === key)) return;
    this.pendingOwnerRecoveryKpRefs.push(pub);
  }

  /**
   * get MLS group, throw error if not initialized
   */
  private checkMlsInitialized(): OpenMlsLiteGroup {
    if (!this.mlsGroup) {
      throw new Error("MLS group is not initialized");
    }
    return this.mlsGroup;
  }

  private currentMlsIdentity(): string {
    if (!this.wsmeta.deviceId) {
      throw new Error('Missing local MLS device ID');
    }

    return encodeMlsIdentity(this.api.name, this.wsmeta.deviceId);
  }

  private async keyPackageIdentity(kp: Uint8Array): Promise<string> {
    const client = await this.getMlsClient();
    try { return new TextDecoder().decode(client.keyPackageIdentity(kp)); }
    catch (error) { throw new InvalidMlsReference(`Invalid MLS key package: ${String(error)}`); }
  }

  /**
   * Get MLS client instance
   */
  private async getMlsClient(): Promise<OpenMlsLiteClient> {
    if (!this.mlsClient) {
      this.mlsClient = await OpenMlsLiteClient.create(
        await this.api.export_workspace_cert(),
        this.currentMlsIdentity(),
      );
    }
    return this.mlsClient;
  }

  private currentMlsSessionId(): string {
    const group = this.checkMlsInitialized();
    const groupIdHex = utils.toHex(group.groupIdBytes());
    const epoch = group.epoch();
    if (epoch < 0n) {
      throw new Error(`Invalid MLS epoch for session ID: ${epoch}`);
    }
    return `${groupIdHex}:${epoch.toString()}`;
  }

  private currentMlsSessionInfo(): MlsSessionInfo {
    const group = this.checkMlsInitialized();
    const groupIdHex = utils.toHex(group.groupIdBytes());
    const epoch = group.epoch();
    if (epoch < 0n) {
      throw new Error(`Invalid MLS epoch for session ID: ${epoch}`);
    }
    return { groupIdHex, epoch };
  }

  private parseMlsSessionId(sessionId: string): MlsSessionInfo | null {
    if (!sessionId || sessionId === MLS_PREJOIN_SESSION_ID) return null;
    const idx = sessionId.lastIndexOf(':');
    const groupIdHex = sessionId.slice(0, idx);
    const epochStr = sessionId.slice(idx + 1);
    if (idx <= 0 || !/^(?:[0-9a-f]{2})+$/.test(groupIdHex) || !/^(?:0|[1-9][0-9]{0,19})$/.test(epochStr)) {
      throw new InvalidMlsReference(`Invalid MLS session ID: ${sessionId}`);
    }
    const epoch = BigInt(epochStr);
    if (epoch > 18446744073709551615n) {
      throw new InvalidMlsReference(`Invalid MLS epoch in session ID: ${sessionId}`);
    }
    return { groupIdHex, epoch };
  }

  private referenceSession(pub: MlsRefPub): MlsSessionInfo | null {
    try { return this.parseMlsSessionId(pub.session_id); }
    catch (error) {
      if (!(error instanceof InvalidMlsReference)) throw error;
      console.warn('Ignoring malformed MLS reference session', pub, error);
      return null;
    }
  }

  /**
   * Install the workspace shared secret for the current MLS group state.
   */
  private async rotateWorkspaceMlsKey(expectedSessionId?: string): Promise<Uint8Array> {
    const group = this.checkMlsInitialized();
    const sessionId = this.currentMlsSessionId();
    if (expectedSessionId != null && expectedSessionId !== sessionId) {
      throw new Error(`MLS session mismatch: expected ${expectedSessionId}, got ${sessionId}`);
    }

    const key = group.exportWorkspaceSecret();

    if (!(key instanceof Uint8Array) || key.length !== 32) {
      throw new Error(`Invalid MLS export key length: ${key?.length ?? 'unknown'}`);
    }

    await this.api.set_encrypt_key(sessionId, key);

    const hex = utils.toHex(key);

    const recent = [
      { sessionId, mlsKey: hex },
      ...(this.wsmeta.mlsKeys ?? []).filter((x) => x.sessionId !== sessionId),
    ].slice(0, 5);

    this.wsmeta.mlsKeys = recent;
    this.wsmeta.mlsJoinRequested = false;
    await _o.stats.put(this.wsmeta.name, this.wsmeta);
    await this.persistMlsState();
    return key;
  }

  private async persistMlsState(): Promise<void> {
    if (!this.mlsClient || !this.mlsGroup) return;
    const snapshot = this.mlsClient.exportStorageSnapshot();
    const groupId = this.mlsGroup.groupIdBytes();
    await this.provider.statePut(MLS_STORAGE_STATE_KEY, snapshot);
    await this.provider.statePut(MLS_GROUP_ID_STATE_KEY, groupId);
  }

  private async loadMlsTransition(): Promise<PendingMlsTransition | undefined> {
    const wire = await this.provider.stateGet(MLS_TRANSITION_STATE_KEY);
    if (!wire?.byteLength) return undefined;
    const transition = JSON.parse(new TextDecoder().decode(wire)) as PendingMlsTransition;
    const hex = (value: unknown) => typeof value === 'string' && /^(?:[0-9a-f]{2})+$/.test(value);
    if (!transition || typeof transition.source !== 'string' || !transition.source ||
      !['commit', 'welcome', 'admission'].includes(transition.kind) ||
      !hex(transition.snapshot) || !hex(transition.groupId) || typeof transition.sessionId !== 'string' ||
      !this.parseMlsSessionId(transition.sessionId) ||
      (transition.kind === 'admission' && (!hex(transition.commit) || !hex(transition.welcome) || typeof transition.invitee !== 'string' ||
        !hex(transition.keyPackage) || !this.validAdmissionReference(transition.reference) || this.pubKey(transition.reference) !== transition.source))) {
      throw new Error('Invalid persisted MLS transition');
    }
    return transition;
  }

  private async journalMlsMutation(
    source: string,
    mutate: () => Promise<Omit<PendingMlsTransition, 'source' | 'snapshot' | 'groupId' | 'sessionId'>>,
    expectedSession?: string,
  ): Promise<PendingMlsTransition> {
    if (this.pendingMlsTerminalAction || await this.loadTerminalAction()) throw new Error('Complete the pending terminal MLS action first');
    this.pendingMlsTransition ??= await this.loadMlsTransition();
    if (this.pendingMlsTransition) {
      if (this.pendingMlsTransition.source !== source) throw new Error('Complete the pending MLS transition first');
      return this.pendingMlsTransition;
    }
    const client = await this.getMlsClient();
    const before = client.exportStorageSnapshot();
    const beforeGroup = this.mlsGroup?.groupIdBytes();
    try {
      const details = await mutate();
      const sessionId = this.currentMlsSessionId();
      if (expectedSession && sessionId !== expectedSession) throw new InvalidMlsReference(`MLS session mismatch: expected ${expectedSession}, got ${sessionId}`);
      const transition: PendingMlsTransition = {
        ...details, source, sessionId,
        snapshot: utils.toHex(client.exportStorageSnapshot()),
        groupId: utils.toHex(this.checkMlsInitialized().groupIdBytes()),
      };
      await this.provider.statePut(MLS_TRANSITION_STATE_KEY, new TextEncoder().encode(JSON.stringify(transition)));
      this.pendingMlsTransition = transition;
      return transition;
    } catch (error) {
      this.mlsGroup?.free();
      this.mlsGroup = null;
      client.importStorageSnapshot(before);
      if (beforeGroup) this.mlsGroup = client.loadGroup(beforeGroup);
      throw error;
    }
  }

  private async finishMlsTransition(transition: PendingMlsTransition): Promise<void> {
    const client = await this.getMlsClient();
    this.mlsGroup?.free();
    this.mlsGroup = null;
    client.importStorageSnapshot(utils.fromHex(transition.snapshot));
    this.mlsGroup = client.loadGroup(utils.fromHex(transition.groupId));
    if (this.currentMlsSessionId() !== transition.sessionId) throw new Error('Persisted MLS transition session mismatch');
    await this.persistMlsState();
    await this.rotateWorkspaceMlsKey(transition.sessionId);
    this.reconcileOwnerDeviceRegistryFromMls();
    if (transition.kind === 'welcome') {
      await this.clearPendingMlsJoinState();
      if (this.wsmeta.owner && this.wsmeta.ownerRecoveryRequestedAt) {
        this.wsmeta.ownerRecoveryRequestedAt = undefined;
        this.wsmeta.ownerRecoveryHelper = undefined;
        await this.syncMasterDeviceFlag();
        await _o.stats.put(this.wsmeta.name, this.wsmeta);
      }
    }
    if (transition.kind === 'admission') {
      const key = utils.escapeUrlName(transition.invitee!);
      const commitBlob = await this.provider.publishBlob(`mls-commit-${key}`, utils.fromHex(transition.commit!));
      const welcomeBlob = await this.provider.publishBlob(`mls-welcome-${key}`, utils.fromHex(transition.welcome!));
      await this.provider.svs.pub_mls_commit_ref(MLS_COMMIT_BROADCAST, commitBlob, transition.sessionId);
      await this.provider.svs.pub_mls_welcome_ref(transition.invitee!, welcomeBlob, transition.sessionId);
      await this.notifyOwnerSessionAdvanced(transition.sessionId, transition.recovery);
      // The application checkpoint is persisted after this callback returns.
      // Retain exact processed-input evidence before clearing the transition.
      await this.persistAdmissionReceipt(transition);
    }
    if (transition.kind === 'commit' && transition.invitee) this.removeOwnerDeviceRecordFromInvitee(transition.invitee);
    await this.provider.statePut(MLS_TRANSITION_STATE_KEY, new Uint8Array());
    this.pendingMlsTransition = undefined;
    this.seenMlsPub.add(transition.source);
  }

  private async clearPersistedMlsState(): Promise<void> {
    await this.provider.statePut(MLS_STORAGE_STATE_KEY, new Uint8Array());
    await this.provider.statePut(MLS_GROUP_ID_STATE_KEY, new Uint8Array());
  }

  private async clearPendingMlsJoinState(): Promise<void> {
    this.pendingKeyPackage = null;
    this.restoredPendingMlsClient = false;
    await this.provider.statePut(MLS_PENDING_STORAGE_STATE_KEY, new Uint8Array());
    await this.provider.statePut(MLS_PENDING_KEY_PACKAGE_STATE_KEY, new Uint8Array());
  }

  private async restorePendingMlsJoinState(): Promise<boolean> {
    const [snapshot, keyPackage] = await Promise.all([
      this.provider.stateGet(MLS_PENDING_STORAGE_STATE_KEY),
      this.provider.stateGet(MLS_PENDING_KEY_PACKAGE_STATE_KEY),
    ]);

    const hasSnapshot = this.isPersistedStatePresent(snapshot);
    const hasKeyPackage = this.isPersistedStatePresent(keyPackage);
    if (!hasSnapshot && !hasKeyPackage) return false;
    if (!hasSnapshot || !hasKeyPackage) {
      throw new Error('Incomplete pending MLS join state');
    }

    const client = await this.getMlsClient();
    client.importStorageSnapshot(snapshot!);
    const identity = new TextDecoder().decode(client.keyPackageIdentity(keyPackage!));
    if (identity !== this.currentMlsIdentity()) {
      throw new Error('Pending MLS key package belongs to another device identity');
    }

    this.pendingKeyPackage = keyPackage!;
    this.restoredPendingMlsClient = true;
    return true;
  }

  private async getOrCreatePendingKeyPackage(): Promise<Uint8Array> {
    if (this.pendingKeyPackage) return this.pendingKeyPackage;

    const client = await this.getMlsClient();
    const keyPackage = client.keyPackage();
    const snapshot = client.exportStorageSnapshot();

    // Persist the private KeyPackage material before publishing its reference,
    // so a reload can still consume the corresponding Welcome.
    await this.provider.statePut(MLS_PENDING_STORAGE_STATE_KEY, snapshot);
    await this.provider.statePut(MLS_PENDING_KEY_PACKAGE_STATE_KEY, keyPackage);
    this.pendingKeyPackage = keyPackage;
    return keyPackage;
  }

  private isPersistedStatePresent(state: Uint8Array | undefined): boolean {
    return !!state && state.byteLength > 0;
  }

  private async restoreLegacyWorkspaceKey(): Promise<void> {
    if (!this.wsmeta.psk || !this.wsmeta.dsk) {
      throw new Error('Cannot reset MLS state without legacy PSK+DSK fallback');
    }
    await this.api.set_encrypt_keys(
      utils.fromHex(this.wsmeta.psk),
      utils.fromHex(this.wsmeta.dsk),
    );
  }

  private async resetLocalMlsState(source: string, republish = true): Promise<void> {
    console.warn(`Resetting MLS state: ${source}`);

    this.mlsGroup?.free();
    this.mlsGroup = null;
    this.mlsClient?.free();
    this.mlsClient = null;
    this.pendingCommitRefs = [];
    this.pendingOwnerRecoveryKpRefs = [];

    this.wsmeta.mlsJoinRequested = false;
    this.wsmeta.mlsJoinRequestedAt = undefined;
    this.wsmeta.mlsJoinAttempts = undefined;
    this.wsmeta.mlsOwnerBootstrapped = false;
    this.wsmeta.mlsKeys = undefined;
    this.wsmeta.mlsRecoveryPreviousDeviceId = undefined;
    this.wsmeta.ownerRecoveryHelper = undefined;
    this.wsmeta.ownerRecoveryRequestedAt = undefined;

    await this.clearPersistedMlsState();
    await this.clearPendingMlsJoinState();
    await this.restoreLegacyWorkspaceKey();
    await _o.stats.put(this.wsmeta.name, this.wsmeta);

    if (republish && (!this.wsmeta.owner || !this.isMasterDevice())) {
      try {
        await this.requestMlsJoinLocked();
      } catch (e) {
        console.warn('Failed to republish MLS key package after reset', e);
      }
    }
  }

  private async revokeLocalWorkspaceAccess(source: string, notify = true): Promise<void> {
    console.warn(`Revoking workspace access: ${source}`);

    this.mlsGroup?.free();
    this.mlsGroup = null;
    this.mlsClient?.free();
    this.mlsClient = null;
    this.pendingCommitRefs = [];
    this.pendingOwnerRecoveryKpRefs = [];

    this.wsmeta.mlsJoinRequested = false;
    this.wsmeta.mlsJoinRequestedAt = undefined;
    this.wsmeta.mlsJoinAttempts = undefined;
    this.wsmeta.mlsOwnerBootstrapped = false;
    this.wsmeta.mlsKeys = undefined;
    this.wsmeta.mlsRecoveryPreviousDeviceId = undefined;
    this.wsmeta.ownerRecoveryHelper = undefined;
    this.wsmeta.ownerRecoveryRequestedAt = undefined;
    this.wsmeta.dsk = null;
    this.wsmeta.dskExch = undefined;
    this.wsmeta.revoked = true;

    await this.clearPersistedMlsState();
    await this.clearPendingMlsJoinState();
    await _o.stats.put(this.wsmeta.name, this.wsmeta);
    if (notify) this.notifyLocalWorkspaceRevoked();
  }

  private notifyLocalWorkspaceRevoked(): void {
    GlobalBus.emit(
      'workspace-revoked',
      this.wsmeta.name,
      new Error('You were removed from this workspace. Rejoin with a fresh invitation to regain access.'),
    );
  }

  private async restoreMlsStateIfAvailable(): Promise<boolean> {
    const [snapshot, groupId] = await Promise.all([
      this.provider.stateGet(MLS_STORAGE_STATE_KEY),
      this.provider.stateGet(MLS_GROUP_ID_STATE_KEY),
    ]);

    const hasSnapshot = this.isPersistedStatePresent(snapshot);
    const hasGroupId = this.isPersistedStatePresent(groupId);

    if (!hasSnapshot && !hasGroupId) return false;
    if (!hasSnapshot || !hasGroupId) {
      throw new Error('Incomplete MLS persisted state');
    }

    const client = await this.getMlsClient();
    client.importStorageSnapshot(snapshot!);
    this.mlsGroup?.free();
    this.mlsGroup = client.loadGroup(groupId!);

    return true;
  }

  private async resumeRestoredMlsState(): Promise<void> {
    await this.rotateWorkspaceMlsKey();
    await this.drainPendingCommitRefs();
    await this.drainPendingOwnerRecoveryKeyPackages();
    this.reconcileOwnerDeviceRegistryFromMls();

    if (this.wsmeta.owner && this.isMasterDevice() && !this.wsmeta.mlsOwnerBootstrapped) {
      this.wsmeta.mlsOwnerBootstrapped = true;
      await _o.stats.put(this.wsmeta.name, this.wsmeta);
    }
    this.maybeRegisterLocalOwnerDeviceRecord();
  }

  private async drainPendingCommitRefs(): Promise<void> {
    while (this.mlsGroup && this.pendingCommitRefs.length) {
      const pending = this.uniqueOrdered(this.orderedPendingCommits());
      const stillPending: MlsRefPub[] = [];
      let failure: unknown;
      let advanced = false;
      for (const [index, pub] of pending.entries()) {
        try {
          if (await this.processTerminalReference(pub)) {
            this.seenMlsPub.add(this.pubKey(pub));
            if (!this.mlsGroup) {
              stillPending.push(...pending.slice(index + 1));
              break;
            }
            continue;
          }
          const current = this.currentMlsSessionInfo();
          const target = this.referenceSession(pub);
          if (!target) {
            this.seenMlsPub.add(this.pubKey(pub));
            continue;
          }
          if (target.groupIdHex !== current.groupIdHex || target.epoch <= current.epoch) {
            this.seenMlsPub.add(this.pubKey(pub));
            continue;
          }
          if (target.epoch > current.epoch + 1n) {
            stillPending.push(pub);
            continue;
          }
          const commit = (await this.provider.consumeBlob(pub.blob_name)).data;
          await this.applyMlsCommitLocked(commit, pub.session_id, this.pubKey(pub), pub.invitee);
          this.removeOwnerDeviceRecordFromInvitee(pub.invitee);
          this.seenMlsPub.add(this.pubKey(pub));
          advanced = true;
        } catch (e) {
          stillPending.push(pub);
          failure ??= e;
          console.warn('Failed to apply queued MLS commit ref', pub, e);
        }
      }
      this.pendingCommitRefs = stillPending;
      if (failure) throw failure;
      if (!advanced) break;
    }
  }

  private async drainPendingOwnerRecoveryKeyPackages(): Promise<void> {
    if (!this.mlsGroup || this.pendingOwnerRecoveryKpRefs.length === 0) return;

    const pending = this.orderedPendingOwnerRecoveryKeyPackages();
    this.pendingOwnerRecoveryKpRefs = [];
    for (const pub of pending) {
      await this.tryProcessOwnerRecoveryKeyPackage(pub);
    }
  }

  private async restoreMlsStateOnStartup(): Promise<void> {
    let restored: boolean;
    try {
      restored = await this.restoreMlsStateIfAvailable();
    } catch (e) {
      await this.prepareLostMlsRecovery(e);
      return;
    }

    if (restored) {
      // Errors after the group has loaded are runtime/protocol failures, not
      // proof that its persisted private state should be discarded.
      await this.resumeRestoredMlsState();
      // Full group state takes precedence; stale pre-join state can be retried
      // on a later startup if this best-effort cleanup fails.
      await this.clearPendingMlsJoinState().catch(() => {});
      return;
    }

    try {
      if (await this.restorePendingMlsJoinState()) return;
    } catch {
      // Import may have replaced the client's signer or other private state.
      // Discard it before generating the fresh KeyPackage below.
      this.mlsClient?.free();
      this.mlsClient = null;
      this.pendingKeyPackage = null;
      this.restoredPendingMlsClient = false;
      await this.clearPendingMlsJoinState();
      this.wsmeta.mlsJoinRequested = false;
      this.wsmeta.mlsJoinRequestedAt = undefined;
      await _o.stats.put(this.wsmeta.name, this.wsmeta);
    }

    const previouslyJoined =
      !!this.wsmeta.mlsOwnerBootstrapped ||
      !!this.wsmeta.mlsKeys?.length ||
      !!this.wsmeta.mlsRecoveryPreviousDeviceId;

    if (previouslyJoined) {
      await this.prepareLostMlsRecovery('persisted MLS group state is missing');
      return;
    }

    // Old versions did not persist pending KeyPackage state. Allow their
    // outstanding join to be republished by the normal startup retry.
    if (this.wsmeta.mlsJoinRequested) {
      this.wsmeta.mlsJoinRequested = false;
      this.wsmeta.mlsJoinRequestedAt = undefined;
      await _o.stats.put(this.wsmeta.name, this.wsmeta);
    }
  }

  private async prepareLostMlsRecovery(reason: unknown): Promise<void> {
    const currentDeviceId = this.wsmeta.deviceId?.trim();
    if (!currentDeviceId) {
      throw new Error('Cannot recover lost MLS state without a local device ID');
    }

    // Preserve the first abandoned identity across interrupted recovery
    // attempts so a former master can still clean up its original leaf.
    const previousDeviceId = this.wsmeta.mlsRecoveryPreviousDeviceId?.trim() || currentDeviceId;
    let replacementDeviceId: string;
    do {
      replacementDeviceId = globalThis.crypto.randomUUID();
    } while (replacementDeviceId === currentDeviceId);

    console.warn(`Recovering from unavailable local MLS state: ${reason}`);
    this.mlsGroup?.free();
    this.mlsGroup = null;
    this.mlsClient?.free();
    this.mlsClient = null;
    this.pendingCommitRefs = [];
    this.pendingOwnerRecoveryKpRefs = [];

    // The previous MLS leaf cannot be resumed without its private state. A new
    // device identity prevents the replacement leaf from colliding with it.
    this.wsmeta.deviceId = replacementDeviceId;
    this.wsmeta.isMasterDevice = false;
    this.wsmeta.mlsRecoveryPreviousDeviceId = previousDeviceId;
    this.wsmeta.mlsJoinRequested = false;
    this.wsmeta.mlsJoinRequestedAt = undefined;
    this.wsmeta.mlsJoinAttempts = undefined;
    this.wsmeta.mlsOwnerBootstrapped = false;
    this.wsmeta.ownerRecoveryHelper = undefined;
    this.wsmeta.ownerRecoveryRequestedAt = undefined;

    // Keep cached MLS transport keys: they can still decrypt older content,
    // although they cannot replace the missing MLS state machine.
    await this.clearPersistedMlsState();
    await this.clearPendingMlsJoinState();
    await this.restoreLegacyWorkspaceKey();
    await _o.stats.put(this.wsmeta.name, this.wsmeta);
  }

  /**
   * Get the merge-capable owner MLS group instance.
   */
  private async getMlsGroup(): Promise<OpenMlsLiteGroup> {
    if (!this.wsmeta.owner || !this.isMasterDevice()) {
      throw new Error('Only the master owner device can use the owner MLS group');
    }
    if (!this.mlsGroup) {
      throw new Error('Owner MLS group not initialized. Call bootstrapOwnerMls() first.');
    }
    return this.mlsGroup;
  }

  /**
   * Join a group from a welcome message
   *
   * @param welcome The welcome message to join from
   */
  public async joinMlsFromWelcome(welcome: Uint8Array, sessionId: string, source = `welcome:${sessionId}`) : Promise<void> {
    return this.withMembershipChange(async () => {
      await this.requireNoPendingRemoval(true);
      await this.joinMlsFromWelcomeLocked(welcome, sessionId, source);
    });
  }

  private async joinMlsFromWelcomeLocked(welcome: Uint8Array, sessionId: string, source: string): Promise<void> {
    const transition = await this.journalMlsMutation(source, async () => {
      const client = await this.getMlsClient();
      this.mlsGroup?.free();
      this.mlsGroup = null;
      this.mlsGroup = client.joinFromWelcome(welcome);
      return { kind: 'welcome' };
    }, sessionId);
    await this.finishMlsTransition(transition);
    await this.drainPendingCommitRefs();
    await this.drainPendingOwnerRecoveryKeyPackages();
    try {
      await this.completeMlsRecoveryIfReadyLocked();
    } catch (err) {
      console.warn('Failed to finish local MLS recovery cleanup', err);
    }
  }

  /**
   * Apply a commit already merged by the owner
   *
   * @param commit The commit to apply
   */
  public async applyMlsCommit(commit: Uint8Array, sessionId: string, source = `commit:${sessionId}`, invitee?: string) : Promise<void> {
    return this.withMembershipChange(async () => {
      await this.requireNoPendingRemoval(true);
      await this.applyMlsCommitLocked(commit, sessionId, source, invitee);
    });
  }

  private async applyMlsCommitLocked(commit: Uint8Array, sessionId: string, source: string, invitee?: string): Promise<void> {
    const transition = await this.journalMlsMutation(source, async () => {
      this.checkMlsInitialized().applyCommit(commit);
      return { kind: 'commit', invitee };
    }, sessionId);
    await this.finishMlsTransition(transition);
  }

  private async onMlsKpRefs(pubs: MlsRefPub[]): Promise<void> {
    if (!this.pendingMlsTransition && this.wsmeta.owner && this.isMasterDevice() && !this.mlsGroup && !this.wsmeta.mlsOwnerBootstrapped) {
      await this.bootstrapOwnerMls();
    }

    for (const pub of this.uniqueOrdered(pubs)) {
      if (this.ownerRecoveryTarget(pub)) {
        await this.tryProcessOwnerRecoveryKeyPackage(pub);
        continue;
      }
      if (!this.wsmeta.owner || !this.isMasterDevice()) { this.seenMlsPub.add(this.pubKey(pub)); continue; }
      try {
        await this.processAdmissionRef(pub, false);
      } catch (e) {
        if (!(e instanceof InvalidMlsReference)) throw e;
        console.warn(`Ignoring invalid MLS KP ref from ${pub.invitee}`, e);
        this.seenMlsPub.add(this.pubKey(pub));
        continue;
      }
      this.seenMlsPub.add(this.pubKey(pub));
      const previousDeviceId = this.deviceRecoveryPreviousDeviceId(pub);
      if (previousDeviceId) {
        try {
          const removalSession = await this.removeReplacedMemberDevice(
            pub.invitee,
            previousDeviceId,
            pub.publisher,
          );
          if (removalSession) await this.notifyOwnerSessionAdvanced(removalSession);
        } catch (e) {
          // The replacement is already admitted; stale-leaf cleanup must not
          // suppress its Welcome or the Coredump for the add commit.
          console.warn('Failed to remove replaced MLS member device', e);
        }
      }
    }
  }

  private async processAdmissionRef(pub: MlsRefPub, recovery: boolean): Promise<void> {
    let account: string;
    try { account = parseMlsIdentity(pub.invitee).accountId; }
    catch (error) { throw new InvalidMlsReference(`Invalid MLS admission identity: ${String(error)}`); }
    const publisherAccount = pub.publisher === '/32=owner' ? this.workspaceOwnerAccountId() : pub.publisher;
    if (account !== publisherAccount || (recovery && pub.publisher !== '/32=owner')) {
      throw new InvalidMlsReference('MLS admission identity is not authorized by its publisher');
    }
    const source = this.pubKey(pub);
    this.pendingMlsTransition ??= await this.loadMlsTransition();
    if (this.pendingMlsTransition) {
      if (this.pendingMlsTransition.source !== source) throw new Error('Complete the pending MLS transition first');
      if (this.pendingMlsTransition.kind !== 'admission' || !this.pendingMlsTransition.reference ||
        !this.sameAdmissionReference(this.pendingMlsTransition.reference, pub) || !!this.pendingMlsTransition.recovery !== recovery) {
        throw new Error('Conflicting pending MLS admission reference');
      }
      await this.finishMlsTransition(this.pendingMlsTransition);
      return;
    }
    const receipt = await this.loadAdmissionReceipt(source);
    if (receipt) {
      if (!this.sameAdmissionReference(receipt.reference, pub) || receipt.recovery !== recovery) {
        throw new Error('Conflicting processed MLS admission reference');
      }
      return;
    }
    const kp = (await this.provider.consumeBlob(pub.blob_name)).data;
    const transition = await this.journalMlsMutation(source, async () => {
      const admission = recovery
        ? await this.mergeOwnerRecoveryKeyPackage(kp, pub.invitee)
        : await this.mergeMemberKeyPackage(kp, pub.invitee);
      return { kind: 'admission', invitee: admission.inviteeIdentity,
        commit: utils.toHex(admission.commit), welcome: utils.toHex(admission.welcome), recovery,
        reference: this.admissionReference(pub), keyPackage: utils.toHex(kp) };
    });
    await this.finishMlsTransition(transition);
  }

  private async tryProcessOwnerRecoveryKeyPackage(pub: MlsRefPub): Promise<void> {
    const targetHelper = this.ownerRecoveryTarget(pub);
    const localAccount = utils.normalizePath(this.api.name);
    const localIdentity = this.currentMlsIdentity();
    if (!targetHelper || (targetHelper !== localAccount && targetHelper !== localIdentity)) { this.seenMlsPub.add(this.pubKey(pub)); return; }
    if (!this.mlsGroup) {
      console.warn('Ignoring owner recovery KP ref; local device is not in MLS', pub);
      this.enqueuePendingOwnerRecoveryKeyPackage(pub);
      throw new Error('Owner recovery is waiting for the local MLS group');
    }

    console.log(`Processing owner recovery MLS KP ref from ${pub.invitee}`);
    try {
      await this.processAdmissionRef(pub, true);
    } catch (e) {
      if (!(e instanceof InvalidMlsReference)) throw e;
      console.warn(`Ignoring invalid owner recovery MLS KP ref from ${pub.invitee}`, e);
    }
    this.seenMlsPub.add(this.pubKey(pub));
  }

  private async onMlsWelcomeRefs(pubs: MlsRefPub[]): Promise<void> {
    const currentIdentity = this.currentMlsIdentity();
    for (const pub of this.uniqueOrdered(pubs)) {
      if (pub.invitee !== currentIdentity) { this.seenMlsPub.add(this.pubKey(pub)); continue; }
      const target = this.referenceSession(pub);
      if (!target) { this.seenMlsPub.add(this.pubKey(pub)); continue; }
      if (this.pendingMlsTransition) {
        if (this.pendingMlsTransition.source !== this.pubKey(pub)) throw new Error('Complete the pending MLS transition first');
        await this.finishMlsTransition(this.pendingMlsTransition);
        continue;
      }
      if (this.mlsGroup) {
        const current = this.currentMlsSessionInfo();
        if (target.groupIdHex !== current.groupIdHex || target.epoch <= current.epoch) {
          this.seenMlsPub.add(this.pubKey(pub));
          continue;
        }
      }
      const welcome = (await this.provider.consumeBlob(pub.blob_name)).data;
      await this.joinMlsFromWelcomeLocked(welcome, pub.session_id, this.pubKey(pub));
      this.seenMlsPub.add(this.pubKey(pub));
    }
  }

  private async onMlsCommitRefs(pubs: MlsRefPub[]): Promise<void> {
    for (const pub of this.uniqueOrdered(pubs)) {
      if (await this.processTerminalReference(pub)) {
        this.seenMlsPub.add(this.pubKey(pub));
        continue;
      }
      const target = this.referenceSession(pub);
      if (!target) { this.seenMlsPub.add(this.pubKey(pub)); continue; }
      if (this.pendingMlsTransition) {
        if (this.pendingMlsTransition.source !== this.pubKey(pub)) throw new Error('Complete the pending MLS transition first');
        await this.finishMlsTransition(this.pendingMlsTransition);
        continue;
      }
      if (!this.mlsGroup) {
        if (!this.pendingCommitRefs.some((pending) => this.pubKey(pending) === this.pubKey(pub))) this.pendingCommitRefs.push(pub);
        continue;
      }
      const current = this.currentMlsSessionInfo();
      if (target.groupIdHex !== current.groupIdHex) {
        console.warn('Ignoring MLS commit for different group instance', pub);
        this.seenMlsPub.add(this.pubKey(pub));
        continue;
      }
      if (target.epoch <= current.epoch) {
        this.seenMlsPub.add(this.pubKey(pub));
        continue;
      }
      if (target.epoch > current.epoch + 1n) {
        if (!this.pendingCommitRefs.some((pending) => this.pubKey(pending) === this.pubKey(pub))) this.pendingCommitRefs.push(pub);
        continue;
      }
      const commit = (await this.provider.consumeBlob(pub.blob_name)).data;
      await this.applyMlsCommitLocked(commit, pub.session_id, this.pubKey(pub), pub.invitee);
      this.seenMlsPub.add(this.pubKey(pub));
      this.removeOwnerDeviceRecordFromInvitee(pub.invitee);
      await this.drainPendingCommitRefs();
    }
    await this.drainPendingCommitRefs();
    if (this.pendingCommitRefs.length) throw new Error(this.mlsGroup ? 'MLS commit is waiting for an earlier epoch' : 'MLS commit is waiting for a Welcome');
  }

  private async publishKeyPackageRef(sessionId = MLS_PREJOIN_SESSION_ID): Promise<void> {
    const kp = await this.getOrCreatePendingKeyPackage();
    const identity = this.currentMlsIdentity();
    const inviteeKey = utils.escapeUrlName(identity);
    const blob = await this.provider.publishBlob(`mls-kp-${inviteeKey}`, kp);
    await this.provider.svs.pub_mls_kp_ref(identity, blob, sessionId);
  }

  public async requestMlsJoin(): Promise<void> {
    return this.withMembershipChange(() => this.requestMlsJoinLocked());
  }

  private async requestMlsJoinLocked(): Promise<void> {
    await this.requireNoPendingRemoval();
    if (this.wsmeta.owner && this.isMasterDevice()) {
      throw new Error('Master owner device does not request MLS join via key package');
    }

    try {
      const previousDeviceId = !this.wsmeta.owner
        ? this.wsmeta.mlsRecoveryPreviousDeviceId?.trim()
        : undefined;
      const requestSessionId = previousDeviceId
        ? `${MLS_DEVICE_RECOVERY_SESSION_PREFIX}${previousDeviceId}`
        : MLS_PREJOIN_SESSION_ID;
      await this.publishKeyPackageRef(requestSessionId);
      this.wsmeta.mlsJoinRequested = true;
      this.wsmeta.mlsJoinRequestedAt = Date.now();
      this.wsmeta.mlsJoinAttempts = (this.wsmeta.mlsJoinAttempts ?? 0) + 1;
      this.wsmeta.ownerRecoveryHelper = undefined;
      this.wsmeta.ownerRecoveryRequestedAt = undefined;
    } catch (e) {
      this.wsmeta.mlsJoinRequested = false;
      this.wsmeta.mlsJoinRequestedAt = undefined;
      await _o.stats.put(this.wsmeta.name, this.wsmeta);
      throw e;
    }

    await _o.stats.put(this.wsmeta.name, this.wsmeta);
  }

  public async requestOwnerRecoveryMlsJoin(helperAccountId: string): Promise<void> {
    return this.withMembershipChange(() => this.requestOwnerRecoveryMlsJoinLocked(helperAccountId));
  }

  private async requestOwnerRecoveryMlsJoinLocked(helperAccountId: string): Promise<void> {
    await this.requireNoPendingRemoval();
    if (!this.wsmeta.owner) {
      throw new Error('Only owner devices can request owner recovery');
    }
    if (this.isMasterDevice()) {
      throw new Error('Master owner device does not need owner recovery');
    }
    if (this.mlsGroup) {
      throw new Error('This owner device is already in MLS; make it master instead');
    }

    const helper = utils.normalizePath(helperAccountId.trim());
    if (
      !helper ||
      helper === '/' ||
      helper === this.currentMlsIdentity() ||
      helper === utils.normalizePath(this.api.name) ||
      helper === this.workspaceOwnerAccountId()
    ) {
      throw new Error('Choose another online workspace device as recovery helper');
    }

    try {
      await this.publishKeyPackageRef(`${MLS_OWNER_RECOVERY_SESSION_PREFIX}${helper}`);
      this.wsmeta.mlsJoinRequested = true;
      this.wsmeta.mlsJoinRequestedAt = Date.now();
      this.wsmeta.mlsJoinAttempts = (this.wsmeta.mlsJoinAttempts ?? 0) + 1;
      this.wsmeta.ownerRecoveryHelper = helper;
      this.wsmeta.ownerRecoveryRequestedAt = Date.now();
    } catch (e) {
      this.wsmeta.mlsJoinRequested = false;
      this.wsmeta.mlsJoinRequestedAt = undefined;
      this.wsmeta.ownerRecoveryHelper = undefined;
      this.wsmeta.ownerRecoveryRequestedAt = undefined;
      await _o.stats.put(this.wsmeta.name, this.wsmeta);
      throw e;
    }

    await _o.stats.put(this.wsmeta.name, this.wsmeta);
  }

  private async mergeMemberKeyPackage(
    kp: Uint8Array,
    expectedIdentity?: string,
  ): Promise<{ inviteeIdentity: string; commit: Uint8Array; welcome: Uint8Array; sessionId: string }> {
    if (!this.wsmeta.owner) {
      throw new Error('Only workspace owner can add members');
    }
    this.assertOwnerCanMergeMls('add members');
    if (!(kp instanceof Uint8Array) || kp.length === 0) {
      throw new InvalidMlsReference('Invalid key package');
    }

    const inviteeIdentity = await this.keyPackageIdentity(kp);
    if (expectedIdentity && inviteeIdentity !== expectedIdentity) {
      throw new InvalidMlsReference(`MLS key package identity mismatch: expected ${expectedIdentity}, got ${inviteeIdentity}`);
    }
    let identity: ReturnType<typeof parseMlsIdentity>;
    try { identity = parseMlsIdentity(inviteeIdentity); }
    catch (error) { throw new InvalidMlsReference(`Invalid MLS identity: ${String(error)}`); }
    if (!this.inviteeProfiles.has(identity.accountId)) {
      throw new InvalidMlsReference(`Invitee ${identity.accountId} is not authorized`);
    }

    const group = await this.getMlsGroup();
    const { commit, welcome } = group.addMembers([kp]);

    // Owner finalizes own pending commit.
    group.mergePendingCommit();

    const sessionId = this.currentMlsSessionId();

    return {
      inviteeIdentity,
      commit,
      welcome,
      sessionId,
    };
  }

  private async removeReplacedMemberDevice(
    replacementIdentity: string,
    previousDeviceId: string,
    publisher: string,
  ): Promise<string | null> {
    const replacement = parseMlsIdentity(replacementIdentity);
    if (
      replacement.accountId === this.workspaceOwnerAccountId() ||
      replacement.deviceId === previousDeviceId ||
      utils.normalizePath(publisher) !== utils.normalizePath(replacement.accountId)
    ) {
      return null;
    }

    const previousIdentity = encodeMlsIdentity(replacement.accountId, previousDeviceId);
    const group = await this.getMlsGroup();
    const indexes = group.memberIndexesByIdentity(new TextEncoder().encode(previousIdentity));
    if (!indexes.length) return null;
    if (indexes.includes(group.myIndex())) {
      throw new Error('Refusing member recovery request that would remove the master device');
    }

    const { commit } = group.removeMembers(indexes);
    group.mergePendingCommit();

    const sessionId = this.currentMlsSessionId();
    await this.rotateWorkspaceMlsKey(sessionId);

    const blob = await this.provider.publishBlob(
      `mls-commit-replace-${utils.escapeUrlName(previousIdentity)}`,
      commit,
    );
    await this.provider.svs.pub_mls_commit_ref(previousIdentity, blob, sessionId);
    return sessionId;
  }

  private async mergeOwnerRecoveryKeyPackage(
    kp: Uint8Array,
    expectedIdentity?: string,
  ): Promise<{ inviteeIdentity: string; commit: Uint8Array; welcome: Uint8Array; sessionId: string }> {
    if (!(kp instanceof Uint8Array) || kp.length === 0) {
      throw new InvalidMlsReference('Invalid key package');
    }

    const inviteeIdentity = await this.keyPackageIdentity(kp);
    if (expectedIdentity && inviteeIdentity !== expectedIdentity) {
      throw new InvalidMlsReference(`MLS key package identity mismatch: expected ${expectedIdentity}, got ${inviteeIdentity}`);
    }

    let identity: ReturnType<typeof parseMlsIdentity>;
    try { identity = parseMlsIdentity(inviteeIdentity); }
    catch (error) { throw new InvalidMlsReference(`Invalid MLS identity: ${String(error)}`); }
    if (identity.accountId !== this.workspaceOwnerAccountId()) {
      throw new InvalidMlsReference(`Owner recovery KP is for ${identity.accountId}, not workspace owner ${this.workspaceOwnerAccountId()}`);
    }

    const group = this.checkMlsInitialized();
    const { commit, welcome } = group.addMembers([kp]);
    group.mergePendingCommit();

    const sessionId = this.currentMlsSessionId();

    return {
      inviteeIdentity,
      commit,
      welcome,
      sessionId,
    };
  }

  public removeMember(name: string): Promise<MemberRemovalResult> {
    return this.withMembershipChange(() => this.removeMemberLocked(name));
  }

  private async removeMemberLocked(name: string): Promise<MemberRemovalResult> {
    if (!this.wsmeta.owner) throw new Error('Only workspace owner can remove members');
    this.assertOwnerCanMergeMls('remove members');
    if (!name || name === this.api.name) throw new Error('Cannot remove the owner in the member-removal flow');

    const result = newRemovalResult();
    if (this.pendingAdmissionPersistence.size) {
      result.error = 'Complete the pending admission persistence before removing a member.';
      return result;
    }
    if (this.pendingMlsTransition || await this.loadMlsTransition()) {
      result.error = 'Complete the pending MLS transition before removing a member.';
      return result;
    }
    if (this.pendingMlsTerminalAction || await this.loadTerminalAction()) {
      result.error = 'Complete the pending terminal MLS action before removing a member.';
      return result;
    }
    let release: () => void;
    try { release = await ndn.api.begin_member_removal(); }
    catch (error) { result.missingOwnerKey = true; result.error = String(error); return result; }
    try {
      let certificates: string[];
      try {
        certificates = await ndn.api.list_workspace_certs(name);
        this.pendingRemoval = await this.loadPendingRemoval();
      } catch (error) {
        result.enumerationFailed = true; result.error = String(error); return result;
      }
      if (this.pendingRemoval && this.pendingRemoval.member !== name) {
        result.error = `Complete the pending removal of ${this.pendingRemoval.member} first.`;
        return result;
      }
      result.eligible = certificates.length;
      const wasAuthorized = this.inviteeProfiles.has(name) || !!this.removedMembers.get(name);
      const group = this.mlsGroup;
      const indexes = group?.memberIndexesByIdentityPrefix(new TextEncoder().encode(accountIdentityPrefix(name))) ?? [];
      if (!wasAuthorized && !indexes.length && !certificates.length) throw new Error(`Member ${name} not found`);
      if (group && indexes.includes(group.myIndex())) throw new Error('Refusing to remove self in this flow');

      if (!this.pendingRemoval) {
        const pending: PendingMemberRemoval = { member: name };
        let before: Uint8Array | undefined;
        if (group && indexes.length) {
          before = this.mlsClient!.exportStorageSnapshot();
          const { commit } = group.removeMembers(indexes);
          pending.commit = utils.toHex(commit);
          pending.groupId = utils.toHex(group.groupIdBytes());
          pending.snapshot = utils.toHex(this.mlsClient!.exportStorageSnapshot());
          pending.merged = false;
        }
        try { await this.savePendingRemoval(pending); }
        catch (error) {
          if (before && group) {
            const groupId = group.groupIdBytes();
            this.mlsClient!.importStorageSnapshot(before);
            group.free();
            this.mlsGroup = this.mlsClient!.loadGroup(groupId);
          }
          throw error;
        }
      }
      const pending = this.pendingRemoval!;
      let sessionId: string | undefined;
      if (pending.commit) {
        try {
          await this.restorePendingRemovalGroup(pending);
          result.mlsCommitted = true;
          sessionId = this.currentMlsSessionId();
          await this.rotateWorkspaceMlsKey(sessionId);
          const blob = await this.provider.publishBlob(`mls-commit-rm-${utils.escapeUrlName(name)}`, utils.fromHex(pending.commit));
          await this.provider.svs.pub_mls_commit_ref(name, blob, sessionId);
        } catch (error) {
          result.mlsCommitted = pending.merged === true;
          result.error = `MLS removal: ${String(error)}`;
        }
      }
      this.doc.transact(() => {
        this.inviteeProfiles.delete(name);
        this.removedMembers.set(name, true);
      });
      try {
        await this.provider.persistDoc('invite');
        result.membershipRemoved = true;
        await this.provider.flushDoc('invite');
      } catch (error) {
        result.error = [result.error, `Membership persistence or publication: ${String(error)}`].filter(Boolean).join(' ');
      }
      await revokeMemberCertificates(certificates, (certificate) => ndn.api.revoke_cert(certificate, 9, 0), result);
      if (sessionId) {
        try { await this.notifyOwnerSessionAdvanced(sessionId); }
        catch (error) {
          result.error = [result.error, `Workspace state propagation: ${String(error)}`].filter(Boolean).join(' ');
        }
      }
      if (!result.error && !result.failed && result.membershipRemoved) {
        await this.provider.statePut(MEMBER_REMOVAL_RETRY_KEY, new Uint8Array());
        this.pendingRemoval = undefined;
        this.lastRemovalRetryError = '';
      }
      return result;
    } catch (error) {
      result.error = [result.error, String(error)].filter(Boolean).join(' ');
      return result;
    } finally {
      release();
    }
  }

  private async loadPendingRemoval(): Promise<PendingMemberRemoval | undefined> {
    const wire = await this.provider.stateGet(MEMBER_REMOVAL_RETRY_KEY);
    if (!wire?.byteLength) return undefined;
    const pending = JSON.parse(new TextDecoder().decode(wire)) as PendingMemberRemoval;
    if (!pending || typeof pending.member !== 'string' || !pending.member.startsWith('/ndn/')) {
      throw new Error('Invalid persisted member-removal retry');
    }
    if (pending.commit && (
      !pending.snapshot || !pending.groupId || typeof pending.merged !== 'boolean' ||
      ![pending.commit, pending.snapshot, pending.groupId].every((value) => typeof value === 'string' && /^(?:[0-9a-f]{2})+$/.test(value))
    )) throw new Error('Invalid persisted MLS removal retry');
    return pending;
  }

  private async savePendingRemoval(pending: PendingMemberRemoval): Promise<void> {
    await this.provider.statePut(MEMBER_REMOVAL_RETRY_KEY, new TextEncoder().encode(JSON.stringify(pending)));
    this.pendingRemoval = pending;
  }

  private async restorePendingRemovalGroup(pending: PendingMemberRemoval): Promise<void> {
    if (!pending.commit) return;
    const client = await this.getMlsClient();
    client.importStorageSnapshot(utils.fromHex(pending.snapshot!));
    this.mlsGroup?.free();
    this.mlsGroup = client.loadGroup(utils.fromHex(pending.groupId!));
    if (!pending.merged) {
      this.mlsGroup.mergePendingCommit();
      pending.merged = true;
      pending.snapshot = utils.toHex(client.exportStorageSnapshot());
      await this.savePendingRemoval(pending);
    }
    await this.persistMlsState();
  }

  private async requireNoPendingRemoval(allowMlsTransition = false, allowTerminalAction = false): Promise<void> {
    if (this.pendingAdmissionPersistence.size) throw new Error('Complete the pending admission persistence before changing membership or owner control.');
    if (this.pendingRemoval || await this.loadPendingRemoval()) {
      throw new Error('Complete the pending member removal before changing MLS membership or owner control.');
    }
    if (!allowMlsTransition && (this.pendingMlsTransition || await this.loadMlsTransition())) {
      throw new Error('Complete the pending MLS transition before changing membership or owner control.');
    }
    if (!allowTerminalAction && (this.pendingMlsTerminalAction || await this.loadTerminalAction())) {
      throw new Error('Complete the pending terminal MLS action before changing membership or owner control.');
    }
  }

  private async retryAdmissionPersistence(): Promise<void> {
    const members = [...this.pendingAdmissionPersistence];
    if (!members.length) return;
    await this.provider.persistDoc('invite');
    for (const member of members) {
      this.pendingAdmissionPersistence.delete(member);
      this.pendingAdmissions.delete(member);
    }
    this.lastAdmissionRetryError = '';
    await this.provider.flushDoc('invite');
    if (this.releaseSecurityCallbacks) await ndn.api.reconcile_workspace_certs();
  }

  private async admitProfile<T>(invitee: IProfile, invite: () => Promise<T>): Promise<T> {
    return this.withMembershipChange(async () => {
      if (!this.wsmeta.owner) throw new Error('Only owner can invite');
      await this.requireNoPendingRemoval();
      await this.bootstrapOwnerMls();
      if (this.inviteeProfiles.has(invitee.name)) throw new Error(`Invitation for ${invitee.name} already exists`);
      this.pendingAdmissions.add(invitee.name);
      let invitationIssued = false;
      try {
        const result = await invite();
        invitationIssued = true;
        this.doc.transact(() => {
          this.removedMembers.delete(invitee.name);
          this.inviteeProfiles.set(invitee.name, invitee);
        });
        this.pendingAdmissionPersistence.add(invitee.name);
        await this.provider.persistDoc('invite');
        this.pendingAdmissionPersistence.delete(invitee.name);
        this.pendingAdmissions.delete(invitee.name);
        await this.provider.flushDoc('invite');
        return result;
      }
      catch (error) {
        if (!invitationIssued) throw error;
        if (this.pendingAdmissionPersistence.has(invitee.name)) {
          throw new Error(`Invitation issued for ${invitee.name}; admission remains blocked while membership persistence is retried. ${String(error)}`);
        }
        throw new Error(`Invitation issued and admission saved locally for ${invitee.name}; membership publication remains queued. ${String(error)}`);
      } finally {
        if (!this.pendingAdmissionPersistence.has(invitee.name)) this.pendingAdmissions.delete(invitee.name);
        if (this.releaseSecurityCallbacks && !this.pendingAdmissions.has(invitee.name)) {
          void ndn.api.reconcile_workspace_certs().catch((error) => GlobalBus.emit('wksp-error', error));
        }
      }
    });
  }

  public async removeOwnerDevice(deviceId: string): Promise<void> {
    return this.withMembershipChange(() => this.removeOwnerDeviceLocked(deviceId));
  }

  private async removeOwnerDeviceLocked(deviceId: string): Promise<void> {
    await this.requireNoPendingRemoval();
    if (!this.wsmeta.owner) {
      throw new Error('Only workspace owner devices can remove owner devices');
    }
    if (!this.isMasterDevice()) {
      throw new Error('Only the master owner device can remove owner devices');
    }

    const targetDeviceId = deviceId.trim();
    if (!targetDeviceId) {
      throw new Error('Missing target owner device ID');
    }
    if (targetDeviceId === this.wsmeta.deviceId) {
      throw new Error('Refusing to remove the current owner device');
    }
    if (this.sharedMasterDeviceId() === targetDeviceId) {
      throw new Error('Transfer master control before removing this owner device');
    }

    const target = this.ownerDevices.get(targetDeviceId);
    if (!target) {
      throw new Error(`Owner device ${targetDeviceId} is not registered`);
    }

    const group = this.checkMlsInitialized();
    const identity = encodeMlsIdentity(target.ownerId || this.workspaceOwnerAccountId(), targetDeviceId);
    const indexes = group.memberIndexesByIdentity(new TextEncoder().encode(identity));

    if (!indexes.length) {
      this.ownerDevices.delete(targetDeviceId);
      return;
    }
    if (indexes.includes(group.myIndex())) {
      throw new Error('Refusing to remove self in this flow');
    }

    const { commit } = group.removeMembers(indexes);
    group.mergePendingCommit();

    const sessionId = this.currentMlsSessionId();
    await this.rotateWorkspaceMlsKey(sessionId);
    this.ownerDevices.delete(targetDeviceId);

    const blob = await this.provider.publishBlob(
      `mls-commit-rm-owner-device-${utils.escapeUrlName(identity)}`,
      commit,
    );
    await this.provider.svs.pub_mls_commit_ref(identity, blob, sessionId);
    await this.notifyOwnerSessionAdvanced(sessionId);
  }

  public async resetGroupMlsState(): Promise<void> {
    return this.withMembershipChange(() => this.resetGroupMlsStateLocked());
  }

  private async resetGroupMlsStateLocked(): Promise<void> {
    await this.requireNoPendingRemoval();
    if (!this.wsmeta.owner) {
      throw new Error('Only workspace owner can reset MLS state for the group');
    }
    this.assertOwnerCanMergeMls('reset MLS state for the group');

    await this.resetLocalMlsState('owner-triggered group reset');

    const resetBlob = await this.provider.publishBlob(
      `mls-reset-${Date.now()}`,
      new TextEncoder().encode('reset'),
    );
    await this.provider.svs.pub_mls_commit_ref(MLS_RESET_SENTINEL, resetBlob, MLS_PREJOIN_SESSION_ID);
    await this.bootstrapOwnerMls();
    await this.notifyOwnerSessionAdvanced(this.currentMlsSessionId());
  }


  public async bootstrapOwnerMls(): Promise<void> {
    if (!this.wsmeta.owner) return;
    if (this.mlsGroup) return;
    this.assertOwnerCanMergeMls('bootstrap MLS state');

    // If already bootstrapped but no in-memory group, restore is required.
    if (this.wsmeta.mlsOwnerBootstrapped) {
      throw new Error('Owner MLS state not restored; cannot re-bootstrap implicitly');
    }

    if (!this.mlsInitPromise) {
      this.mlsInitPromise = (async () => {
        const client = await this.getMlsClient();
        this.mlsGroup = client.createGroup();
        const sessionId = this.currentMlsSessionId();
        await this.rotateWorkspaceMlsKey(sessionId);

        this.wsmeta.mlsOwnerBootstrapped = true;
        await _o.stats.put(this.wsmeta.name, this.wsmeta);
        this.reconcileOwnerDeviceRegistryFromMls();
      })();
    }

    try {
      await this.mlsInitPromise;
    } finally {
      this.mlsInitPromise = null;
    }
  }

  /**
   * Try to invite a profile to the workspace
   *
   * @param invitee Profile of the invitee
   */
  public async tryInvite(invitee: IProfile): Promise<void> {
    return this.admitProfile(invitee, () => this.invite(invitee.name));
  }

  public async tryFastInvite(invitee: IProfile, router: Router): Promise<string> {
    return this.admitProfile(invitee, async () => {
      const invitation = await this.api.make_fast_join_invitation(invitee.name);
      return this.getFastJoinLink(router, invitation);
    });
  }

  public async tryInviteWithFastJoin(invitee: IProfile, router: Router): Promise<string> {
    return this.admitProfile(invitee, async () => {
      await this.invite(invitee.name);
      const invitation = await this.api.make_fast_join_invitation(invitee.name);
      return this.getFastJoinLink(router, invitation);
    });
  }

  /**
   * Regenerate the fast-join link for an existing invitee (pending or
   * already-joined member). The owner can use this to resend a lost link
   * or rotate a member's ephemeral cert. The old cert is cleaned up by
   * the Go side via forgetFastJoinCertForGroup.
   */
  public async resendFastInvite(inviteeName: string, router: Router): Promise<string> {
    return this.withMembershipChange(async () => {
      if (!this.wsmeta.owner) throw new Error('Only owner can resend');
      await this.requireNoPendingRemoval();
      if (!this.inviteeProfiles.has(inviteeName) || this.removedMembers.get(inviteeName) || this.pendingAdmissions.has(inviteeName)) {
        throw new Error('Only an authorized invitee can receive a replacement invitation');
      }
      await this.bootstrapOwnerMls();
      const invitation = await this.api.make_fast_join_invitation(inviteeName);
      return this.getFastJoinLink(router, invitation);
    });
  }

  /**
   * Generate and publish an invitation for a name
   *
   * @param name NDN name to invite
   */
  public async invite(name: string): Promise<void> {
    // Sign and publish the invitation, surfacing backend errors to the UI
    try {
      await this.api.sign_and_pub_invitation(name);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to publish invitation: ${reason}`);
    }
  }

  /**
   * Get the join link for the workspace
   * @param router Vue router instance
   */
  public async getJoinLink(router: Router) {
    return this.buildJoinHref(router, {
      query: {
        label: this.wsmeta.label,
        psk: this.wsmeta.psk,
      },
    });
  }

  public getFastJoinLink(router: Router, invitation: FastJoinInvitation) {
    const fastJoin = serializeFastJoinBundle({
      v: 5,
      label: this.wsmeta.label,
      wksp: this.wsmeta.name,
      psk: this.wsmeta.psk,
      inviteeIdentity: invitation.invitee_identity,
      ownerCert: invitation.owner_cert,
      ephemeralSecret: invitation.ephemeral_secret,
      ephemeralCert: invitation.ephemeral_cert,
    });
    return this.buildJoinHref(router, {
      hash: `#fj=${fastJoin}`,
    });
  }

  private buildJoinHref(
    router: Router,
    opts: { query?: Record<string, string>; hash?: string },
  ): string {
    const space = utils.escapeUrlName(this.wsmeta.name);
    const inviteHref = router.resolve({
      name: 'join',
      params: { space },
      ...(opts.query ? { query: opts.query } : {}),
      ...(opts.hash ? { hash: opts.hash } : {}),
    }).href;
    return `${window.location.origin}${inviteHref}`;
  }

  /**
   * Get the invitation list
   *
   * @returns Array of invitations
   */
  public getInviteArray(): IProfile[] {
    return [...this.inviteeProfiles.values()];
  }
}
