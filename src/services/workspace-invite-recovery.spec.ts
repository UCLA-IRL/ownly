import { describe, expect, it, vi } from 'vitest';
import type { Router } from 'vue-router';

import { WorkspaceInviteManager } from './workspace-invite';
import type { MlsRefPub } from './ndn';

type State = {
  seenMlsPub: Set<string>;
  pendingCommitRefs: MlsRefPub[];
  onMlsCommitRefs(pubs: MlsRefPub[]): Promise<void>;
  onMlsWelcomeRefs(pubs: MlsRefPub[]): Promise<void>;
  drainPendingCommitRefs(): Promise<void>;
};

const publication = (sequence: number): MlsRefPub => ({
  publisher: '/32=owner', boot_time: 1, seq_num: sequence,
  invitee: '/ndn/bob/device/member-B', blob_name: `blob-${sequence}`, session_id: '01:1',
});

describe('MLS reference recovery', () => {
  it.each(['__mls_reset__', '/ndn/bob'])('requires owner authority before processing terminal target %s', async (invitee) => {
    const statePut = vi.fn();
    const resetLocalMlsState = vi.fn();
    const revokeLocalWorkspaceAccess = vi.fn();
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      seenMlsPub: new Set(), pendingCommitRefs: [], wsmeta: { owner: false },
      isLocalRemovalTarget: (target: string) => target === '/ndn/bob',
      provider: { stateGet: async () => undefined, statePut },
      resetLocalMlsState, revokeLocalWorkspaceAccess,
      requestMlsJoinLocked: async () => {}, notifyLocalWorkspaceRevoked: vi.fn(),
    }) as State;
    await manager.onMlsCommitRefs([{ ...publication(1), publisher: '/ndn/charlie', invitee }]);
    expect(statePut).not.toHaveBeenCalled();
    expect(resetLocalMlsState).not.toHaveBeenCalled();
    expect(revokeLocalWorkspaceAccess).not.toHaveBeenCalled();
    expect(manager.seenMlsPub.size).toBe(1);
  });

  it.each([
    ['/ndn/charlie', '/ndn/bob', false],
    ['/ndn/charlie', '/ndn/alice', true],
    ['/32=owner', '/ndn/bob', false],
  ])('binds admission identity to authenticated publisher %s', async (publisher, account, recovery) => {
    const consumeBlob = vi.fn();
    const stateGet = vi.fn();
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      workspaceOwnerAccountId: () => '/ndn/alice',
      provider: { consumeBlob, stateGet },
    }) as { processAdmissionRef(pub: MlsRefPub, recovery: boolean): Promise<void> };
    const invitee = `${account}/22222222-2222-4222-8222-222222222222`;
    await expect(manager.processAdmissionRef({ ...publication(1), publisher, invitee }, recovery)).rejects.toThrow('publisher');
    expect(consumeBlob).not.toHaveBeenCalled();
    expect(stateGet).not.toHaveBeenCalled();
  });

  it('processes an earlier MLS epoch even when a future reference sorts first', async () => {
    let epoch = 0n;
    const applied: string[] = [];
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      seenMlsPub: new Set(), pendingCommitRefs: [], mlsGroup: {},
      processTerminalReference: async () => false,
      isLocalRemovalTarget: () => false,
      currentMlsSessionInfo: () => ({ groupIdHex: '01', epoch }),
      provider: { consumeBlob: async () => ({ data: new Uint8Array([1]) }), stateGet: async () => undefined },
      applyMlsCommitLocked: async (_wire: Uint8Array, session: string) => {
        applied.push(session); epoch = BigInt(session.split(':')[1]);
      },
      removeOwnerDeviceRecordFromInvitee: () => {},
    }) as State;
    const future = { ...publication(1), boot_time: 1, session_id: '01:2' };
    const earlier = { ...publication(2), boot_time: 2, session_id: '01:1' };
    await manager.onMlsCommitRefs([future, earlier]);
    expect(applied).toEqual(['01:1', '01:2']);
    expect(manager.pendingCommitRefs).toEqual([]);
  });

  it('does not replace an active MLS group with a Welcome for another group', async () => {
    const consumeBlob = vi.fn();
    const joinMlsFromWelcomeLocked = vi.fn();
    const group = {};
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      seenMlsPub: new Set(), mlsGroup: group,
      currentMlsIdentity: () => publication(1).invitee,
      currentMlsSessionInfo: () => ({ groupIdHex: '02', epoch: 1n }),
      provider: { consumeBlob }, joinMlsFromWelcomeLocked,
    }) as State & { mlsGroup: unknown };
    await manager.onMlsWelcomeRefs([publication(1)]);
    expect(manager.mlsGroup).toBe(group);
    expect(consumeBlob).not.toHaveBeenCalled();
    expect(joinMlsFromWelcomeLocked).not.toHaveBeenCalled();
  });

  it.each(['01:bad', ':1', 'gg:1', '01:', '01:-1', '01:18446744073709551616'])('isolates malformed session %s from later references', async (session_id) => {
    for (const handler of ['onMlsCommitRefs', 'onMlsWelcomeRefs'] as const) {
      const consumeBlob = vi.fn().mockResolvedValue({ data: new Uint8Array([1]) });
      const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
        seenMlsPub: new Set(), pendingCommitRefs: [],
        mlsGroup: handler === 'onMlsCommitRefs' ? {} : undefined,
        currentMlsIdentity: () => publication(1).invitee,
        currentMlsSessionInfo: () => ({ groupIdHex: '01', epoch: 0n }),
        processTerminalReference: async () => false,
        provider: { consumeBlob }, applyMlsCommitLocked: async () => {},
        joinMlsFromWelcomeLocked: async () => {}, removeOwnerDeviceRecordFromInvitee: () => {},
      }) as State;
      await manager[handler]([{ ...publication(1), session_id }, publication(2)]);
      expect(consumeBlob).toHaveBeenCalledTimes(1);
      expect(consumeBlob).toHaveBeenCalledWith('blob-2');
      expect(manager.seenMlsPub.size).toBe(2);
    }
  });

  it('rejects persisted terminal actions without owner authority', async () => {
    const record = { action: 'reset', reference: { ...publication(1), publisher: '/ndn/charlie', invitee: '__mls_reset__' } };
    const manager = Object.create(WorkspaceInviteManager.prototype) as {
      parseTerminalAction(wire: Uint8Array): unknown;
    };
    expect(() => manager.parseTerminalAction(new TextEncoder().encode(JSON.stringify(record)))).toThrow('Invalid persisted terminal MLS action');
  });

  it.each(['missing', 'removed', 'pending-removal'])('does not resend a fast invitation during %s membership', async (state) => {
    const make_fast_join_invitation = vi.fn();
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      membershipTail: Promise.resolve(), destroyed: false, wsmeta: { owner: true },
      pendingAdmissions: new Set(), pendingAdmissionPersistence: new Set(),
      inviteeProfiles: new Map(state === 'missing' ? [] : [['/ndn/bob', {}]]),
      removedMembers: new Map(state === 'removed' ? [['/ndn/bob', true]] : []),
      pendingRemoval: state === 'pending-removal' ? { member: '/ndn/bob' } : undefined,
      provider: { stateGet: async () => undefined }, api: { make_fast_join_invitation },
      bootstrapOwnerMls: async () => {},
    }) as WorkspaceInviteManager;
    await expect(manager.resendFastInvite('/ndn/bob', {} as Router)).rejects.toThrow();
    expect(make_fast_join_invitation).not.toHaveBeenCalled();
  });

  it.each(['boot_time', 'seq_num'])('rejects unsafe %s before source deduplication or receipt recovery', async (field) => {
    const reference = { ...publication(1), [field]: Number.MAX_SAFE_INTEGER + 1 };
    const receipt = {
      reference, keyPackage: '01', invitee: reference.invitee, sessionId: '01:1',
      commit: '01', welcome: '01', recovery: false,
    };
    const consumeBlob = vi.fn();
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      seenMlsPub: new Set(), currentMlsIdentity: () => reference.invitee,
      provider: { consumeBlob, stateGet: async () => new TextEncoder().encode(JSON.stringify(receipt)) },
    }) as State & { loadAdmissionReceipt(source: string): Promise<unknown> };
    await expect(manager.onMlsWelcomeRefs([reference])).rejects.toThrow('Unsafe MLS publication source numbers');
    await expect(manager.loadAdmissionReceipt(`${reference.publisher}|${reference.boot_time}|${reference.seq_num}`)).rejects.toThrow('Invalid persisted MLS admission receipt');
    expect(manager.seenMlsPub.size).toBe(0);
    expect(consumeBlob).not.toHaveBeenCalled();
  });

  it('blocks concurrent user join requests while a durable transition is pending', async () => {
    const publishKeyPackageRef = vi.fn();
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      membershipTail: Promise.resolve(), destroyed: false,
      pendingAdmissionPersistence: new Set(),
      pendingMlsTransition: { source: 'pending' },
      provider: { stateGet: vi.fn().mockResolvedValue(undefined) },
      publishKeyPackageRef,
    }) as WorkspaceInviteManager;
    const results = await Promise.allSettled([
      manager.requestMlsJoin(), manager.requestOwnerRecoveryMlsJoin('/ndn/helper'),
    ]);
    expect(results.map((result) => result.status)).toEqual(['rejected', 'rejected']);
    for (const result of results) {
      if (result.status === 'rejected') expect(String(result.reason)).toContain('pending MLS transition');
    }
    expect(publishKeyPackageRef).not.toHaveBeenCalled();
  });

  it('does not acknowledge a Welcome whose blob fetch failed', async () => {
    const consumeBlob = vi.fn().mockRejectedValueOnce(new Error('unavailable')).mockResolvedValue({ data: new Uint8Array([1]) });
    const joinMlsFromWelcomeLocked = vi.fn().mockResolvedValue(undefined);
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      seenMlsPub: new Set(), currentMlsIdentity: () => publication(1).invitee,
      provider: { consumeBlob }, joinMlsFromWelcomeLocked,
    }) as State;
    await expect(manager.onMlsWelcomeRefs([publication(1)])).rejects.toThrow('unavailable');
    expect(manager.seenMlsPub.size).toBe(0);
    await manager.onMlsWelcomeRefs([publication(1)]);
    expect(consumeBlob).toHaveBeenCalledTimes(2);
    expect(joinMlsFromWelcomeLocked).toHaveBeenCalledTimes(1);
    await manager.onMlsWelcomeRefs([publication(1)]);
    expect(consumeBlob).toHaveBeenCalledTimes(2);
  });

  it('marks each successful publication, not the entire incoming batch', async () => {
    const consumeBlob = vi.fn().mockResolvedValueOnce({ data: new Uint8Array([1]) })
      .mockRejectedValueOnce(new Error('second unavailable')).mockResolvedValue({ data: new Uint8Array([2]) });
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      seenMlsPub: new Set(), currentMlsIdentity: () => publication(1).invitee,
      provider: { consumeBlob }, joinMlsFromWelcomeLocked: vi.fn().mockResolvedValue(undefined),
    }) as State;
    await expect(manager.onMlsWelcomeRefs([publication(1), publication(2)])).rejects.toThrow('second unavailable');
    expect(manager.seenMlsPub.size).toBe(1);
    await manager.onMlsWelcomeRefs([publication(1), publication(2)]);
    expect(consumeBlob).toHaveBeenCalledTimes(3);
    expect(manager.seenMlsPub.size).toBe(2);
  });

  it('retains queued out-of-order commits when their eventual apply fails', async () => {
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      seenMlsPub: new Set(), pendingCommitRefs: [publication(1)], mlsGroup: {},
      isLocalRemovalTarget: () => false,
      currentMlsSessionInfo: () => ({ groupIdHex: '01', epoch: 0n }),
      provider: { consumeBlob: async () => ({ data: new Uint8Array([1]) }), stateGet: async () => undefined },
      applyMlsCommitLocked: async () => { throw new Error('snapshot failed'); },
    }) as State;
    await expect(manager.drainPendingCommitRefs()).rejects.toThrow('snapshot failed');
    expect(manager.pendingCommitRefs).toEqual([publication(1)]);
    expect(manager.seenMlsPub.size).toBe(0);
  });

  it('does not reacquire the membership queue during recovered-master cleanup', async () => {
    const previous = globalThis._o;
    globalThis._o = { ...previous, stats: { ...previous?.stats, put: vi.fn().mockResolvedValue(undefined) } } as typeof globalThis._o;
    const removeOwnerDeviceLocked = vi.fn().mockResolvedValue(undefined);
    const manager = Object.assign(Object.create(WorkspaceInviteManager.prototype), {
      membershipTail: Promise.resolve(), destroyed: false,
      api: { name: '/ndn/alice' },
      wsmeta: { owner: true, deviceId: 'new', mlsRecoveryPreviousDeviceId: 'old' },
      ownerControl: new Map([['masterDeviceId', 'new']]), ownerDevices: new Map([['old', {}], ['new', {}]]),
      mlsGroup: {}, requireNoPendingRemoval: async () => {}, removeOwnerDeviceLocked,
    }) as WorkspaceInviteManager;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const result = await Promise.race([
        manager.transferMasterRole('new').then(() => 'completed'),
        new Promise((resolve) => { timer = setTimeout(() => resolve('deadlocked'), 100); }),
      ]);
      expect(result).toBe('completed');
      expect(removeOwnerDeviceLocked).toHaveBeenCalledWith('old');
    } finally { clearTimeout(timer); globalThis._o = previous; }
  });
});
