import { describe, expect, it, vi } from 'vitest';

import { Workspace } from './workspace';

vi.mock('./workspace-proj', () => ({ WorkspaceProj: {}, WorkspaceProjManager: {} }));

function fixture(owner: boolean, master: boolean) {
  const resetGroupMlsState = vi.fn().mockResolvedValue(undefined);
  const send_mls_rst_req = vi.fn();
  const workspace = Object.assign(Object.create(Workspace.prototype), {
    metadata: { owner },
    invite: { isMasterDevice: () => master, resetGroupMlsState },
    api: { send_mls_rst_req },
  }) as Workspace;
  return { workspace, resetGroupMlsState, send_mls_rst_req };
}

describe('local MLS reset authorization', () => {
  it.each([[false, false], [false, true], [true, false]])(
    'rejects remote reset for owner=%s master=%s without sending a request',
    async (owner, master) => {
      const { workspace, resetGroupMlsState, send_mls_rst_req } = fixture(owner, master);
      await expect(workspace.requestMlsReset()).rejects.toThrow('Remote MLS reset is disabled');
      expect(resetGroupMlsState).not.toHaveBeenCalled();
      expect(send_mls_rst_req).not.toHaveBeenCalled();
    },
  );

  it('awaits an explicit local master-owner reset without using the remote endpoint', async () => {
    const { workspace, resetGroupMlsState, send_mls_rst_req } = fixture(true, true);
    let finish!: () => void;
    resetGroupMlsState.mockImplementation(() => new Promise<void>((resolve) => { finish = resolve; }));
    let completed = false;
    const reset = workspace.requestMlsReset().then(() => { completed = true; });
    await Promise.resolve();
    expect(completed).toBe(false);
    expect(resetGroupMlsState).toHaveBeenCalledTimes(1);
    expect(send_mls_rst_req).not.toHaveBeenCalled();
    finish();
    await reset;
    expect(completed).toBe(true);
  });

  it('propagates a failed local reset without reporting success or sending a request', async () => {
    const { workspace, resetGroupMlsState, send_mls_rst_req } = fixture(true, true);
    resetGroupMlsState.mockRejectedValue(new Error('reset persistence failed'));
    await expect(workspace.requestMlsReset()).rejects.toThrow('reset persistence failed');
    expect(send_mls_rst_req).not.toHaveBeenCalled();
  });
});
