import { describe, expect, it, vi } from 'vitest';

import { SvsProvider } from './svs-provider';

describe('invitation retry shutdown', () => {
  it('clears a retry interval installed while destruction awaits startup', async () => {
    vi.useFakeTimers();
    let finishStart!: () => void;
    const startPromise = new Promise<void>((resolve) => { finishStart = resolve; });
    const provider = Object.assign(Object.create(SvsProvider.prototype), {
      destroyed: false, started: false, startPromise,
      invitePublishTail: Promise.resolve(), docs: new Map(), bundlers: new Map(), aware: new Map(),
      db: { close: vi.fn() }, svs: {},
    }) as { destroy(): Promise<void>; inviteRetryTimer?: ReturnType<typeof setInterval> };
    try {
      const destruction = provider.destroy();
      provider.inviteRetryTimer = setInterval(() => {}, 2000);
      finishStart();
      await destruction;
      expect(vi.getTimerCount()).toBe(0);
    } finally { vi.clearAllTimers(); vi.useRealTimers(); }
  });

  it('does not enqueue a delayed read after destruction has finished', async () => {
    let finishRead!: (wire: Uint8Array) => void;
    const stateGet = vi.fn(() => new Promise<Uint8Array>((resolve) => { finishRead = resolve; }));
    const statePut = vi.fn();
    const close = vi.fn();
    const publish = vi.fn();
    const provider = Object.assign(Object.create(SvsProvider.prototype), {
      destroyed: false, started: false, startPromise: null,
      invitePublishTail: Promise.resolve(), docs: new Map(), bundlers: new Map(), aware: new Map(),
      db: { stateGet, statePut, close }, svs: { pub_yjs_delta: publish },
    }) as { retryInvitePublication(): Promise<void>; destroy(): Promise<void> };
    const retry = provider.retryInvitePublication();
    await provider.destroy();
    finishRead(new Uint8Array([1]));
    await retry;
    expect(close).toHaveBeenCalledTimes(1);
    expect(publish).not.toHaveBeenCalled();
    expect(statePut).not.toHaveBeenCalled();
  });
});
