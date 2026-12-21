import { describe, expect, it, vi } from 'vitest';

import { bootJoinMember, newRemovalResult, removalComplete, removalSummary, revokeMemberCertificates } from './member-revocation';

describe('member revocation results', () => {
  it('revokes every listed certificate and reports installation separately from publication', async () => {
    const result = newRemovalResult();
    result.membershipRemoved = true;
    const revoke = vi.fn()
      .mockResolvedValueOnce({ installed: true, effective: true, published: true, pending: false })
      .mockResolvedValueOnce({ installed: true, effective: true, published: false, pending: true })
      .mockRejectedValueOnce(new Error('store unavailable'));
    await revokeMemberCertificates(['key-a-v1', 'key-a-v2', 'key-b-v1'], revoke, result);
    expect(revoke.mock.calls.map(([certificate]) => certificate)).toEqual(['key-a-v1', 'key-a-v2', 'key-b-v1']);
    expect(result).toMatchObject({ eligible: 3, installed: 2, published: 1, pending: 1, failed: 1 });
    expect(result.failures[0]).toMatchObject({ certificate: 'key-b-v1', error: 'Error: store unavailable' });
    expect(removalComplete(result)).toBe(false);
    expect(removalSummary(result)).toContain('2/3 records installed');
  });

  it('does not count an ineffective immutable record as successful removal', async () => {
    const result = newRemovalResult();
    result.membershipRemoved = true;
    await revokeMemberCertificates(['old-cert'], async () => ({
      record_name: 'record', installed: true, effective: false, published: false, pending: false,
    }), result);
    expect(result.failed).toBe(1);
    expect(result.installed).toBe(0);
    expect(removalComplete(result)).toBe(false);
  });

  it('does not report empty enumeration as complete certificate revocation', async () => {
    const result = newRemovalResult();
    result.membershipRemoved = true;
    await revokeMemberCertificates([], vi.fn(), result);
    expect(removalComplete(result)).toBe(false);
    expect(removalSummary(result)).toContain('no retained workspace certificates');
  });

  it('distinguishes preflight failures from committed partial removal', () => {
    const result = newRemovalResult();
    expect(removalSummary({ ...result, missingOwnerKey: true })).toContain('credentials');
    expect(removalSummary({ ...result, enumerationFailed: true })).toContain('enumeration failed');
    expect(removalSummary(result)).toBe('Membership removal did not complete.');
    expect(removalSummary({ ...result, error: 'failed before commit' })).toBe('failed before commit');
    const partial = { ...result, membershipRemoved: true, mlsCommitted: true, eligible: 1, installed: 1, error: 'commit propagation failed' };
    expect(removalSummary(partial)).toContain('commit propagation failed');
    expect(removalComplete(partial)).toBe(false);
    expect(removalComplete({ ...partial, error: undefined, published: 1 })).toBe(true);
  });
});

describe('boot join membership identity', () => {
  it('extracts the full member identity from a workspace-scoped key', () => {
    expect(bootJoinMember('/ndn/alice/research', '/ndn/alice/research/ndn/bob/KEY/key')).toBe('/ndn/bob');
    expect(bootJoinMember('/ndn/alice/research', '/ndn/alice/research/ndn/ucla/bob/KEY/key')).toBe('/ndn/ucla/bob');
  });

  it.each([
    '/ndn/alice/research2/ndn/bob/KEY/key',
    '/ndn/alice/research/32=owner/KEY/key',
    '/ndn/alice/research/bob/KEY/key',
    '/ndn/alice/research/ndn/bob/KEY/',
    '/ndn/alice/research/ndn/KEY/bob/KEY/key',
    '/ndn/alice/research/ndn/bob/KEY/key/extra',
  ])('rejects a malformed or unrelated key: %s', (key) => {
    expect(bootJoinMember('/ndn/alice/research', key)).toBeUndefined();
  });
});
