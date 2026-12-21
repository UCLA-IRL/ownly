import { describe, expect, it, vi } from 'vitest';

import { GlobalBus } from './event-bus';
import { ReasonCode, reasonLabel, registerOnCertRevoked, revocationRecord, revocationStatusLabel, type RevocationPayload } from './revocation';

const workspace = '/ndn/alice/research';
const payload: RevocationPayload = {
  reason: 9, invalidity_time: 42, cert_hash: 'abcd',
  cert_name: `${workspace}/ndn/bob/KEY/key/anchor/v=1`, status: 'effective',
};

describe('revocation view', () => {
  it('maps the persistent store response without maintaining another cache', () => {
    expect(revocationRecord(payload)).toEqual({
      reason: 9, invalidityTime: 42, certHash: 'abcd', certName: payload.cert_name, status: 'effective',
    });
    expect(revocationRecord({ ...payload, status: 'unobserved-certificate' }).status).toBe('unobserved-certificate');
  });

  it('invalidates only the current workspace and unregisters the listener', () => {
    const handler = vi.fn();
    let current: string | undefined = workspace;
    const unregister = registerOnCertRevoked(() => current, handler);
    GlobalBus.emit('cert-revoked', payload);
    expect(handler).toHaveBeenCalledTimes(1);
    GlobalBus.emit('cert-revoked', { ...payload, cert_name: payload.cert_name.replace('research/', 'research2/') });
    expect(handler).toHaveBeenCalledTimes(1);
    current = undefined;
    GlobalBus.emit('cert-revoked', payload);
    expect(handler).toHaveBeenCalledTimes(1);
    current = workspace;
    unregister();
    GlobalBus.emit('cert-revoked', payload);
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it('keeps independent subscribers without emitting recursively', () => {
    const one = vi.fn();
    const two = vi.fn();
    const releaseOne = registerOnCertRevoked(() => workspace, one);
    const releaseTwo = registerOnCertRevoked(() => workspace, two);
    GlobalBus.emit('cert-revoked', payload);
    expect(one).toHaveBeenCalledTimes(1);
    expect(two).toHaveBeenCalledTimes(1);
    releaseOne(); releaseTwo();
  });

  it('labels every supported reason and unknown values', () => {
    expect(reasonLabel(ReasonCode.Unspecified)).toBe('unspecified');
    expect(reasonLabel(ReasonCode.KeyCompromise)).toBe('key compromise');
    expect(reasonLabel(ReasonCode.CessationOfOperation)).toBe('cessation of operation');
    expect(reasonLabel(ReasonCode.PrivilegeWithdrawn)).toBe('revoked by owner');
    expect(reasonLabel(99)).toBe('reason 99');
  });

  it('distinguishes stored records from effective revocations', () => {
    expect(revocationStatusLabel('effective')).toBe('Revoked');
    expect(revocationStatusLabel('exempt-by-not-before')).toBe('Certificate predates NotBefore');
    expect(revocationStatusLabel('unobserved-certificate')).toBe('Stored; certificate not yet observed');
  });
});
