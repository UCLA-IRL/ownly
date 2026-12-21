import { GlobalBus } from '@/services/event-bus';
import type { RevocationStatus } from './ndn';

export const ReasonCode = {
  Unspecified: 0,
  KeyCompromise: 1,
  CessationOfOperation: 5,
  PrivilegeWithdrawn: 9,
} as const;

export type ReasonCodeValue = (typeof ReasonCode)[keyof typeof ReasonCode];

export interface RevocationRecord {
  reason: number;
  /** ndnd NotBefore in Unix milliseconds; zero means absent. */
  invalidityTime: number;
  certHash: string;
  certName: string;
  status: RevocationStatus;
}

export type RevocationPayload = {
  reason: number;
  invalidity_time: number;
  cert_hash: string;
  cert_name: string;
  status: RevocationStatus;
};

export function revocationRecord(payload: RevocationPayload): RevocationRecord {
  return {
    reason: payload.reason, invalidityTime: payload.invalidity_time,
    certHash: payload.cert_hash, certName: payload.cert_name, status: payload.status,
  };
}

/** Events invalidate the UI view; persistent ndnd storage remains authoritative. */
export function registerOnCertRevoked(workspace: () => string | undefined, handler: () => void): () => void {
  const listener = (payload: RevocationPayload) => {
    const current = workspace();
    if (current && payload.cert_name.startsWith(`${current}/`)) handler();
  };
  GlobalBus.on('cert-revoked', listener);
  return () => GlobalBus.off('cert-revoked', listener);
}

export function reasonLabel(reason: number): string {
  switch (reason) {
    case ReasonCode.Unspecified: return 'unspecified';
    case ReasonCode.KeyCompromise: return 'key compromise';
    case ReasonCode.CessationOfOperation: return 'cessation of operation';
    case ReasonCode.PrivilegeWithdrawn: return 'revoked by owner';
    default: return `reason ${reason}`;
  }
}

export function revocationStatusLabel(status: RevocationStatus): string {
  switch (status) {
    case 'effective': return 'Revoked';
    case 'exempt-by-not-before': return 'Certificate predates NotBefore';
    case 'unobserved-certificate': return 'Stored; certificate not yet observed';
  }
}
