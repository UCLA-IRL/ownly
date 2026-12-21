import type { RevocationPublication } from './ndn';

export type MemberRemovalResult = {
  eligible: number;
  installed: number;
  published: number;
  pending: number;
  failed: number;
  enumerationFailed: boolean;
  missingOwnerKey: boolean;
  membershipRemoved: boolean;
  mlsCommitted: boolean;
  failures: { certificate: string; error: string }[];
  error?: string;
};

export function newRemovalResult(): MemberRemovalResult {
  return {
    eligible: 0, installed: 0, published: 0, pending: 0, failed: 0,
    enumerationFailed: false, missingOwnerKey: false, membershipRemoved: false,
    mlsCommitted: false, failures: [],
  };
}

export async function revokeMemberCertificates(
  certificates: string[],
  revoke: (name: string) => Promise<RevocationPublication>,
  result: MemberRemovalResult,
): Promise<void> {
  result.eligible = certificates.length;
  for (const certificate of certificates) {
    try {
      const publication = await revoke(certificate);
      if (publication.installed && publication.effective) result.installed++;
      if (publication.published) result.published++;
      if (publication.pending) result.pending++;
      if (!publication.installed || !publication.effective) {
        result.failed++;
        result.failures.push({ certificate, error: publication.error ?? 'The stored record does not revoke this certificate.' });
      }
    } catch (error) {
      result.failed++;
      result.failures.push({ certificate, error: String(error) });
    }
  }
}

export function removalComplete(result: MemberRemovalResult): boolean {
  return result.membershipRemoved && result.eligible > 0 && result.installed === result.eligible &&
    result.failed === 0 && result.pending === 0 && !result.error;
}

export function removalSummary(result: MemberRemovalResult): string {
  if (result.missingOwnerKey) return 'Owner signing credentials are unavailable; removal did not start.';
  if (result.enumerationFailed) return 'Certificate enumeration failed; removal did not start.';
  if (!result.membershipRemoved) {
    const failure = result.error ?? 'Membership removal did not complete.';
    return result.mlsCommitted ? `MLS removal has committed; ${failure}` : failure;
  }
  if (result.eligible === 0) return 'Membership was removed, but no retained workspace certificates were available to revoke.';
  const summary = `${result.installed}/${result.eligible} records installed, ${result.published} published, ${result.pending} queued, ${result.failed} failed.`;
  return result.error ? `${summary} ${result.error}` : summary;
}

export function bootJoinMember(workspace: string, keyName: string): string | undefined {
  if (!keyName.startsWith(`${workspace}/`)) return undefined;
  const parts = keyName.slice(workspace.length + 1).split('/');
  if (parts.length < 4 || parts.at(-2) !== 'KEY' || !parts.at(-1)) return undefined;
  const member = parts.slice(0, -2);
  if (member[0] !== 'ndn' || member.length > 7 || member.some((part) => !part || part === 'KEY')) return undefined;
  return `/${member.join('/')}`;
}
