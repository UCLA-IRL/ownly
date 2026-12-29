import type { SvsProvider } from './svs-provider';
import type { IBlobVersion, IWkspStats, ContentKeyRef, NamedCK } from './types';
import { byteify, fromHex, toHex, unbyteify } from '@/utils/url';

// The NDN name is immutable across rewraps. Bind it and the logical target to
// both seals. The original session stays in the file header across rotations.
export type Target = { scope: string; uuid: string; name: string };
type Purpose = 'snapshot' | 'file';
const tag = 'ownly/object/v1'; // Retained for inline v1 objects.
const nac = 'ownly/projects/v2';
const id = '[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}';
const projectId = /^[A-Za-z0-9_-]{21}$/;
const publisher = '(?:32=owner|ndn(?:/[^/]+){1,6})/t=[0-9]+';
const projectRevision = new RegExp('^FILE/([A-Za-z0-9_-]{21})/(?:' + id + '/)?v=[0-9]+$');
const keyIssuer = new RegExp('^(' + publisher + ')/');
const filePattern = new RegExp('^(' + publisher + ')/FILE/' + id + '/v=[0-9]+$');
const snapshotPattern = new RegExp('^(32=owner/t=[0-9]+)/SNAPSHOT/' + id + '/v=[0-9]+$');
const keyPattern = new RegExp('^CK/' + id + '/ENCRYPTED-BY/(NAC/KEK/' + id + '/v=[0-9]+)$');
const legacyBlob = /\/32=blob\/[^/]+\/v=[0-9]+$/;
const ownerPrefix = /^32=owner\/t=[0-9]+\//;
// Read-only compatibility with the earlier aggregate layout. Fetching Data
// by exact name needs no subscription or publisher for that namespace.
const previousFile = new RegExp('^(' + publisher + ')/([^/]+)/FILE/' + id + '/v=[0-9]+$');
const previousKey = new RegExp(
  '^(' + publisher + ')/([^/]+)/CK/' + id + '/ENCRYPTED-BY/(NAC/([^/]+)/KEK/' + id + '/v=[0-9]+)$',
);
// Unix nanoseconds. Randomize the sub-millisecond part for independent
// offline writers and keep versions increasing locally across clock stalls.
let lastFileVersion = 0n;
function fileVersion() {
  const fraction = crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000;
  const now = BigInt(Date.now()) * 1_000_000n + BigInt(fraction);
  lastFileVersion = now > lastFileVersion ? now : lastFileVersion + 1n;
  return lastFileVersion;
}

// The original CK id, MLS group id and epoch are canonical NDN TLVs.
// The outer header fits in segment zero even when the ciphertext spans segments.
const objectFormat = 'ownly/object/v3';
const epochName = /^((?:[a-f0-9]{2}){1,200}):(0|[1-9][0-9]{0,19})$/;
const ckPattern = /^CK\/([a-f0-9]{32})\/ENCRYPTED-BY\/((?:[a-f0-9]{2})+)\/v=([0-9]+)$/;
const batchPattern = new RegExp('^32=owner/t=[0-9]+/CK-BATCH/' + id + '/v=[0-9]+$');
export type FileTarget = Target & { key: ContentKeyRef };
export type BatchEntry = { uuid: string; name: string; id: string; wrapped: string };
type Packet = { name: string; data: Uint8Array; signer?: string };

function header(ckId: string, session: string) {
  const match = epochName.exec(session);
  if (!match || !/^[a-f0-9]{32}$/.test(ckId)) throw new Error('Invalid epoch CK');
  const group = fromHex(match[1]);
  const epoch = BigInt(match[2]);
  if (epoch > 0xffffffffffffffffn) throw new Error('Invalid MLS epoch');
  const size = epoch <= 255n ? 1 : epoch <= 65535n ? 2 : epoch <= 0xffffffffn ? 4 : 8;
  const nni = new Uint8Array(8);
  new DataView(nni.buffer).setBigUint64(0, epoch);
  return Uint8Array.of(
    0x80,
    22 + group.length + size,
    0x82,
    16,
    ...fromHex(ckId),
    0x84,
    group.length,
    ...group,
    0x86,
    size,
    ...nni.slice(-size),
  );
}

function unframe(data: Uint8Array) {
  if (data[0] === 0x80) {
    const end = 2 + data[1];
    const offset = 22 + data[21];
    if (end > data.length || offset + 2 >= end) throw new Error('Truncated object header');
    const ckId = toHex(data.slice(4, 20));
    const session =
      toHex(data.slice(22, offset)) + ':' + BigInt('0x' + toHex(data.slice(offset + 2, end)));
    const expected = header(ckId, session);
    if (end !== expected.length || !expected.every((v, i) => v === data[i]))
      throw new Error('Invalid object header');
    return { ckId, session, bytes: data.subarray(end) };
  }
  if (data.length < 4) throw new Error('Truncated encrypted object');
  const end = 4 + new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(0);
  if (end > data.length) throw new Error('Invalid CK locator');
  return {
    locator: new TextDecoder('utf-8', { fatal: true }).decode(data.subarray(4, end)),
    bytes: data.subarray(end),
  };
}

async function aes(key: Uint8Array, aad: unknown[], bytes: Uint8Array, decrypt = false) {
  const op = decrypt ? 'decrypt' : 'encrypt';
  const handle = await crypto.subtle.importKey('raw', new Uint8Array(key), 'AES-GCM', false, [op]);
  const iv = decrypt ? bytes.slice(0, 12) : crypto.getRandomValues(new Uint8Array(12));
  const params = { name: 'AES-GCM', iv, additionalData: new Uint8Array(byteify(aad)) };
  if (decrypt) {
    if (bytes.length < 28) throw new Error('Truncated Ownly object');
    return new Uint8Array(await crypto.subtle.decrypt(params, handle, bytes.slice(12)));
  }
  const data = await crypto.subtle.encrypt(params, handle, new Uint8Array(bytes));
  const out = new Uint8Array(data.byteLength + iv.length);
  out.set(iv);
  out.set(new Uint8Array(data), iv.length);
  return out;
}

export class WorkspaceObjects {
  onKeysReady?: () => void;
  private batch?: { name: string; session: string; files: Map<string, BatchEntry> };

  constructor(
    private readonly group: string,
    private readonly metadata: IWkspStats,
    private readonly root: SvsProvider,
    private readonly active: () => string | undefined,
    private readonly bootstrap: () => Promise<void>,
  ) {}

  get currentSession() {
    const session = this.active();
    if (
      session &&
      !this.metadata.revoked &&
      /^[a-f0-9]{64}$/.test(this.metadata.objectKeks?.[session] ?? '')
    )
      return session;
  }

  async session(): Promise<string> {
    if (!this.currentSession) await this.bootstrap();
    const session = this.currentSession;
    if (!session) throw new Error('Join MLS before publishing encrypted objects');
    return session;
  }

  hasKey(session: string) {
    return (
      !this.metadata.revoked &&
      typeof session === 'string' &&
      epochName.test(session) &&
      [this.metadata.mlsKeks, this.metadata.objectKeks].some((keys) =>
        /^[a-f0-9]{64}$/.test(keys?.[session] ?? ''),
      )
    );
  }

  check(session: string) {
    if (this.currentSession !== session) throw new Error('MLS session changed, retry publication');
  }

  private get oldPrefix() {
    return this.group + '/projects/';
  }

  isSnapshot(scope: string, name: string) {
    const prefix = this.group + '/' + scope + '/';
    return (
      typeof name === 'string' &&
      name.startsWith(prefix) &&
      snapshotPattern.test(name.slice(prefix.length))
    );
  }

  // Validate local publication prefixes and legacy publisher-scoped locators.
  // Shared names require verified Data signatures to identify the writer.
  private issuer(kind: Purpose, t: Target, locator?: string) {
    const snapshot = kind === 'snapshot';
    if (!(snapshot && t.scope === 'root') && !projectId.test(t.scope))
      throw new Error('Invalid object scope');
    const old = !snapshot && t.name.startsWith(this.oldPrefix);
    const prefix = old ? this.oldPrefix : this.group + '/' + t.scope + '/';
    if (!t.name.startsWith(prefix)) throw new Error('Wrong object group');
    if (!snapshot && !old && t.name.startsWith(prefix + 'FILE/')) {
      const revision = projectRevision.exec(t.name.slice(prefix.length));
      if (!revision || revision[1] !== t.uuid) throw new Error('Invalid project file target');
      const signer = locator?.startsWith(prefix) && keyIssuer.exec(locator.slice(prefix.length));
      if (!signer) throw new Error('Wrong object group or CK issuer');
      return prefix + signer[0];
    }
    const pattern = snapshot ? snapshotPattern : old ? previousFile : filePattern;
    const match = pattern.exec(t.name.slice(prefix.length));
    if (!match || (old && !snapshot && match[2] !== t.scope))
      throw new Error('Invalid object name');
    return prefix + match[1] + '/';
  }

  private kekName(kind: Purpose, t: Target, ckName: string, alternate: boolean) {
    if (alternate && (kind !== 'file' || !projectId.test(t.scope)))
      throw new Error('Invalid wrapping target');
    if (!alternate && kind === 'file' && ckName.startsWith(this.oldPrefix)) {
      const match = previousKey.exec(ckName.slice(this.oldPrefix.length));
      const scope = t.scope;
      if (!match || match[2] !== scope || match[4] !== scope) throw new Error('Wrong CK dataset');
      const issuer = this.oldPrefix + match[1] + '/';
      if (issuer !== this.issuer(kind, t)) throw new Error('Wrong CK issuer');
      return issuer + match[3];
    }
    // An alternate wrapping must come from the owner of this same project.
    const project = this.group + '/' + t.scope + '/';
    const owner =
      alternate && ckName.startsWith(project) && ownerPrefix.exec(ckName.slice(project.length));
    if (alternate && !owner) throw new Error('Wrong CK issuer');
    const prefix = owner ? project + owner[0] : this.issuer(kind, t, ckName);
    const match = ckName.startsWith(prefix) && keyPattern.exec(ckName.slice(prefix.length));
    if (!match) throw new Error('Wrong CK issuer or project');
    return prefix + match[1];
  }

  private async withExporter(session: string, aad: unknown[], bytes: Uint8Array, decrypt: boolean) {
    const secret = this.metadata.mlsKeks?.[session];
    if (!this.hasKey(session) || !secret || !/^[a-f0-9]{64}$/.test(secret))
      throw new Error('Missing MLS wrapping key');
    const key = fromHex(secret);
    try {
      return await aes(key, aad, bytes, decrypt);
    } finally {
      key.fill(0);
    }
  }

  private ckName(t: Target, ckId: string, session: string) {
    const parts = epochName.exec(session);
    if (!parts) throw new Error('Invalid CK session');
    return (
      this.group + '/' + t.scope + '/CK/' + ckId + '/ENCRYPTED-BY/' + parts[1] + '/v=' + parts[2]
    );
  }

  private epochId(t: Target, key: NamedCK) {
    const prefix = this.group + '/' + t.scope + '/';
    if (!key.name.startsWith(prefix)) return;
    const match = ckPattern.exec(key.name.slice(prefix.length));
    if (!match) return;
    if (key.name !== this.ckName(t, match[1], key.session)) throw new Error('Wrong CK session');
    return match[1];
  }

  private async epochCrypt(
    kind: Purpose,
    t: Target,
    id: string,
    session: string,
    data: Uint8Array,
    decrypt = false,
  ) {
    const secret = this.metadata.objectKeks?.[session];
    if (!this.hasKey(session) || !secret || !/^[a-f0-9]{64}$/.test(secret))
      throw new Error('Missing epoch key');
    const key = fromHex(secret);
    try {
      return await aes(
        key,
        [objectFormat, 'CK', this.group, kind, t.scope, t.uuid, t.name, id, session],
        data,
        decrypt,
      );
    } finally {
      key.fill(0);
    }
  }

  private get owner() {
    return this.group + '/32=owner';
  }

  private verifyPacket(packet: Packet, name: string, expected?: string) {
    if (
      packet.name !== name ||
      !packet.signer?.startsWith(this.group + '/') ||
      (packet.signer !== this.owner &&
        !/^ndn(?:\/[^/]+){1,6}$/.test(packet.signer.slice(this.group.length + 1))) ||
      (expected && packet.signer !== expected)
    )
      throw new Error('Wrong object name or signer');
    return packet.signer;
  }

  private async legacyKey(name: string, expected: string) {
    const slot = 'verified-nac/' + expected + '/' + name;
    const cached = await this.root.stateGet(slot);
    if (cached) return cached;
    const result = await this.root.consumeBlob(name, undefined, 'signed');
    this.verifyPacket(result, name, expected);
    if (result.data.length !== 60) throw new Error('Wrong legacy key size');
    await this.root.statePut(slot, result.data);
    return result.data;
  }

  private async unwrapLegacy(
    kind: Purpose,
    t: Target,
    key: ContentKeyRef,
    alternate: boolean,
    signer: string,
  ) {
    if (!('name' in key)) {
      if (!legacyBlob.test(t.name) || !/^[a-f0-9]{120}$/.test(key.wrapped))
        throw new Error('Invalid CK envelope');
      return this.withExporter(
        key.session,
        [tag, this.group, kind, t.scope, t.uuid, t.name, 'wrap', key.session],
        fromHex(key.wrapped),
        true,
      );
    }
    const name = this.kekName(kind, t, key.name, alternate);
    const expected = alternate ? this.owner : signer;
    const wrapped = await this.legacyKey(key.name, expected);
    const data = await this.legacyKey(name, expected);
    const kek = await this.withExporter(key.session, [nac, 'KEK', name, key.session], data, true);
    try {
      return await aes(
        kek,
        [nac, 'CK', kind, t.scope, t.uuid, t.name, key.name, name, key.session],
        wrapped,
        true,
      );
    } finally {
      kek.fill(0);
    }
  }

  private async batchEntry(provider: SvsProvider, t: Target, key: NamedCK, ckId: string) {
    const name = key.batch!;
    const prefix = this.group + '/' + t.scope + '/';
    if (!name.startsWith(prefix) || !batchPattern.test(name.slice(prefix.length)))
      throw new Error('Wrong batch scope');
    let batch = this.batch;
    if (batch?.name !== name) {
      const packet = await provider.consumeBlob(name, undefined, 'signed');
      this.verifyPacket(packet, name, this.owner);
      const { session, entries } = unbyteify<{ session: string; entries: BatchEntry[] }>(
        packet.data,
      );
      if (!Array.isArray(entries) || session !== key.session) throw new Error('Invalid CK batch');
      const files = new Map(entries.map((entry) => [entry.name, entry]));
      if (files.size !== entries.length) throw new Error('Duplicate batch entry');
      batch = { name, session, files };
    }
    const entry = batch.files.get(t.name);
    if (
      batch.session !== key.session ||
      entry?.id !== ckId ||
      entry.uuid !== t.uuid ||
      !/^[a-f0-9]{120}$/.test(entry.wrapped)
    )
      throw new Error('Wrong CK batch entry');
    return { wrapped: fromHex(entry.wrapped), batch };
  }

  private async unwrap(
    provider: SvsProvider,
    kind: Purpose,
    t: Target,
    key: ContentKeyRef,
    ckId: string,
    signer: string,
    alternate: boolean,
  ) {
    if (!this.hasKey(key.session)) throw new Error('Missing MLS wrapping key');
    const id = 'name' in key ? this.epochId(t, key) : undefined;
    if (!id || !('name' in key))
      return { ck: await this.unwrapLegacy(kind, t, key, alternate, signer), cache: undefined };
    if (id !== ckId || (!alternate && key.batch)) throw new Error('Wrong CK identifier');
    const expected = alternate ? this.owner : signer;
    const slot = 'epoch-ck/' + expected + '/' + (key.batch ?? key.name) + '/' + t.name;
    const cached = await this.root.stateGet(slot);
    if (cached?.length === 60) {
      try {
        return {
          ck: await this.epochCrypt(kind, t, ckId, key.session, cached, true),
          cache: undefined,
        };
      } catch (err) {
        // A damaged local copy can be replaced from signed Data.
        if (!(err instanceof Error && err.name === 'OperationError')) throw err;
      }
    }
    let wrapped: Uint8Array;
    let batch: WorkspaceObjects['batch'];
    if (key.batch) {
      ({ wrapped, batch } = await this.batchEntry(provider, t, key, ckId));
    } else {
      const result = await provider.consumeBlob(key.name, key.source, 'signed');
      this.verifyPacket(result, key.name, expected);
      wrapped = result.data;
    }
    if (wrapped.length !== 60) throw new Error('Wrong CK size');
    const ck = await this.epochCrypt(kind, t, ckId, key.session, wrapped, true);
    const cache = () => {
      if (batch) this.batch = batch;
      return this.root.statePut(slot, wrapped);
    };
    return { ck, cache };
  }

  async publishSnapshot(
    provider: SvsProvider,
    scope: string,
    uuid: string,
    bytes: Uint8Array,
    session: string,
  ) {
    return this.publish(provider, 'snapshot', scope, uuid, bytes, session);
  }

  private async publish(
    provider: SvsProvider,
    kind: Purpose,
    scope: string,
    uuid: string,
    bytes: Uint8Array,
    session: string,
  ) {
    this.check(session);
    const source = provider.svs.data_prefix;
    const name =
      kind === 'file'
        ? this.group + '/' + scope + '/FILE/' + uuid + '/v=' + fileVersion()
        : source + '/SNAPSHOT/' + crypto.randomUUID() + '/v=' + Date.now();
    const t = { scope, uuid, name };
    if (source + '/' !== this.issuer(kind, t, source + '/'))
      throw new Error('Wrong Sync publisher');
    const ckId = crypto.randomUUID().replace(/-/g, '');
    const ck = crypto.getRandomValues(new Uint8Array(32));
    try {
      const key: NamedCK = { session, name: this.ckName(t, ckId, session), source };
      const wrapped = await this.epochCrypt(kind, t, ckId, session, ck);
      this.check(session);
      await provider.publishNamedBlob(key.name, wrapped);
      const body = await aes(ck, [objectFormat, kind, scope, uuid, name, ckId, session], bytes);
      const prefix = header(ckId, session);
      const data = new Uint8Array(prefix.length + body.length);
      data.set(prefix);
      data.set(body, prefix.length);
      this.check(session);
      await provider.publishNamedBlob(name, data);
      this.check(session);
      return { name, key };
    } finally {
      ck.fill(0);
    }
  }

  private async evidence(kind: Purpose, t: Target, packet: Packet, original: ContentKeyRef) {
    const signer = this.verifyPacket(packet, t.name, kind === 'snapshot' ? this.owner : undefined);
    if (legacyBlob.test(t.name)) {
      if ('name' in original) throw new Error('Wrong inline CK');
      const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t.name));
      return {
        signer,
        ckId: toHex(new Uint8Array(hash, 0, 16)),
        bytes: packet.data,
        aad: [tag, this.group, kind, t.scope, t.uuid, t.name],
      };
    }
    const frame = unframe(packet.data);
    if (!('name' in original) || original.batch) throw new Error('Missing original CK');
    if (frame.ckId) {
      if (frame.session !== original.session || frame.ckId !== this.epochId(t, original))
        throw new Error('Wrong CK locator');
      if (kind === 'file') {
        const prefix = this.group + '/' + t.scope + '/';
        if (
          !t.name.startsWith(prefix) ||
          projectRevision.exec(t.name.slice(prefix.length))?.[1] !== t.uuid
        )
          throw new Error('Invalid project file target');
      } else if (!this.isSnapshot(t.scope, t.name)) throw new Error('Invalid snapshot name');
      return {
        signer,
        ckId: frame.ckId,
        bytes: frame.bytes,
        aad: [objectFormat, kind, t.scope, t.uuid, t.name, frame.ckId, frame.session],
      };
    }
    if (!frame.locator || frame.locator !== original.name) throw new Error('Wrong CK locator');
    this.kekName(kind, t, frame.locator, false);
    const ckId = frame.locator.split('/CK/').at(-1)!.split('/')[0].replace(/-/g, '');
    return {
      signer,
      ckId,
      bytes: frame.bytes,
      aad: [nac, kind, t.scope, t.uuid, t.name, frame.locator],
    };
  }

  private async useKey<T>(
    provider: SvsProvider,
    kind: Purpose,
    t: Target,
    packet: Packet,
    original: ContentKeyRef,
    use: (ck: Uint8Array, id: string, bytes: Uint8Array, aad: unknown[]) => Promise<T>,
    headerOnly = false,
  ) {
    const { signer, ckId, bytes, aad } = await this.evidence(kind, t, packet, original);
    const attempt = async (key: ContentKeyRef, alternate: boolean) => {
      const { ck, cache } = await this.unwrap(provider, kind, t, key, ckId, signer, alternate);
      try {
        if (headerOnly && alternate) {
          // An alternate wrapping has no locator in the original header.
          // Authenticate the complete revision before issuing another wrapping.
          const full = await provider.consumeBlob(t.name, this.fileSource(t, original), 'signed');
          const proof = await this.evidence(kind, t, full, original);
          if (proof.signer !== signer || proof.ckId !== ckId)
            throw new Error('File evidence changed');
          (await aes(ck, proof.aad, proof.bytes, true)).fill(0);
        }
        const value = await use(ck, ckId, bytes, aad);
        await cache?.().catch((err) => console.warn('Could not cache verified CK', err));
        return value;
      } finally {
        ck.fill(0);
      }
    };
    if (kind === 'snapshot') return attempt(original, false);
    let lastError: unknown = new Error('No file key for this version. Request an owner snapshot.');
    // A previously verified replacement can outlive the original publisher.
    // Prefer it for reads. Rewrapping can use the original signed header alone.
    const slot = 'file-ck/' + t.name;
    let known: Uint8Array | undefined;
    const sessions = Object.keys(this.metadata.objectKeks ?? {}).reverse();
    const indexes = headerOnly ? [null, slot] : [slot, null];
    for (const index of [
      ...indexes,
      ...sessions.map((s) => 'wrap/' + s + '/' + t.name),
      'announced-' + slot,
    ]) {
      try {
        if (index === null) {
          if (this.hasKey(original.session)) return await attempt(original, false);
          continue;
        }
        const raw = await this.root.stateGet(index);
        if (!raw) continue;
        if (index === slot) known = raw;
        else if (known && raw.length === known.length && known.every((v, i) => v === raw[i])) continue;
        const key = unbyteify<ContentKeyRef>(raw);
        if (!this.hasKey(key.session)) continue;
        const value = await attempt(key, true);
        if (index !== slot)
          await this.root
            .statePut(slot, raw)
            .catch((err) => console.warn('Could not cache file reference', err));
        return value;
      } catch (err) {
        lastError = err;
      }
    }
    throw lastError;
  }

  async openSnapshot(provider: SvsProvider, t: Target, key: ContentKeyRef) {
    const packet = await provider.consumeBlob(t.name, undefined, 'signed');
    return this.useKey(provider, 'snapshot', t, packet, key, (ck, _, bytes, aad) =>
      aes(ck, aad, bytes, true),
    );
  }

  private fileSource(t: Target, key: ContentKeyRef) {
    if (!('name' in key) || !t.name.startsWith(this.group + '/' + t.scope + '/FILE/')) return;
    return this.epochId(t, key) ? key.source : this.issuer('file', t, key.name).slice(0, -1);
  }

  async rewrap(provider: SvsProvider, t: FileTarget, session: string): Promise<BatchEntry> {
    this.check(session);
    const source = this.fileSource(t, t.key);
    const packet = await provider.consumeBlob(t.name, source, 'header');
    return this.useKey(
      provider,
      'file',
      t,
      packet,
      t.key,
      async (ck, id) => {
        this.check(session);
        const wrapped = await this.epochCrypt('file', t, id, session, ck);
        return { name: t.name, uuid: t.uuid, id, wrapped: toHex(wrapped) };
      },
      true,
    );
  }

  reference(t: Target, id: string, session: string, source: string, batch?: string): NamedCK {
    return { name: this.ckName(t, id, session), session, source, batch };
  }

  async rememberLate(provider: SvsProvider, t: Target, key: NamedCK) {
    const id = this.epochId(t, key);
    if (!id || key.batch) return;
    const prefix = this.group + '/' + t.scope + '/';
    if (!t.name.startsWith(prefix) && !t.name.startsWith(this.oldPrefix)) return;
    if (
      t.name.startsWith(prefix + 'FILE/') &&
      projectRevision.exec(t.name.slice(prefix.length))?.[1] !== t.uuid
    )
      return;
    const slot = 'wrap/' + key.session + '/' + t.name;
    const cached = await this.root.stateGet(slot);
    if (cached) {
      const saved = unbyteify<NamedCK & { file?: string; uuid?: string }>(cached);
      if (saved.name === key.name && saved.file === t.name && saved.uuid === t.uuid) return saved;
      return;
    }
    // The announcement itself may be written by a member. Authenticate the
    // actual owner packet and its binding before recording the candidate.
    const packet = await provider.consumeBlob(key.name, key.source, 'signed');
    this.verifyPacket(packet, key.name, this.owner);
    if (packet.data.length !== 60) throw new Error('Wrong CK size');
    (await this.epochCrypt('file', t, id, key.session, packet.data, true)).fill(0);
    await this.rememberWrapping(t, key);
    return key;
  }

  async rememberWrapping(t: Target, key: ContentKeyRef) {
    if ('name' in key && this.epochId(t, key)) {
      await this.root.statePut('wrap/' + key.session + '/' + t.name, byteify(key));
      return;
    }
    if ('name' in key) this.kekName('file', t, key.name, true);
    else (await this.unwrapLegacy('file', t, key, true, this.owner)).fill(0);
    await this.root.statePut('announced-file-ck/' + t.name, byteify(key));
  }

  async write(provider: SvsProvider, scope: string, uuid: string, bytes: Uint8Array) {
    if (provider === this.root || !projectId.test(uuid))
      throw new Error('A file requires its project provider and document ID');
    for (;;) {
      const session = await this.session();
      try {
        const ref = await this.publish(provider, 'file', scope, uuid, bytes, session);
        return { ...ref, size: bytes.length, time: Date.now() };
      } catch (err) {
        if (!this.active() || this.active() === session || this.metadata.revoked) throw err;
      }
    }
  }

  async read(provider: SvsProvider, scope: string, uuid: string, file: IBlobVersion) {
    const { name, key } = file;
    if (!key && (!legacyBlob.test(name) || name.includes('/32=blob/file-v1-')))
      throw new Error('Missing encrypted file envelope');
    const t = { scope, uuid, name };
    const packet = await provider.consumeBlob(
      name,
      key && this.fileSource(t, key),
      key ? 'signed' : undefined,
    );
    if (packet.name !== name) throw new Error('Wrong binary object');
    if (!key) return packet.data;
    const bytes = await this.useKey(provider, 'file', t, packet, key, (ck, _, data, aad) =>
      aes(ck, aad, data, true),
    );
    if (bytes.length !== file.size) throw new Error('Incorrect file size');
    return bytes;
  }
}
