import type { SvsProvider } from './svs-provider';
import type { IBlobVersion, IWkspStats, NamedCK } from './types';
import { byteify, fromHex, toHex, unbyteify } from '@/utils/url';

// The NDN name is immutable across rewraps. Bind it and the logical target to
// both seals. The original session stays in the file header across rotations.
export type Target = { scope: string; uuid: string; name: string };
type Purpose = 'snapshot' | 'file';
const id = '[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}';
const projectId = /^[A-Za-z0-9_-]{21}$/;
const publisher = /^(?:32=owner|ndn(?:\/[^/]+){1,6})\/t=[0-9]+$/;
export const projectRevision = /^FILE\/([A-Za-z0-9_-]{21})\/v=[0-9]+$/;
export const sharedSnapshotSuffix = new RegExp('^SNAPSHOT/' + id + '/v=[0-9]+$');
const legacyBlob = /\/32=blob\/[^/]+\/v=[0-9]+$/;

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
export const sharedBatchSuffix = new RegExp('^CK-BATCH/' + id + '/v=[0-9]+$');
export type FileTarget = Target & { key: NamedCK };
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
  if (data[0] !== 0x80) throw new Error('Invalid object header');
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
    if (session && this.hasKey(session)) return session;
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
      /^[a-f0-9]{64}$/.test(this.metadata.objectKeks?.[session] ?? '')
    );
  }

  check(session: string) {
    if (this.currentSession !== session) throw new Error('MLS session changed, retry publication');
  }

  isSnapshot(scope: string, name: string) {
    const prefix = this.group + '/' + scope + '/';
    if (typeof name !== 'string' || !name.startsWith(prefix)) return false;
    return sharedSnapshotSuffix.test(name.slice(prefix.length));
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
    if (!secret || !this.hasKey(session)) throw new Error('Missing epoch key');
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

  private async batchEntry(provider: SvsProvider, t: Target, key: NamedCK, ckId: string) {
    const name = key.batch!;
    const prefix = this.group + '/' + t.scope + '/';
    if (!name.startsWith(prefix) || !sharedBatchSuffix.test(name.slice(prefix.length)))
      throw new Error('Wrong batch scope');
    let batch = this.batch;
    if (batch?.name !== name) {
      const packet = await provider.consumeBlob(name, key.source, 'signed');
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
    key: NamedCK,
    ckId: string,
    signer: string,
    alternate: boolean,
  ) {
    if (!this.hasKey(key.session)) throw new Error('Missing MLS wrapping key');
    if (this.epochId(t, key) !== ckId || (!alternate && key.batch))
      throw new Error('Wrong CK identifier');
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
    const group = this.group + '/' + scope;
    const name =
      kind === 'file'
        ? group + '/FILE/' + uuid + '/v=' + fileVersion()
        : group + '/SNAPSHOT/' + crypto.randomUUID() + '/v=' + Date.now();
    const t = { scope, uuid, name };
    if ((kind !== 'snapshot' || scope !== 'root') && !projectId.test(scope))
      throw new Error('Invalid object scope');
    if (!source.startsWith(group + '/')) throw new Error('Wrong object group');
    const suffix = source.slice(group.length + 1);
    if (!publisher.test(suffix) || (kind === 'snapshot' && !suffix.startsWith('32=owner/')))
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

  private evidence(kind: Purpose, t: Target, packet: Packet, original: NamedCK) {
    const signer = this.verifyPacket(packet, t.name, kind === 'snapshot' ? this.owner : undefined);
    const { ckId, session, bytes } = unframe(packet.data);
    if (original.batch || session !== original.session || ckId !== this.epochId(t, original))
      throw new Error('Wrong CK locator');
    if (kind === 'file') {
      if (!this.isFile(t)) throw new Error('Invalid project file target');
    } else if (!this.isSnapshot(t.scope, t.name)) throw new Error('Invalid snapshot name');
    return {
      signer,
      ckId,
      bytes,
      aad: [objectFormat, kind, t.scope, t.uuid, t.name, ckId, session],
    };
  }

  private async useKey<T>(
    provider: SvsProvider,
    kind: Purpose,
    t: Target,
    packet: Packet,
    original: NamedCK,
    use: (ck: Uint8Array, id: string, bytes: Uint8Array, aad: unknown[]) => Promise<T>,
    headerOnly = false,
  ) {
    const { signer, ckId, bytes, aad } = this.evidence(kind, t, packet, original);
    const attempt = async (key: NamedCK, alternate: boolean) => {
      const { ck, cache } = await this.unwrap(provider, kind, t, key, ckId, signer, alternate);
      try {
        if (headerOnly && alternate) {
          // An alternate wrapping has no locator in the original header.
          // Authenticate the complete revision before issuing another wrapping.
          const full = await provider.consumeBlob(t.name, original.source, 'signed');
          const proof = this.evidence(kind, t, full, original);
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
    for (const index of [...indexes, ...sessions.map((s) => 'wrap/' + s + '/' + t.name)]) {
      try {
        if (index === null) {
          if (this.hasKey(original.session)) return await attempt(original, false);
          continue;
        }
        const raw = await this.root.stateGet(index);
        if (!raw) continue;
        if (index === slot) known = raw;
        else if (known && raw.length === known.length && known.every((v, i) => v === raw[i])) continue;
        const key = unbyteify<NamedCK>(raw);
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

  async openSnapshot(provider: SvsProvider, t: Target, key: NamedCK) {
    const packet = await provider.consumeBlob(t.name, key.source, 'signed');
    return this.useKey(provider, 'snapshot', t, packet, key, (ck, _, bytes, aad) =>
      aes(ck, aad, bytes, true),
    );
  }

  private isFile(t: Target) {
    const prefix = this.group + '/' + t.scope + '/';
    return (
      t.name.startsWith(prefix) && projectRevision.exec(t.name.slice(prefix.length))?.[1] === t.uuid
    );
  }

  async rewrap(provider: SvsProvider, t: FileTarget, session: string): Promise<BatchEntry> {
    this.check(session);
    const packet = await provider.consumeBlob(t.name, t.key.source, 'header');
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
    if (!id || key.batch || !this.isFile(t)) return;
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

  async rememberWrapping(t: Target, key: NamedCK) {
    if (!this.epochId(t, key)) throw new Error('Wrong CK locator');
    await this.root.statePut('wrap/' + key.session + '/' + t.name, byteify(key));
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
    const packet = await provider.consumeBlob(name, key?.source, key ? 'signed' : undefined);
    if (packet.name !== name) throw new Error('Wrong binary object');
    if (!key) return packet.data;
    const bytes = await this.useKey(provider, 'file', t, packet, key, (ck, _, data, aad) =>
      aes(ck, aad, data, true),
    );
    if (bytes.length !== file.size) throw new Error('Incorrect file size');
    return bytes;
  }
}
