/**
 * Typed RPC client for the vault worker (Prompt 04).
 *
 * The UI thread holds only a narrow port ({@link VaultPort}: a real
 * `Worker` or a test double) and sends JSON-shaped requests by id;
 * responses resolve/reject the matching promise. No keys, SQLite, OPFS,
 * or crypto ever run on the UI thread through this client.
 *
 * Transferables: {@link VaultClient.call} accepts an explicit
 * `transfer` list forwarded to `postMessage` — pass the `ArrayBuffer`
 * behind a `Uint8Array` param (e.g. media_put/outbox frames) for
 * zero-copy transfer into the worker. Results containing binary data
 * (media_get) arrive as transferred `ArrayBuffer`s where the worker
 * sends them that way; the typed helpers normalise to `Uint8Array`.
 */

import { hexToBytes } from '../crypto/bytes';
import type {
  CallLogRecord,
  ContactRecord,
  ConversationRecord,
  MessageRecord,
  OutboxRecord,
} from '../storage/db';

export type { CallLogRecord };
import type {
  DeviceCertificate,
  DeviceDirectoryView,
  OwnDeviceInfo,
  PublicIdentityBundle,
  SignedGroupMetadata,
  UserIdentityPublic,
} from './vaultService';
import type { MediaHeaderMeta } from '../transport/mediaEnvelope';

export type { MediaHeaderMeta };

export interface DecryptedMediaMessage {
  plaintext: Uint8Array;
  totalSize: number;
  thumbnail: Uint8Array | null;
  meta: MediaHeaderMeta;
}

export interface VaultPort {
  postMessage(message: unknown, transfer?: Transferable[]): void;
  addEventListener(type: 'message', listener: (event: { data: unknown }) => void): void;
  removeEventListener?(type: 'message', listener: (event: { data: unknown }) => void): void;
  /** Real Workers: termination releases Web Locks + OPFS handles promptly. */
  terminate?(): void;
}

export interface VaultInitResult {
  backendKind: string;
  mediaKind: string;
}

export type OutboxClientRecord = Omit<OutboxRecord, 'frame'> & { frame: Uint8Array };

interface RpcResponse {
  id: number;
  ok: boolean;
  result?: unknown;
  error?: string;
}

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
}

function toUint8Array(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) {
    return value.slice();
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  throw new Error('vault client: unexpected binary result from worker');
}

export class VaultClient {
  private port: VaultPort;
  private nextId = 1;
  private pending = new Map<number, PendingCall>();
  private listener: (event: { data: unknown }) => void;
  private closed = false;

  constructor(port: VaultPort) {
    this.port = port;
    this.listener = (event) => {
      const response = event.data as RpcResponse;
      if (typeof response !== 'object' || response === null || typeof response.id !== 'number') {
        return;
      }
      const pending = this.pending.get(response.id);
      if (pending === undefined) {
        return;
      }
      this.pending.delete(response.id);
      if (response.ok) {
        pending.resolve(response.result);
      } else {
        pending.reject(new Error(typeof response.error === 'string' ? response.error : 'vault: request failed'));
      }
    };
    this.port.addEventListener('message', this.listener);
  }

  /** Generic RPC call. `transfer` buffers are moved, not copied. */
  call<T>(method: string, params: unknown = {}, options: { transfer?: Transferable[] } = {}): Promise<T> {
    if (this.closed) {
      return Promise.reject(new Error('vault client: closed'));
    }
    const id = this.nextId++;
    return new Promise<T>((resolve, reject) => {
      this.pending.set(id, {
        resolve: (value) => resolve(value as T),
        reject,
      });
      try {
        this.port.postMessage({ id, method, params }, options.transfer);
      } catch (error) {
        this.pending.delete(id);
        reject(error instanceof Error ? error : new Error('vault client: postMessage failed'));
      }
    });
  }

  close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    this.port.removeEventListener?.('message', this.listener);
    for (const pending of this.pending.values()) {
      pending.reject(new Error('vault client: closed'));
    }
    this.pending.clear();
    try {
      // Terminate the real worker so its Web Lock + OPFS sync access
      // handles are released immediately (Bug 1: a lingering worker made
      // every reload race its own previous incarnation).
      this.port.terminate?.();
    } catch {
      // already gone
    }
  }

  /**
   * Graceful close: ask the host to close the DB (releasing the vault
   * lock), bounded so a hung worker cannot block pagehide/retry paths,
   * then terminate. Safe to call repeatedly.
   */
  async shutdown(): Promise<void> {
    if (this.closed) return;
    try {
      await Promise.race([
        this.call('close', {}).catch(() => undefined),
        new Promise<void>((resolve) => setTimeout(resolve, 700)),
      ]);
    } catch {
      // proceed to terminate regardless
    }
    this.close();
  }

  /** Wipe the local vault (Bug 1 escape hatch). Host-side; see VaultHost. */
  resetVault(): Promise<{ ok: boolean }> {
    return this.call<{ ok: boolean }>('resetVault', {});
  }

  putCallLog(input: CallLogRecord): Promise<CallLogRecord> {
    return this.call<CallLogRecord>('putCallLog', input);
  }

  listCallLogs(limit = 100): Promise<CallLogRecord[]> {
    return this.call<CallLogRecord[]>('listCallLogs', { limit });
  }

  // --- typed convenience surface --------------------------------------------------

  init(params: { masterKeyHex?: string; passphrase?: string; pin?: string; create?: boolean } = {}): Promise<VaultInitResult> {
    return this.call<VaultInitResult>('init', params);
  }

  generateIdentity(): Promise<PublicIdentityBundle> {
    return this.call<PublicIdentityBundle>('generateIdentity', {});
  }

  loadIdentityPublic(): Promise<PublicIdentityBundle | null> {
    return this.call<PublicIdentityBundle | null>('loadIdentityPublic', {});
  }

  /** Ed25519-sign `nonce‖DeviceID` inside the worker (auth handshake). */
  signAuthChallenge(nonceHex: string): Promise<{ signatureHex: string; deviceIdHex: string; ed25519PublicKeyHex: string }> {
    return this.call('signAuthChallenge', { nonceHex });
  }

  /** Replenish one-time prekeys below `minCount`, then return the public bundle. */
  ensurePreKeys(params: { minCount?: number; batchSize?: number } = {}): Promise<PublicIdentityBundle> {
    return this.call<PublicIdentityBundle>('ensurePreKeys', params);
  }

  /** 60-digit safety number for (own identity, peer Ed25519 pubkey), computed in-worker. */
  safetyNumberFor(peerEd25519PublicKeyHex: string): Promise<{ digits: string; formatted: string; qrPayload: string }> {
    return this.call('safetyNumber', { peerEd25519PublicKeyHex });
  }

  // --- multi-device / linking / groups (Prompt 09) ---

  ensureUserIdentity(): Promise<UserIdentityPublic> {
    return this.call<UserIdentityPublic>('ensureUserIdentity', {});
  }

  getUserIdentityPublic(): Promise<UserIdentityPublic | null> {
    return this.call<UserIdentityPublic | null>('getUserIdentityPublic', {});
  }

  listOwnDevices(): Promise<OwnDeviceInfo[]> {
    return this.call<OwnDeviceInfo[]>('listOwnDevices', {});
  }

  issueDeviceCertificate(input: {
    deviceIdHex: string;
    ed25519PubKeyHex: string;
    x25519PubKeyHex: string;
    label?: string;
  }): Promise<DeviceCertificate> {
    return this.call<DeviceCertificate>('issueDeviceCertificate', input);
  }

  revokeDevice(deviceIdHex: string, reason?: string): Promise<unknown> {
    return this.call('revokeDevice', { deviceIdHex, ...(reason !== undefined ? { reason } : {}) });
  }

  getDeviceDirectory(): Promise<DeviceDirectoryView> {
    return this.call<DeviceDirectoryView>('getDeviceDirectory', {});
  }

  importUserDevices(input: {
    userIdHex: string;
    userEd25519PublicKeyHex: string;
    certificates: DeviceCertificate[];
    revocations?: unknown[];
  }): Promise<{ imported: number; revocations: number }> {
    return this.call('importUserDevices', input);
  }

  createLinkRequest(label?: string): Promise<{ request: unknown; requestText: string }> {
    return this.call('createLinkRequest', label !== undefined ? { label } : {});
  }

  createLinkTransfer(input: {
    requestText: string;
    includeRecentMessages?: boolean;
    recentLimitPerConversation?: number;
  }): Promise<{ transferText: string; certificate: DeviceCertificate }> {
    return this.call('createLinkTransfer', input);
  }

  installLinkTransfer(transferText: string): Promise<{
    userIdHex: string;
    contactsImported: number;
    conversationsImported: number;
    messagesImported: number;
    groupsImported: number;
  }> {
    return this.call('installLinkTransfer', { transferText });
  }

  createGroup(input: {
    name: string;
    members: Array<{ userIdHex: string; displayName: string }>;
  }): Promise<SignedGroupMetadata> {
    return this.call<SignedGroupMetadata>('createGroup', input);
  }

  getGroup(groupIdHex: string): Promise<SignedGroupMetadata | null> {
    return this.call<SignedGroupMetadata | null>('getGroup', { groupIdHex });
  }

  listGroups(): Promise<SignedGroupMetadata[]> {
    return this.call<SignedGroupMetadata[]>('listGroups', {});
  }

  putGroup(meta: SignedGroupMetadata): Promise<SignedGroupMetadata> {
    return this.call<SignedGroupMetadata>('putGroup', { meta });
  }

  updateGroupMembership(input: {
    groupIdHex: string;
    action: 'add' | 'remove';
    userIdHex: string;
    displayName?: string;
  }): Promise<SignedGroupMetadata> {
    return this.call<SignedGroupMetadata>('updateGroupMembership', input);
  }

  // --- zero-knowledge backup (Prompt 10); all crypto stays in-worker ---

  backupCreate(input: { mode: 'phrase' } | { mode: 'passphrase'; passphrase: string }): Promise<{ mode: string; mnemonic?: string }> {
    return this.call('backupCreate', input);
  }

  backupKeyStatus(): Promise<{ hasKey: boolean; mode: string | null; unlocked: boolean }> {
    return this.call('backupKeyStatus', {});
  }

  async backupShowMnemonic(): Promise<string> {
    const result = await this.call<{ mnemonic: string }>('backupShowMnemonic', {});
    return result.mnemonic;
  }

  async backupCreateKeyCheck(): Promise<Uint8Array> {
    const result = await this.call<{ bytes: unknown }>('backupCreateKeyCheck', {});
    return toUint8Array(result.bytes);
  }

  backupVerifyKeyCheck(input: {
    keycheckBytes: Uint8Array;
    passphrase?: string;
    mnemonic?: string;
  }): Promise<{ ok: boolean; mode: string }> {
    return this.call('backupVerifyKeyCheck', input);
  }

  backupKeycheckMatches(keycheckBytes: Uint8Array): Promise<{ matches: boolean }> {
    return this.call('backupKeycheckMatches', { keycheckBytes });
  }

  backupLock(): Promise<{ ok: boolean }> {
    return this.call('backupLock', {});
  }

  async backupEncryptChunk(kind: string, plaintext: Uint8Array): Promise<Uint8Array> {
    const result = await this.call<{ bytes: unknown }>('backupEncryptChunk', { kind, plaintext });
    return toUint8Array(result.bytes);
  }

  async backupDecryptChunk(bytes: Uint8Array): Promise<{ kind: string; plaintext: Uint8Array }> {
    const result = await this.call<{ kind: string; plaintext: unknown }>('backupDecryptChunk', { bytes });
    return { kind: result.kind, plaintext: toUint8Array(result.plaintext) };
  }

  backupCollectDelta(input: { includeMedia: boolean }): Promise<{
    payload: Record<string, unknown>;
    cursor: string;
    mediaHashes: string[];
    hasChanges: boolean;
  }> {
    return this.call('backupCollectDelta', input);
  }

  backupPendingEstimate(input: { includeMedia: boolean }): Promise<{
    deltaBytes: number;
    mediaBytes: number;
    totalBytes: number;
    pendingMessages: number;
    hasChanges: boolean;
  }> {
    return this.call('backupPendingEstimate', input);
  }

  backupAdvanceCursor(cursor: string): Promise<{ ok: boolean }> {
    return this.call('backupAdvanceCursor', { cursor });
  }

  backupAllocateSeq(timestampMs: number): Promise<{ seq: number; timestampMs: number }> {
    return this.call('backupAllocateSeq', { timestampMs });
  }

  async backupEncryptMedia(hashHex: string): Promise<Uint8Array> {
    const result = await this.call<{ bytes: unknown }>('backupEncryptMedia', { hashHex });
    return toUint8Array(result.bytes);
  }

  backupCreateSnapshot(): Promise<{ payload: Record<string, unknown> }> {
    return this.call('backupCreateSnapshot', {});
  }

  backupDecryptAndApply(input: { bytes: Uint8Array; applyAs: 'log' | 'snapshot' }): Promise<{
    kind: string;
    messages: number;
    contacts: number;
    conversations: number;
    groups: number;
    peerDevices: number;
    identityRestored: boolean;
  }> {
    return this.call('backupDecryptAndApply', input);
  }

  backupDecryptAndImportMedia(input: { bytes: Uint8Array; expectedHashHex: string }): Promise<{ hashHex: string; size: number }> {
    return this.call('backupDecryptAndImportMedia', input);
  }

  mediaClearAll(): Promise<{ removed: number }> {
    return this.call('mediaClearAll', {});
  }

  async getPeerDevice(deviceIdHex: string): Promise<{
    deviceId: string;
    userId: string | null;
    ed25519PubKeyHex: string | null;
    hasSession: boolean;
    updatedAt: number;
  } | null> {
    return this.call('getPeerDevice', { deviceIdHex });
  }

  upsertPeerDevice(input: { deviceIdHex: string; userId?: string | null; ed25519PubKeyHex?: string | null }): Promise<unknown> {
    return this.call('upsertPeerDevice', input);
  }

  getMessage(id: string): Promise<MessageRecord | null> {
    return this.call<MessageRecord | null>('getMessage', { id });
  }

  getConversation(id: string): Promise<ConversationRecord | null> {
    return this.call<ConversationRecord | null>('getConversation', { id });
  }

  setSyncWatermark(key: string, value: string): Promise<{ ok: boolean }> {
    return this.call<{ ok: boolean }>('setSyncWatermark', { key, value });
  }

  async getSyncWatermark(key: string): Promise<string | null> {
    const result = await this.call<{ value: string | null }>('getSyncWatermark', { key });
    return result.value;
  }

  putContact(input: { peerUserId: string; displayName: string; verified?: boolean; safetyNumber?: string | null }): Promise<ContactRecord> {
    return this.call<ContactRecord>('putContact', input);
  }

  getContact(peerUserId: string): Promise<ContactRecord | null> {
    return this.call<ContactRecord | null>('getContact', { peerUserId });
  }

  listContacts(): Promise<ContactRecord[]> {
    return this.call<ContactRecord[]>('listContacts', {});
  }

  upsertConversation(input: {
    id: string;
    kind: string;
    title?: string | null;
    lastMessagePreview?: string | null;
    unreadCount?: number;
    updatedAt?: number;
    lastMessageAt?: number | null;
  }): Promise<ConversationRecord> {
    return this.call<ConversationRecord>('upsertConversation', input);
  }

  listConversations(): Promise<ConversationRecord[]> {
    return this.call<ConversationRecord[]>('listConversations', {});
  }

  putMessage(input: {
    id: string;
    conversationId: string;
    senderDeviceIdHex: string;
    createdAt: number;
    status: string;
    kind: string;
    payload: unknown;
  }): Promise<MessageRecord> {
    return this.call<MessageRecord>('putMessage', input);
  }

  getMessagesPage(conversationId: string, beforeTs: number | null = null, limit = 30): Promise<MessageRecord[]> {
    return this.call<MessageRecord[]>('getMessagesPage', { conversationId, beforeTs, limit });
  }

  updateMessageStatus(id: string, status: string): Promise<{ ok: boolean }> {
    return this.call<{ ok: boolean }>('updateMessageStatus', { id, status });
  }

  async enqueueOutbox(id: string, frame: Uint8Array, conversationId: string | null = null, transfer = false): Promise<void> {
    const params: Record<string, unknown> = { id, conversationId, frame };
    await this.call(
      'enqueueOutbox',
      params,
      transfer ? { transfer: [frame.buffer as ArrayBuffer] } : {},
    );
  }

  async listOutbox(): Promise<OutboxClientRecord[]> {
    const records = await this.call<Array<Omit<OutboxRecord, 'frame'> & { frameHex: string }>>('listOutbox', {});
    return records.map((record) => ({
      id: record.id,
      conversationId: record.conversationId,
      frame: hexToBytes(record.frameHex),
      createdAt: record.createdAt,
      attempts: record.attempts,
      nextAttemptAt: record.nextAttemptAt,
    }));
  }

  removeOutbox(id: string): Promise<{ ok: boolean }> {
    return this.call<{ ok: boolean }>('removeOutbox', { id });
  }

  async mediaPut(data: Uint8Array, transfer = false): Promise<{ hashHex: string; size: number }> {
    return this.call<{ hashHex: string; size: number }>(
      'mediaPut',
      { data },
      transfer ? { transfer: [data.buffer as ArrayBuffer] } : {},
    );
  }

  async mediaGet(hashHex: string): Promise<Uint8Array> {
    const result = await this.call<{ data: unknown }>('mediaGet', { hashHex });
    return toUint8Array(result.data);
  }

  initiateSession(params: {
    peerDeviceIdHex: string;
    peerUserId?: string;
    peerBundle: {
      identityEd25519PublicKeyHex: string;
      identityX25519PublicKeyHex: string;
      signedPreKeyPublicKeyHex: string;
      signedPreKeySignatureHex: string;
      oneTimePreKey: { keyIdHex: string; publicKeyHex: string } | null;
    };
  }): Promise<{ ephemeralPublicKeyHex: string; usedOneTimePreKeyIdHex: string | null }> {
    return this.call('initiateSession', params);
  }

  respondSession(params: {
    peerDeviceIdHex: string;
    peerUserId?: string;
    ephemeralPublicKeyHex: string;
    initiatorIdentityX25519PublicKeyHex: string;
    initiatorEd25519PublicKeyHex?: string;
    oneTimePreKeyIdHex: string | null;
  }): Promise<{ ok: boolean }> {
    return this.call<{ ok: boolean }>('respondSession', params);
  }

  /** Forget a peer ratchet session (Prompt 10 heal path after REJECTED acks). */
  resetSession(peerDeviceIdHex: string): Promise<{ ok: boolean }> {
    return this.call<{ ok: boolean }>('resetSession', { peerDeviceIdHex });
  }

  async encryptMessage(peerDeviceIdHex: string, plaintext: Uint8Array): Promise<Uint8Array> {
    const result = await this.call<{ envelopeHex: string }>('encryptMessage', {
      peerDeviceIdHex,
      plaintextHex: Array.from(plaintext, (b) => b.toString(16).padStart(2, '0')).join(''),
    });
    return hexToBytes(result.envelopeHex);
  }

  async decryptMessage(peerDeviceIdHex: string, envelope: Uint8Array): Promise<Uint8Array> {
    const result = await this.call<{ plaintextHex: string }>('decryptMessage', {
      peerDeviceIdHex,
      envelopeHex: Array.from(envelope, (b) => b.toString(16).padStart(2, '0')).join(''),
    });
    return hexToBytes(result.plaintextHex);
  }

  private static toHex(bytes: Uint8Array): string {
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  /** Small-lane media: per-file key generated + sealed entirely in-worker. */
  async encryptMediaMessage(
    peerDeviceIdHex: string,
    data: Uint8Array,
    meta: MediaHeaderMeta,
    thumbnail: Uint8Array | null = null,
  ): Promise<{ headerEnvelope: Uint8Array; chunks: Uint8Array[] }> {
    const result = await this.call<{ headerEnvelopeHex: string; chunksHex: string[] }>('encryptMediaMessage', {
      peerDeviceIdHex,
      dataHex: VaultClient.toHex(data),
      meta,
      ...(thumbnail !== null ? { thumbnailHex: VaultClient.toHex(thumbnail) } : {}),
    });
    return {
      headerEnvelope: hexToBytes(result.headerEnvelopeHex),
      chunks: result.chunksHex.map((hex) => hexToBytes(hex)),
    };
  }

  async decryptMediaMessage(
    peerDeviceIdHex: string,
    headerEnvelope: Uint8Array,
    chunks: readonly Uint8Array[],
  ): Promise<DecryptedMediaMessage> {
    const result = await this.call<{
      plaintextHex: string;
      totalSize: number;
      thumbnailHex: string | null;
      meta: MediaHeaderMeta;
    }>('decryptMediaMessage', {
      peerDeviceIdHex,
      headerEnvelopeHex: VaultClient.toHex(headerEnvelope),
      chunksHex: chunks.map((c) => VaultClient.toHex(c)),
    });
    return {
      plaintext: hexToBytes(result.plaintextHex),
      totalSize: result.totalSize,
      thumbnail: result.thumbnailHex === null ? null : hexToBytes(result.thumbnailHex),
      meta: result.meta,
    };
  }

  /** BLAKE2b-256 of `data`, computed in-worker. */
  async hashData(data: Uint8Array): Promise<Uint8Array> {
    const result = await this.call<{ hashHex: string }>('hashData', { dataHex: VaultClient.toHex(data) });
    return hexToBytes(result.hashHex);
  }

  /** Begin a P2P sender file session (worker generates key + fileId). */
  async fileTransferInit(contentHash: Uint8Array, chunkCount: number): Promise<{ fileId: Uint8Array; key: Uint8Array }> {
    const result = await this.call<{ fileIdHex: string; keyHex: string }>('fileTransferInit', {
      contentHashHex: VaultClient.toHex(contentHash),
      chunkCount,
    });
    return { fileId: hexToBytes(result.fileIdHex), key: hexToBytes(result.keyHex) };
  }

  async fileTransferReceiveInit(input: {
    fileId: Uint8Array;
    key: Uint8Array;
    contentHash: Uint8Array;
    chunkCount: number;
  }): Promise<void> {
    await this.call('fileTransferReceiveInit', {
      fileIdHex: VaultClient.toHex(input.fileId),
      keyHex: VaultClient.toHex(input.key),
      contentHashHex: VaultClient.toHex(input.contentHash),
      chunkCount: input.chunkCount,
    });
  }

  async encryptFileChunk(fileId: Uint8Array, index: number, data: Uint8Array): Promise<Uint8Array> {
    const result = await this.call<{ chunkHex: string }>('encryptFileChunk', {
      fileIdHex: VaultClient.toHex(fileId),
      index,
      dataHex: VaultClient.toHex(data),
    });
    return hexToBytes(result.chunkHex);
  }

  async decryptFileChunk(fileId: Uint8Array, index: number, chunk: Uint8Array): Promise<Uint8Array> {
    const result = await this.call<{ plaintextHex: string }>('decryptFileChunk', {
      fileIdHex: VaultClient.toHex(fileId),
      index,
      chunkHex: VaultClient.toHex(chunk),
    });
    return hexToBytes(result.plaintextHex);
  }

  async fileTransferEnd(fileId: Uint8Array): Promise<void> {
    await this.call('fileTransferEnd', { fileIdHex: VaultClient.toHex(fileId) }).catch(() => undefined);
  }
}

/** Create a client bound to a freshly spawned vault worker. */
export function createVaultWorker(): VaultClient {
  const worker = new Worker(new URL('./vault.worker.ts', import.meta.url), { type: 'module' });
  return new VaultClient(worker as unknown as VaultPort);
}
