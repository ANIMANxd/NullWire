/**
 * Vault service: the request handler that lives inside
 * `vault.worker.ts`. It owns the unlocked master key copy, the encrypted
 * database, the media store, identity generation, and Double Ratchet
 * sessions (persisted only in encrypted form in `peer_devices`). The UI
 * thread talks to it exclusively through {@link VaultHost.handle} RPC;
 * private keys and session secrets never cross that boundary — session
 * establishment returns only public bundle material, and message
 * operations exchange hex-encoded plaintext/envelopes with the worker.
 *
 * `VaultHost` additionally owns first-unlock: passwordless (non-explicit
 * keyring/AES-GCM), passphrase/PIN, explicit first-run creation, or a
 * raw master key (tests/advanced embedding). The worker entrypoint is a
 * thin adapter over this class so the whole surface is unit-testable in
 * Vitest without a real Worker.
 */

import { assertLength, bytesToHex, concatBytes, equalBytes, hexToBytes } from '../crypto/bytes';
import { generateIdentity, generateX25519KeyPair, safetyNumber as computeSafetyNumber, type DeviceIdentity } from '../crypto/identity';
import { initSodium } from '../crypto/sodium';
import { deserializeSessionEncrypted, encryptMessage, decryptMessage, initInitiatorSession, initResponderSession, serializeSessionEncrypted, type RatchetSession } from '../crypto/ratchet';
import { x3dhInitiator, x3dhResponder } from '../crypto/x3dh';
import { VaultDatabase, type LockManagerLike, type MessageInput } from '../storage/db';
import type { RawBackend } from '../storage/backend';
import { IdbKeyVaultStore, KeyVault, MemoryKeyVaultStore, type KeyVaultStore, type KeyringHook } from '../storage/keyVault';
import { MediaStore, type MediaBlobBackend } from '../storage/mediaStore';
import { memzero } from '../crypto/kdf';
import {
  decryptMedia,
  decryptMediaChunk,
  encryptMedia,
  encryptMediaChunk,
  generateMediaKey,
  mediaContentHash,
} from '../crypto/mediaCrypto';
import {
  decodeMediaHeader,
  encodeMediaHeader,
  type MediaHeaderMeta,
  type MediaKindName,
} from '../transport/mediaEnvelope';

export interface VaultServiceOptions {
  mediaBackend?: MediaBlobBackend;
  mediaQuotaBytes?: number;
}

function reqObject(params: unknown): Record<string, unknown> {
  if (typeof params !== 'object' || params === null) {
    throw new Error('vault: invalid request params');
  }
  return params as Record<string, unknown>;
}

function reqString(params: Record<string, unknown>, key: string): string {
  const value = params[key];
  if (typeof value !== 'string' || value.length === 0) {
    throw new Error(`vault: missing or invalid param ${key}`);
  }
  return value;
}

function optString(params: Record<string, unknown>, key: string): string | null {
  const value = params[key];
  return typeof value === 'string' ? value : null;
}

function optBoolean(params: Record<string, unknown>, key: string): boolean | undefined {
  const value = params[key];
  return typeof value === 'boolean' ? value : undefined;
}

function optNumber(params: Record<string, unknown>, key: string): number | undefined {
  const value = params[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function clampInt(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, Math.trunc(value)));
}

function reqStringArray(params: Record<string, unknown>, key: string): string[] {
  const value = params[key];
  if (!Array.isArray(value) || value.some((v) => typeof v !== 'string')) {
    throw new Error(`vault: missing or invalid param ${key}`);
  }
  return value as string[];
}

function optNumberArray(params: Record<string, unknown>, key: string): number[] {
  const value = params[key];
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) {
    throw new Error(`vault: missing or invalid param ${key}`);
  }
  return value
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v))
    .slice(0, 2048)
    .map((v) => Math.max(0, Math.min(1, v)));
}

function parseMediaMeta(raw: unknown): MediaHeaderMeta {
  const meta = reqObject(raw);
  const kindRaw = meta['kind'];
  if (kindRaw !== 'image' && kindRaw !== 'voice' && kindRaw !== 'file') {
    throw new Error('vault: invalid media kind');
  }
  const kind: MediaKindName = kindRaw;
  const filename = typeof meta['filename'] === 'string' ? meta['filename'].slice(0, 255) : 'file';
  const contentType = typeof meta['contentType'] === 'string' ? meta['contentType'].slice(0, 128) : 'application/octet-stream';
  const num = (key: string): number => {
    const v = meta[key];
    return typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.trunc(v) : 0;
  };
  return {
    kind,
    filename,
    contentType,
    width: num('width'),
    height: num('height'),
    durationMs: num('durationMs'),
    peaks: optNumberArray(meta, 'peaks'),
  };
}

interface FileTransferSessionState {
  key: Uint8Array;
  fileId: Uint8Array;
  contentHash: Uint8Array;
  chunkCount: number;
}

function hexField(params: Record<string, unknown>, key: string, byteLength?: number): Uint8Array {
  const bytes = hexToBytes(reqString(params, key));
  if (byteLength !== undefined) {
    assertLength(bytes, byteLength, key);
  }
  return bytes;
}

function optHexField(params: Record<string, unknown>, key: string, byteLength?: number): Uint8Array | null {
  const value = params[key];
  if (value === undefined || value === null) {
    return null;
  }
  if (typeof value !== 'string') {
    throw new Error(`vault: missing or invalid param ${key}`);
  }
  const bytes = hexToBytes(value);
  if (byteLength !== undefined) {
    assertLength(bytes, byteLength, key);
  }
  return bytes;
}

function bytesParam(params: Record<string, unknown>, key: string, hexKey: string): Uint8Array {
  const value = params[key];
  if (value instanceof Uint8Array) {
    return value.slice();
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value).slice();
  }
  return hexField(params, hexKey);
}

export interface PublicIdentityBundle {
  deviceIdHex: string;
  ed25519PublicKeyHex: string;
  x25519PublicKeyHex: string;
  signedPreKeyPublicKeyHex: string;
  signedPreKeySignatureHex: string;
  oneTimePreKeys: Array<{ keyIdHex: string; publicKeyHex: string }>;
}

function publicBundle(identity: DeviceIdentity): PublicIdentityBundle {
  return {
    deviceIdHex: bytesToHex(identity.deviceId),
    ed25519PublicKeyHex: bytesToHex(identity.ed25519.publicKey),
    x25519PublicKeyHex: bytesToHex(identity.x25519.publicKey),
    signedPreKeyPublicKeyHex: bytesToHex(identity.signedPreKey.publicKey),
    signedPreKeySignatureHex: bytesToHex(identity.signedPreKey.signature),
    oneTimePreKeys: identity.oneTimePreKeys.map((opk) => ({
      keyIdHex: bytesToHex(opk.keyId),
      publicKeyHex: bytesToHex(opk.publicKey),
    })),
  };
}

export class VaultService {
  readonly db: VaultDatabase;
  readonly mediaStore: MediaStore;
  private masterKey: Uint8Array;
  private sessions = new Map<string, RatchetSession>();
  /** Per-peer serialization chains for ratchet operations (audit fix:
   * concurrent encrypt/decrypt RPCs interleaved at awaits could read the
   * same chain key and emit duplicate header counts). */
  private sessionChains = new Map<string, Promise<void>>();
  /** In-memory-only P2P file-transfer chunk sessions, keyed by fileId hex. */
  private fileTransferSessions = new Map<string, FileTransferSessionState>();

  private withSessionLock<T>(peerDeviceIdHex: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.sessionChains.get(peerDeviceIdHex) ?? Promise.resolve();
    const result = prev.then(fn, fn);
    const tail = result.then(
      () => undefined,
      () => undefined,
    );
    this.sessionChains.set(peerDeviceIdHex, tail);
    void tail.then(() => {
      if (this.sessionChains.get(peerDeviceIdHex) === tail) {
        this.sessionChains.delete(peerDeviceIdHex);
      }
    });
    return result;
  }

  constructor(db: VaultDatabase, mediaStore: MediaStore, masterKey: Uint8Array) {
    assertLength(masterKey, 32, 'vault master key');
    this.db = db;
    this.mediaStore = mediaStore;
    this.masterKey = masterKey.slice();
  }

  static async openFromMasterKey(
    masterKey: Uint8Array,
    options: { backend?: RawBackend; mediaBackend?: MediaBlobBackend; mediaQuotaBytes?: number; lockManager?: LockManagerLike | null } = {},
  ): Promise<VaultService> {
    const db = await VaultDatabase.open({
      masterKey,
      ...(options.backend !== undefined ? { backend: options.backend } : {}),
      ...(options.lockManager !== undefined ? { lockManager: options.lockManager } : {}),
    });
    const mediaStore = await MediaStore.open({
      masterKey,
      ...(options.mediaBackend !== undefined ? { backend: options.mediaBackend } : {}),
      ...(options.mediaQuotaBytes !== undefined ? { quotaBytes: options.mediaQuotaBytes } : {}),
    });
    return new VaultService(db, mediaStore, masterKey);
  }

  async close(): Promise<void> {
    for (const state of this.fileTransferSessions.values()) {
      memzero(state.key);
    }
    this.fileTransferSessions.clear();
    this.sessionChains.clear();
    this.mediaStore.close();
    await this.db.close();
    memzero(this.masterKey);
  }

  async handle(method: string, params: unknown): Promise<unknown> {
    const p = reqObject(params);
    switch (method) {
      case 'generateIdentity': {
        const identity = await generateIdentity();
        await this.db.saveIdentity(identity);
        return publicBundle(identity);
      }
      case 'loadIdentityPublic': {
        const identity = await this.db.loadIdentity();
        return identity === null ? null : publicBundle(identity);
      }
      case 'signAuthChallenge': {
        // Ed25519 challenge-response (PROTOCOL.md §4.2): the signature over
        // nonce‖DeviceID is produced here so the private key never leaves
        // the worker. Only public material + the signature cross the RPC.
        const identity = await this.requireIdentity();
        const nonce = hexField(p, 'nonceHex', 32);
        const S = await initSodium();
        const signature = S.crypto_sign_detached(
          concatBytes(nonce, identity.deviceId),
          identity.ed25519.privateKey,
        );
        return {
          signatureHex: bytesToHex(signature),
          deviceIdHex: bytesToHex(identity.deviceId),
          ed25519PublicKeyHex: bytesToHex(identity.ed25519.publicKey),
        };
      }
      case 'ensurePreKeys': {
        // Replenish one-time prekeys when the unconsumed count drops below
        // the requested floor (transport uploads a fresh bundle on every
        // reconnect and calls this first). Consumed OPKs are removed from
        // the identity at responder time, so this count is the true
        // remaining supply.
        const identity = await this.requireIdentity();
        const minCount = clampInt(optNumber(p, 'minCount') ?? 10, 0, 100);
        const batchSize = clampInt(optNumber(p, 'batchSize') ?? 32, 1, 64);
        if (identity.oneTimePreKeys.length < minCount) {
          for (let i = 0; i < batchSize; i++) {
            const pair = await generateX25519KeyPair();
            const S = await initSodium();
            identity.oneTimePreKeys.push({
              keyId: S.randombytes_buf(16),
              publicKey: pair.publicKey,
              privateKey: pair.privateKey,
            });
          }
          await this.db.saveIdentity(identity);
        }
        return publicBundle(identity);
      }
      case 'safetyNumber': {
        const identity = await this.requireIdentity();
        const peerEd = hexField(p, 'peerEd25519PublicKeyHex', 32);
        const result = await computeSafetyNumber(identity.ed25519.publicKey, peerEd);
        return { digits: result.digits, formatted: result.formatted, qrPayload: result.qrPayload };
      }
      case 'putContact':
        return this.db.upsertContact({
          peerUserId: reqString(p, 'peerUserId'),
          displayName: reqString(p, 'displayName'),
          ...(optBoolean(p, 'verified') !== undefined ? { verified: optBoolean(p, 'verified') } : {}),
          safetyNumber: optString(p, 'safetyNumber'),
        });
      case 'getContact':
        return this.db.getContact(reqString(p, 'peerUserId'));
      case 'listContacts':
        return this.db.listContacts();
      case 'upsertPeerDevice':
        return this.db.upsertPeerDevice({
          deviceId: reqString(p, 'deviceIdHex'),
          userId: optString(p, 'userId'),
          ed25519PubKeyHex: optString(p, 'ed25519PubKeyHex'),
          sessionStateEnc: optHexField(p, 'sessionStateEncHex'),
        });
      case 'getPeerDevice': {
        const record = await this.db.getPeerDevice(reqString(p, 'deviceIdHex'));
        return record === null ? null : {
          deviceId: record.deviceId,
          userId: record.userId,
          ed25519PubKeyHex: record.ed25519PubKeyHex,
          hasSession: record.sessionStateEnc !== null,
          updatedAt: record.updatedAt,
        };
      }
      case 'upsertConversation':
        return this.db.upsertConversation({
          id: reqString(p, 'id'),
          kind: reqString(p, 'kind'),
          title: 'title' in p ? optString(p, 'title') : undefined,
          lastMessagePreview: 'lastMessagePreview' in p ? optString(p, 'lastMessagePreview') : undefined,
          ...(optNumber(p, 'unreadCount') !== undefined ? { unreadCount: optNumber(p, 'unreadCount') } : {}),
          ...(optNumber(p, 'updatedAt') !== undefined ? { updatedAt: optNumber(p, 'updatedAt') } : {}),
          ...('lastMessageAt' in p ? { lastMessageAt: optNumber(p, 'lastMessageAt') ?? null } : {}),
        });
      case 'getConversation':
        return this.db.getConversation(reqString(p, 'id'));
      case 'listConversations':
        return this.db.listConversations();
      case 'putMessage': {
        const input: MessageInput = {
          id: reqString(p, 'id'),
          conversationId: reqString(p, 'conversationId'),
          senderDeviceId: reqString(p, 'senderDeviceIdHex'),
          createdAt: reqNumber(p, 'createdAt'),
          status: reqString(p, 'status'),
          kind: reqString(p, 'kind'),
          payload: p['payload'] ?? null,
        };
        return this.db.putMessage(input);
      }
      case 'getMessage':
        return this.db.getMessage(reqString(p, 'id'));
      case 'getMessagesPage':
        return this.db.getMessagesPage(
          reqString(p, 'conversationId'),
          optNumber(p, 'beforeTs') ?? null,
          optNumber(p, 'limit') ?? 30,
        );
      case 'updateMessageStatus':
        return { ok: await this.db.updateMessageStatus(reqString(p, 'id'), reqString(p, 'status')) };
      case 'deleteMessage':
        return { ok: await this.db.deleteMessage(reqString(p, 'id')) };
      case 'enqueueOutbox':
        return this.db.enqueueOutbox({
          id: reqString(p, 'id'),
          conversationId: optString(p, 'conversationId'),
          frame: bytesParam(p, 'frame', 'frameHex'),
        }).then((record) => ({ ...record, frame: undefined }));
      case 'listOutbox': {
        const records = await this.db.listOutbox();
        return records.map((record) => ({ ...record, frameHex: bytesToHex(record.frame), frame: undefined }));
      }
      case 'removeOutbox':
        return { ok: await this.db.removeOutbox(reqString(p, 'id')) };
      case 'incrementOutboxAttempt':
        return { ok: await this.db.incrementOutboxAttempt(reqString(p, 'id'), optNumber(p, 'nextAttemptAt') ?? null) };
      case 'setSyncWatermark':
        await this.db.setSyncWatermark(reqString(p, 'key'), reqString(p, 'value'));
        return { ok: true };
      case 'getSyncWatermark':
        return { value: await this.db.getSyncWatermark(reqString(p, 'key')) };
      case 'mediaPut': {
        const data = bytesParam(p, 'data', 'dataHex');
        const result = await this.mediaStore.put(data);
        return result;
      }
      case 'mediaGet':
        return { data: await this.mediaStore.get(reqString(p, 'hashHex')) };
      case 'mediaDelete':
        return { ok: await this.mediaStore.delete(reqString(p, 'hashHex')) };
      case 'mediaHas':
        return { ok: await this.mediaStore.has(reqString(p, 'hashHex')) };
      case 'initiateSession':
        return this.withSessionLock(reqString(p, 'peerDeviceIdHex'), () => this.initiateSession(p));
      case 'respondSession':
        return this.withSessionLock(reqString(p, 'peerDeviceIdHex'), () => this.respondSession(p));
      case 'encryptMessage':
        return this.withSessionLock(reqString(p, 'peerDeviceIdHex'), () => this.encryptMessageRpc(p));
      case 'decryptMessage':
        return this.withSessionLock(reqString(p, 'peerDeviceIdHex'), () => this.decryptMessageRpc(p));
      case 'encryptMediaMessage':
        return this.withSessionLock(reqString(p, 'peerDeviceIdHex'), () => this.encryptMediaMessage(p));
      case 'decryptMediaMessage':
        return this.withSessionLock(reqString(p, 'peerDeviceIdHex'), () => this.decryptMediaMessage(p));
      case 'hashData': {
        const data = hexField(p, 'dataHex');
        return { hashHex: bytesToHex(await mediaContentHash(data)) };
      }
      case 'fileTransferInit': {
        const contentHash = hexField(p, 'contentHashHex', 32);
        const chunkCount = clampInt(optNumber(p, 'chunkCount') ?? 0, 0, 0x7fffffff);
        const S = await initSodium();
        const fileId = S.randombytes_buf(16);
        const key = await generateMediaKey();
        this.fileTransferSessions.set(bytesToHex(fileId), {
          key,
          fileId,
          contentHash,
          chunkCount,
        });
        return { fileIdHex: bytesToHex(fileId), keyHex: bytesToHex(key) };
      }
      case 'fileTransferReceiveInit': {
        const fileId = hexField(p, 'fileIdHex', 16);
        const key = hexField(p, 'keyHex', 32);
        const contentHash = hexField(p, 'contentHashHex', 32);
        const chunkCount = clampInt(optNumber(p, 'chunkCount') ?? 0, 0, 0x7fffffff);
        this.fileTransferSessions.set(bytesToHex(fileId), { key, fileId, contentHash, chunkCount });
        return { ok: true };
      }
      case 'encryptFileChunk': {
        const state = this.requireFileSession(reqString(p, 'fileIdHex'));
        const index = clampInt(optNumber(p, 'index') ?? -1, -1, 0x7fffffff);
        if (index < 0) throw new Error('vault: invalid chunk index');
        const chunk = await encryptMediaChunk(
          state.key, state.fileId, state.contentHash, index, state.chunkCount,
          hexField(p, 'dataHex'),
        );
        return { chunkHex: bytesToHex(chunk) };
      }
      case 'decryptFileChunk': {
        const state = this.requireFileSession(reqString(p, 'fileIdHex'));
        const index = clampInt(optNumber(p, 'index') ?? -1, -1, 0x7fffffff);
        if (index < 0) throw new Error('vault: invalid chunk index');
        const plaintext = await decryptMediaChunk(
          state.key, state.fileId, state.contentHash, index, state.chunkCount,
          hexField(p, 'chunkHex'),
        );
        return { plaintextHex: bytesToHex(plaintext) };
      }
      case 'fileTransferEnd': {
        const fileIdHex = reqString(p, 'fileIdHex');
        const state = this.fileTransferSessions.get(fileIdHex);
        if (state !== undefined) {
          memzero(state.key);
          this.fileTransferSessions.delete(fileIdHex);
        }
        return { ok: true };
      }
      default:
        throw new Error(`vault: unknown method ${method}`);
    }
  }

  private async requireIdentity(): Promise<DeviceIdentity> {
    const identity = await this.db.loadIdentity();
    if (identity === null) {
      throw new Error('vault: identity not initialized');
    }
    return identity;
  }

  private async initiateSession(p: Record<string, unknown>): Promise<unknown> {
    const peerDeviceIdHex = reqString(p, 'peerDeviceIdHex');
    const bundleRaw = reqObject(p['peerBundle']);
    const opkRaw = bundleRaw['oneTimePreKey'];
    const identity = await this.requireIdentity();
    const result = await x3dhInitiator(identity, {
      identityEd25519PublicKey: hexField(bundleRaw, 'identityEd25519PublicKeyHex', 32),
      identityX25519PublicKey: hexField(bundleRaw, 'identityX25519PublicKeyHex', 32),
      signedPreKeyPublicKey: hexField(bundleRaw, 'signedPreKeyPublicKeyHex', 32),
      signedPreKeySignature: hexField(bundleRaw, 'signedPreKeySignatureHex', 64),
      oneTimePreKey:
        opkRaw === null || opkRaw === undefined
          ? null
          : {
              keyId: hexField(reqObject(opkRaw), 'keyIdHex', 16),
              publicKey: hexField(reqObject(opkRaw), 'publicKeyHex', 32),
            },
    });
    const session = await initInitiatorSession({
      sharedSecret: result.sharedSecret,
      ephemeralKeyPair: result.ephemeralKeyPair,
      peerSignedPreKeyPublicKey: hexField(bundleRaw, 'signedPreKeyPublicKeyHex', 32),
      ownDeviceId: identity.deviceId,
      peerDeviceId: hexToBytes(peerDeviceIdHex),
    });
    this.sessions.set(peerDeviceIdHex, session);
    await this.db.upsertPeerDevice({
      deviceId: peerDeviceIdHex,
      userId: optString(p, 'peerUserId'),
      ed25519PubKeyHex: reqString(bundleRaw, 'identityEd25519PublicKeyHex'),
    });
    await this.persistSession(peerDeviceIdHex, session);
    return {
      ephemeralPublicKeyHex: bytesToHex(result.ephemeralKeyPair.publicKey),
      usedOneTimePreKeyIdHex: result.usedOneTimePreKeyId === null ? null : bytesToHex(result.usedOneTimePreKeyId),
    };
  }

  private async respondSession(p: Record<string, unknown>): Promise<unknown> {
    const peerDeviceIdHex = reqString(p, 'peerDeviceIdHex');
    const identity = await this.requireIdentity();
    const result = await x3dhResponder(identity, {
      ephemeralPublicKey: hexField(p, 'ephemeralPublicKeyHex', 32),
      initiatorIdentityX25519PublicKey: hexField(p, 'initiatorIdentityX25519PublicKeyHex', 32),
      oneTimePreKeyId: optHexField(p, 'oneTimePreKeyIdHex', 16),
    });
    const session = await initResponderSession({
      sharedSecret: result.sharedSecret,
      ownSignedPreKeyKeyPair: {
        publicKey: identity.signedPreKey.publicKey,
        privateKey: identity.signedPreKey.privateKey,
      },
      initiatorEphemeralPublicKey: hexField(p, 'ephemeralPublicKeyHex', 32),
      ownDeviceId: identity.deviceId,
      peerDeviceId: hexToBytes(peerDeviceIdHex),
    });
    // Consume the one-time prekey (if any) so it can never be re-issued by
    // a later PREKEY_UPLOAD: the remaining count in the identity is the
    // true unconsumed supply that ensurePreKeys replenishes.
    const usedOpkId = optHexField(p, 'oneTimePreKeyIdHex', 16);
    if (usedOpkId !== null) {
      const before = identity.oneTimePreKeys.length;
      identity.oneTimePreKeys = identity.oneTimePreKeys.filter(
        (candidate) => !equalBytes(candidate.keyId, usedOpkId),
      );
      if (identity.oneTimePreKeys.length !== before) {
        await this.db.saveIdentity(identity);
      }
    }
    this.sessions.set(peerDeviceIdHex, session);
    await this.db.upsertPeerDevice({
      deviceId: peerDeviceIdHex,
      userId: optString(p, 'peerUserId'),
      ed25519PubKeyHex: optString(p, 'initiatorEd25519PublicKeyHex'),
    });
    await this.persistSession(peerDeviceIdHex, session);
    return { ok: true };
  }

  private async sessionFor(peerDeviceIdHex: string): Promise<RatchetSession> {
    const cached = this.sessions.get(peerDeviceIdHex);
    if (cached !== undefined) {
      return cached;
    }
    const peer = await this.db.getPeerDevice(peerDeviceIdHex);
    if (peer === null || peer.sessionStateEnc === null) {
      throw new Error('vault: no session for peer device');
    }
    const packed = peer.sessionStateEnc;
    if (packed.length < 24) {
      throw new Error('vault: corrupted peer session state');
    }
    const session = await deserializeSessionEncrypted(packed.subarray(0, 24), packed.subarray(24), this.masterKey);
    this.sessions.set(peerDeviceIdHex, session);
    return session;
  }

  private async persistSession(peerDeviceIdHex: string, session: RatchetSession): Promise<void> {
    const sealed = await serializeSessionEncrypted(session, this.masterKey);
    await this.db.upsertPeerDevice({
      deviceId: peerDeviceIdHex,
      sessionStateEnc: concatBytes(sealed.nonce, sealed.ciphertext),
    });
  }

  private requireFileSession(fileIdHex: string): FileTransferSessionState {
    const state = this.fileTransferSessions.get(fileIdHex);
    if (state === undefined) {
      throw new Error('vault: unknown file transfer session');
    }
    return state;
  }

  private async encryptMessageRpc(p: Record<string, unknown>): Promise<unknown> {
    const peerDeviceIdHex = reqString(p, 'peerDeviceIdHex');
    const session = await this.sessionFor(peerDeviceIdHex);
    const envelope = await encryptMessage(session, hexField(p, 'plaintextHex'));
    await this.persistSession(peerDeviceIdHex, session);
    return { envelopeHex: bytesToHex(envelope) };
  }

  private async decryptMessageRpc(p: Record<string, unknown>): Promise<unknown> {
    const peerDeviceIdHex = reqString(p, 'peerDeviceIdHex');
    const session = await this.sessionFor(peerDeviceIdHex);
    const plaintext = await decryptMessage(session, hexField(p, 'envelopeHex'));
    await this.persistSession(peerDeviceIdHex, session);
    return { plaintextHex: bytesToHex(plaintext) };
  }

  /**
   * Small-lane media encryption: fresh per-file key (worker-only), chunked
   * mediaCrypto, then the binary header (key included) sealed under the
   * peer ratchet session. The per-file key never crosses the RPC boundary.
   */
  private async encryptMediaMessage(p: Record<string, unknown>): Promise<unknown> {
    const peerDeviceIdHex = reqString(p, 'peerDeviceIdHex');
    const data = hexField(p, 'dataHex');
    const meta = parseMediaMeta(p['meta']);
    const thumbnail = optHexField(p, 'thumbnailHex');
    const key = await generateMediaKey();
    try {
      const encrypted = await encryptMedia(data, key);
      const headerBytes = encodeMediaHeader({
        ...meta,
        fileId: encrypted.fileId,
        key,
        contentHash: encrypted.contentHash,
        totalSize: data.length,
        chunkCount: encrypted.chunkCount,
        thumbnail,
      });
      const session = await this.sessionFor(peerDeviceIdHex);
      const headerEnvelope = await encryptMessage(session, headerBytes);
      await this.persistSession(peerDeviceIdHex, session);
      return {
        headerEnvelopeHex: bytesToHex(headerEnvelope),
        chunksHex: encrypted.chunks.map((c) => bytesToHex(c)),
        chunkCount: encrypted.chunkCount,
      };
    } finally {
      memzero(key);
    }
  }

  /** Inverse of encryptMediaMessage; the bootstrap/session retry lives in messaging. */
  private async decryptMediaMessage(p: Record<string, unknown>): Promise<unknown> {
    const peerDeviceIdHex = reqString(p, 'peerDeviceIdHex');
    const session = await this.sessionFor(peerDeviceIdHex);
    const headerPlain = await decryptMessage(session, hexField(p, 'headerEnvelopeHex'));
    await this.persistSession(peerDeviceIdHex, session);
    const header = decodeMediaHeader(headerPlain);
    memzero(headerPlain);
    const chunksHex = reqStringArray(p, 'chunksHex');
    if (chunksHex.length !== header.chunkCount) {
      memzero(header.key);
      throw new Error('vault: media chunk count mismatch');
    }
    const chunks = chunksHex.map((hex) => hexToBytes(hex));
    try {
      const plaintext = await decryptMedia(header.key, {
        fileId: header.fileId,
        contentHash: header.contentHash,
        chunkCount: header.chunkCount,
        chunkSize: 64 * 1024,
        chunks,
      });
      return {
        plaintextHex: bytesToHex(plaintext),
        totalSize: header.totalSize,
        thumbnailHex: header.thumbnail === null ? null : bytesToHex(header.thumbnail),
        meta: {
          kind: header.kind,
          filename: header.filename,
          contentType: header.contentType,
          width: header.width,
          height: header.height,
          durationMs: header.durationMs,
          peaks: header.peaks,
        },
      };
    } finally {
      memzero(header.key);
    }
  }
}

function reqNumber(params: Record<string, unknown>, key: string): number {
  const value = params[key];
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Error(`vault: missing or invalid param ${key}`);
  }
  return value;
}

// --- host (unlock + dispatch) --------------------------------------------------------------

export interface VaultHostOptions {
  backend?: RawBackend;
  mediaBackend?: MediaBlobBackend;
  mediaQuotaBytes?: number;
  lockManager?: LockManagerLike | null;
  keyVaultStore?: KeyVaultStore;
  keyringHook?: KeyringHook | null;
}

export interface VaultInitParams {
  masterKeyHex?: string;
  passphrase?: string;
  pin?: string;
  create?: boolean;
}

/**
 * Owns at most one unlocked {@link VaultService}. The worker entrypoint
 * forwards every RPC here; `init` performs keyvault unlock (or explicit
 * creation) and opens the database + media store.
 */
export class VaultHost {
  private service: VaultService | null = null;
  private options: VaultHostOptions;

  constructor(options: VaultHostOptions = {}) {
    this.options = options;
  }

  async init(params: unknown): Promise<{ backendKind: string; mediaKind: string }> {
    const p = reqObject(params) as VaultInitParams;
    let masterKey: Uint8Array;
    if (typeof p.masterKeyHex === 'string' && p.masterKeyHex.length > 0) {
      masterKey = hexToBytes(p.masterKeyHex);
      assertLength(masterKey, 32, 'master key');
    } else {
      masterKey = await this.unlockFromKeyVault(p);
    }
    try {
      this.service = await VaultService.openFromMasterKey(masterKey, {
        ...(this.options.backend !== undefined ? { backend: this.options.backend } : {}),
        ...(this.options.mediaBackend !== undefined ? { mediaBackend: this.options.mediaBackend } : {}),
        ...(this.options.mediaQuotaBytes !== undefined ? { mediaQuotaBytes: this.options.mediaQuotaBytes } : {}),
        ...(this.options.lockManager !== undefined ? { lockManager: this.options.lockManager } : {}),
      });
    } finally {
      memzero(masterKey);
    }
    return {
      backendKind: this.service.db.backendKind,
      mediaKind: this.service.mediaStore.backendKind,
    };
  }

  private async unlockFromKeyVault(p: VaultInitParams): Promise<Uint8Array> {
    const store = this.options.keyVaultStore ?? new IdbKeyVaultStore();
    const vault = KeyVault.open({
      store,
      ...(this.options.keyringHook !== undefined ? { keyringHook: this.options.keyringHook } : {}),
    });
    try {
      await vault.unlockPasswordless();
    } catch {
      const secret = p.passphrase ?? p.pin;
      if (secret !== undefined) {
        try {
          await vault.unlockWithPassphrase(secret);
        } catch {
          if (p.create !== true) {
            throw new Error('vault: unable to unlock (wrong passphrase/PIN?)');
          }
          const created = await KeyVault.create({ store, passphrase: secret });
          try {
            return created.getMasterKey();
          } finally {
            created.lock();
          }
        }
      } else if (p.create === true) {
        const created = await KeyVault.create({ store });
        try {
          return created.getMasterKey();
        } finally {
          created.lock();
        }
      } else {
        throw new Error('vault: unable to unlock (no passwordless key, passphrase required)');
      }
    }
    try {
      return vault.getMasterKey();
    } finally {
      vault.lock();
    }
  }

  async handle(method: string, params: unknown): Promise<unknown> {
    if (method === 'init') {
      return this.init(params);
    }
    if (this.service === null) {
      throw new Error('vault: not initialized');
    }
    return this.service.handle(method, params);
  }

  async close(): Promise<void> {
    await this.service?.close();
    this.service = null;
  }
}

/** Convenience for tests/ephemeral hosts with an in-memory key vault store. */
export function memoryKeyVaultStore(): MemoryKeyVaultStore {
  return new MemoryKeyVaultStore();
}
