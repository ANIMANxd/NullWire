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

import { open, seal } from '../crypto/aead';
import { assertLength, bytesToHex, concatBytes, equalBytes, hexToBytes, utf8Encode } from '../crypto/bytes';
import {
  createDeviceRevocation,
  decryptLinkTransfer,
  decodeLinkTransferText,
  deriveUserId,
  encodeLinkTransferText,
  encryptLinkTransfer,
  generateLinkRequest,
  generateUserIdentity,
  issueDeviceCertificate,
  parseDeviceCertificate,
  parseDeviceRevocation,
  parseLinkRequest,
  verifyDeviceCertificate,
  verifyDeviceRevocation,
  type DeviceCertificate,
  type DeviceRevocation,
} from '../crypto/deviceLink';
import {
  createSignedGroupMetadata,
  signGroupMetadata,
  verifyGroupMetadata,
  withMembershipChange,
  type SignedGroupMetadata,
} from '../crypto/group';
import { parseSignedGroupMetadata } from '../crypto/groupPlan';
import { generateIdentity, generateX25519KeyPair, safetyNumber as computeSafetyNumber, type DeviceIdentity } from '../crypto/identity';
import { initSodium } from '../crypto/sodium';
import { deserializeSessionEncrypted, encryptMessage, decryptMessage, initInitiatorSession, initResponderSession, serializeSessionEncrypted, type RatchetSession } from '../crypto/ratchet';
import { x3dhInitiator, x3dhResponder } from '../crypto/x3dh';
import {
  VaultDatabase,
  type CallDirection,
  type CallLogInput,
  type CallMediaType,
  type CallOutcome,
  type IdentityExtension,
  type LockManagerLike,
  type MessageInput,
  type StoredBackupState,
  type StoredUserIdentity,
  type UserDirectoryEntry,
} from '../storage/db';
import type { RawBackend } from '../storage/backend';
import { IdbKeyVaultStore, KEYVAULT_METADATA_KEYS, KeyVault, MemoryKeyVaultStore, type KeyVaultStore, type KeyringHook } from '../storage/keyVault';
import { MediaStore, type MediaBlobBackend } from '../storage/mediaStore';
import { deriveBackupKey, memzero } from '../crypto/kdf';
import { entropyToMnemonic, mnemonicToEntropy, validateMnemonic } from '@scure/bip39';
import { wordlist as bip39English } from '@scure/bip39/wordlists/english.js';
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

/** deleteDatabase with blocked/error tolerance (reset must not hang). */
function deleteIndexedDatabase(name: string): Promise<void> {
  return new Promise((resolve) => {
    try {
      const request = indexedDB.deleteDatabase(name);
      request.onsuccess = () => resolve();
      request.onerror = () => resolve();
      request.onblocked = () => resolve();
    } catch {
      resolve();
    }
  });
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
  const routingHex = (key: string): string | undefined => {
    const v = meta[key];
    if (typeof v !== 'string') return undefined;
    try {
      const bytes = hexToBytes(v);
      return bytes.length === 16 ? bytesToHex(bytes) : undefined;
    } catch {
      return undefined;
    }
  };
  const senderDisplayName =
    typeof meta['senderDisplayName'] === 'string'
      ? (meta['senderDisplayName'] as string).trim().slice(0, 40)
      : '';
  return {
    kind,
    filename,
    contentType,
    width: num('width'),
    height: num('height'),
    durationMs: num('durationMs'),
    peaks: optNumberArray(meta, 'peaks'),
    ...(routingHex('groupIdHex') !== undefined ? { groupIdHex: routingHex('groupIdHex') } : {}),
    ...(routingHex('senderUserIdHex') !== undefined ? { senderUserIdHex: routingHex('senderUserIdHex') } : {}),
    ...(routingHex('peerUserIdHex') !== undefined ? { peerUserIdHex: routingHex('peerUserIdHex') } : {}),
    ...(routingHex('midHex') !== undefined ? { midHex: routingHex('midHex') } : {}),
    ...(routingHex('replyToIdHex') !== undefined ? { replyToIdHex: routingHex('replyToIdHex') } : {}),
    ...(senderDisplayName.length > 0 ? { senderDisplayName } : {}),
  };
}

// --- backup constants/helpers (Prompt 10) ---------------------------------------

const BACKUP_KEY_AD = utf8Encode('NullWire-v1-BackupKey');
const BACKUP_CHECK_AD = utf8Encode('NullWire-v1-BackupKeyCheck');
const BACKUP_CANARY = 'NullWireBackupKeyCheckV1';
const BACKUP_CHUNK_MAGIC = utf8Encode('NWBC');
const BACKUP_KIND_BYTE: Record<string, number> = { log: 1, media: 2, snapshot: 3 };
const BACKUP_KIND_NAME: Record<number, string> = { 1: 'log', 2: 'media', 3: 'snapshot' };

function parseDeviceIdentityObject(raw: unknown): DeviceIdentity {
  if (typeof raw !== 'object' || raw === null) throw new Error('vault: invalid backup identity');
  const o = raw as Record<string, unknown>;
  const field = (obj: Record<string, unknown>, key: string, bytes: number): Uint8Array => {
    const v = obj[key];
    if (typeof v !== 'string') throw new Error('vault: invalid backup identity');
    let out: Uint8Array;
    try {
      out = hexToBytes(v);
    } catch {
      throw new Error('vault: invalid backup identity');
    }
    assertLength(out, bytes, key);
    return out;
  };
  const pair = (key: string): { publicKey: Uint8Array; privateKey: Uint8Array } => {
    const sub = o[key];
    if (typeof sub !== 'object' || sub === null) throw new Error('vault: invalid backup identity');
    const s = sub as Record<string, unknown>;
    return { publicKey: field(s, 'publicKeyHex', 32), privateKey: field(s, 'privateKeyHex', 64) };
  };
  const spkRaw = o['signedPreKey'];
  if (typeof spkRaw !== 'object' || spkRaw === null) throw new Error('vault: invalid backup identity');
  const spk = spkRaw as Record<string, unknown>;
  const opksRaw = o['oneTimePreKeys'];
  if (!Array.isArray(opksRaw) || opksRaw.length > 256) throw new Error('vault: invalid backup identity');
  const oneTimePreKeys = opksRaw.map((entry) => {
    if (typeof entry !== 'object' || entry === null) throw new Error('vault: invalid backup identity');
    const e = entry as Record<string, unknown>;
    return {
      keyId: field(e, 'keyIdHex', 16),
      publicKey: field(e, 'publicKeyHex', 32),
      privateKey: field(e, 'privateKeyHex', 32),
    };
  });
  return {
    deviceId: field(o, 'deviceIdHex', 16),
    ed25519: pair('ed25519'),
    x25519: (() => {
      const sub = o['x25519'] as Record<string, unknown>;
      return { publicKey: field(sub, 'publicKeyHex', 32), privateKey: field(sub, 'privateKeyHex', 32) };
    })(),
    signedPreKey: {
      publicKey: field(spk, 'publicKeyHex', 32),
      privateKey: field(spk, 'privateKeyHex', 32),
      signature: field(spk, 'signatureHex', 64),
    },
    oneTimePreKeys,
  };
}

function serializeIdentityObject(identity: DeviceIdentity): Record<string, unknown> {
  return {
    deviceIdHex: bytesToHex(identity.deviceId),
    ed25519: {
      publicKeyHex: bytesToHex(identity.ed25519.publicKey),
      privateKeyHex: bytesToHex(identity.ed25519.privateKey),
    },
    x25519: {
      publicKeyHex: bytesToHex(identity.x25519.publicKey),
      privateKeyHex: bytesToHex(identity.x25519.privateKey),
    },
    signedPreKey: {
      publicKeyHex: bytesToHex(identity.signedPreKey.publicKey),
      privateKeyHex: bytesToHex(identity.signedPreKey.privateKey),
      signatureHex: bytesToHex(identity.signedPreKey.signature),
    },
    oneTimePreKeys: identity.oneTimePreKeys.map((opk) => ({
      keyIdHex: bytesToHex(opk.keyId),
      publicKeyHex: bytesToHex(opk.publicKey),
      privateKeyHex: bytesToHex(opk.privateKey),
    })),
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

export type { DeviceCertificate, DeviceRevocation, SignedGroupMetadata };

export interface UserIdentityPublic {
  userIdHex: string;
  userEd25519PublicKeyHex: string;
  hasUserPrivateKey: boolean;
  ownDeviceIdHex: string;
}

export interface OwnDeviceInfo {
  deviceIdHex: string;
  label: string;
  ed25519PublicKeyHex: string;
  x25519PublicKeyHex: string;
  issuedAtMs: number;
  expiresAtMs: number;
  revoked: boolean;
  isThisDevice: boolean;
  certificate: DeviceCertificate | null;
}

export interface DirectoryDeviceView {
  deviceIdHex: string;
  label: string;
  ed25519PublicKeyHex: string;
  x25519PublicKeyHex: string;
  issuedAtMs: number;
  expiresAtMs: number;
  revoked: boolean;
  certificate: DeviceCertificate;
}

export interface DirectoryUserView {
  userIdHex: string;
  userEd25519PublicKeyHex: string;
  devices: DirectoryDeviceView[];
  revocations: DeviceRevocation[];
}

export interface DeviceDirectoryView {
  ownUserIdHex: string | null;
  hasOwnUserPrivateKey: boolean;
  users: DirectoryUserView[];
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
  /** Unlocked backup master key cache (Prompt 10); memzeroed on lock/close. */
  private backupKeyCache: Uint8Array | null = null;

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
    options: { backend?: RawBackend; mediaBackend?: MediaBlobBackend; mediaQuotaBytes?: number; lockManager?: LockManagerLike | null; backendPinStore?: import('../storage/backend').BackendPinStore } = {},
  ): Promise<VaultService> {
    const db = await VaultDatabase.open({
      masterKey,
      ...(options.backend !== undefined ? { backend: options.backend } : {}),
      ...(options.lockManager !== undefined ? { lockManager: options.lockManager } : {}),
      ...(options.backendPinStore !== undefined ? { backendPinStore: options.backendPinStore } : {}),
    });
    const mediaStore = await MediaStore.open({
      masterKey,
      ...(options.mediaBackend !== undefined ? { backend: options.mediaBackend } : {}),
      ...(options.mediaQuotaBytes !== undefined ? { quotaBytes: options.mediaQuotaBytes } : {}),
    });
    return new VaultService(db, mediaStore, masterKey);
  }

  async close(): Promise<void> {
    if (this.backupKeyCache !== null) {
      memzero(this.backupKeyCache);
      this.backupKeyCache = null;
    }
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
      case 'putCallLog': {
        const mediaTypeRaw = reqString(p, 'mediaType');
        const directionRaw = reqString(p, 'direction');
        const outcomeRaw = reqString(p, 'outcome');
        if (mediaTypeRaw !== 'voice' && mediaTypeRaw !== 'video') throw new Error('vault: invalid mediaType');
        if (directionRaw !== 'outgoing' && directionRaw !== 'incoming') throw new Error('vault: invalid direction');
        if (outcomeRaw !== 'completed' && outcomeRaw !== 'missed' && outcomeRaw !== 'declined' && outcomeRaw !== 'failed') {
          throw new Error('vault: invalid outcome');
        }
        const input: CallLogInput = {
          id: reqString(p, 'id'),
          conversationId: reqString(p, 'conversationId'),
          peerUserId: reqString(p, 'peerUserId'),
          mediaType: mediaTypeRaw as CallMediaType,
          direction: directionRaw as CallDirection,
          outcome: outcomeRaw as CallOutcome,
          durationSec: Math.max(0, Math.trunc(optNumber(p, 'durationSec') ?? 0)),
          createdAt: reqNumber(p, 'createdAt'),
        };
        return this.db.putCallLog(input);
      }
      case 'listCallLogs':
        return this.db.listCallLogs(optNumber(p, 'limit') ?? 100);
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
      case 'resetSession': {
        const peerDeviceIdHex = reqString(p, 'peerDeviceIdHex');
        this.sessions.delete(peerDeviceIdHex);
        await this.db.upsertPeerDevice({ deviceId: peerDeviceIdHex, sessionStateEnc: null });
        return { ok: true };
      }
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
      // --- multi-device identity / linking / groups (Prompt 09) ---
      case 'ensureUserIdentity':
        return this.ensureUserIdentityRpc();
      case 'getUserIdentityPublic':
        return this.getUserIdentityPublicRpc();
      case 'listOwnDevices':
        return this.listOwnDevicesRpc();
      case 'issueDeviceCertificate':
        return this.issueDeviceCertificateRpc(p);
      case 'revokeDevice':
        return this.revokeDeviceRpc(p);
      case 'getDeviceDirectory':
        return this.getDeviceDirectoryRpc();
      case 'importUserDevices':
        return this.importUserDevicesRpc(p);
      case 'createLinkRequest':
        return this.createLinkRequestRpc(p);
      case 'createLinkTransfer':
        return this.createLinkTransferRpc(p);
      case 'installLinkTransfer':
        return this.installLinkTransferRpc(p);
      case 'createGroup':
        return this.createGroupRpc(p);
      case 'getGroup':
        return this.getGroupRpc(p);
      case 'listGroups':
        return Object.values((await this.loadExt()).groups);
      case 'putGroup':
        return this.putGroupRpc(p);
      case 'updateGroupMembership':
        return this.updateGroupMembershipRpc(p);
      // --- zero-knowledge backup (Prompt 10) ---
      case 'backupCreate':
        return this.backupCreateRpc(p);
      case 'backupKeyStatus':
        return this.backupKeyStatusRpc();
      case 'backupShowMnemonic':
        return this.backupShowMnemonicRpc();
      case 'backupCreateKeyCheck':
        return this.backupCreateKeyCheckRpc();
      case 'backupVerifyKeyCheck':
        return this.backupVerifyKeyCheckRpc(p);
      case 'backupKeycheckMatches':
        return this.backupKeycheckMatchesRpc(p);
      case 'backupLock':
        if (this.backupKeyCache !== null) {
          memzero(this.backupKeyCache);
          this.backupKeyCache = null;
        }
        return { ok: true };
      case 'backupEncryptChunk':
        return this.backupEncryptChunkRpc(p);
      case 'backupDecryptChunk':
        return this.backupDecryptChunkRpc(p);
      case 'backupCollectDelta':
        return this.backupCollectDeltaRpc(p);
      case 'backupPendingEstimate':
        return this.backupPendingEstimateRpc(p);
      case 'backupAdvanceCursor':
        await this.db.setSyncWatermark('backupCursor', reqString(p, 'cursor'));
        return { ok: true };
      case 'backupAllocateSeq':
        return this.backupAllocateSeqRpc(p);
      case 'backupEncryptMedia':
        return this.backupEncryptMediaRpc(p);
      case 'backupCreateSnapshot':
        return this.backupCreateSnapshotRpc();
      case 'backupDecryptAndApply':
        return this.backupDecryptAndApplyRpc(p);
      case 'backupDecryptAndImportMedia':
        return this.backupDecryptAndImportMediaRpc(p);
      case 'mediaClearAll': {
        const removed = await this.mediaStore.clearAll();
        return { removed };
      }
      default:
        throw new Error(`vault: unknown method ${method}`);
    }
  }

  // --- multi-device identity / linking / groups (Prompt 09) ---------------------

  private async loadExt(): Promise<IdentityExtension> {
    return this.db.loadIdentityExtension();
  }

  private async saveExt(ext: IdentityExtension): Promise<void> {
    await this.db.saveIdentityExtension(ext);
  }

  private userView(ext: IdentityExtension, identity: DeviceIdentity): UserIdentityPublic | null {
    if (ext.user === null) return null;
    return {
      userIdHex: ext.user.userIdHex,
      userEd25519PublicKeyHex: ext.user.userEd25519PublicKeyHex,
      hasUserPrivateKey: ext.user.userEd25519PrivateKeyHex !== null,
      ownDeviceIdHex: bytesToHex(identity.deviceId),
    };
  }

  /**
   * Return the stored user identity, creating + self-certifying it on
   * first use (migration path for pre-Prompt-09 vaults). A linked
   * secondary device has a user record without the private key.
   */
  private async ensureUserStored(): Promise<{ ext: IdentityExtension; user: StoredUserIdentity; identity: DeviceIdentity }> {
    const identity = await this.requireIdentity();
    const ext = await this.loadExt();
    if (ext.user !== null) {
      return { ext, user: ext.user, identity };
    }
    const user = await generateUserIdentity();
    const ownCert = await issueDeviceCertificate({
      userPrivateKey: user.ed25519.privateKey,
      userPublicKey: user.ed25519.publicKey,
      deviceId: identity.deviceId,
      deviceEd25519PublicKey: identity.ed25519.publicKey,
      deviceX25519PublicKey: identity.x25519.publicKey,
      label: 'This device',
      issuedAtMs: Date.now(),
    });
    const userIdHex = bytesToHex(user.userId);
    const stored: StoredUserIdentity = {
      userIdHex,
      userEd25519PublicKeyHex: bytesToHex(user.ed25519.publicKey),
      userEd25519PrivateKeyHex: bytesToHex(user.ed25519.privateKey),
      ownCertificate: ownCert,
    };
    ext.user = stored;
    ext.directory[userIdHex] = {
      userEd25519PublicKeyHex: stored.userEd25519PublicKeyHex,
      devices: [ownCert],
      revocations: [],
    };
    await this.saveExt(ext);
    memzero(user.ed25519.privateKey);
    return { ext, user: stored, identity };
  }

  private requireUserPrivateKey(user: StoredUserIdentity): Uint8Array {
    if (user.userEd25519PrivateKeyHex === null) {
      throw new Error('vault: user master key is not held by this device');
    }
    return hexToBytes(user.userEd25519PrivateKeyHex);
  }

  private revokedDeviceIds(entry: UserDirectoryEntry): Set<string> {
    return new Set(entry.revocations.map((r) => r.deviceIdHex.toLowerCase()));
  }

  private async ensureUserIdentityRpc(): Promise<UserIdentityPublic> {
    const { ext, identity } = await this.ensureUserStored();
    return this.userView(ext, identity) as UserIdentityPublic;
  }

  private async getUserIdentityPublicRpc(): Promise<UserIdentityPublic | null> {
    const identity = await this.requireIdentity();
    const ext = await this.loadExt();
    return this.userView(ext, identity);
  }

  private async listOwnDevicesRpc(): Promise<OwnDeviceInfo[]> {
    const identity = await this.requireIdentity();
    const ext = await this.loadExt();
    const ownHex = bytesToHex(identity.deviceId);
    if (ext.user === null) {
      return [{
        deviceIdHex: ownHex,
        label: 'This device',
        ed25519PublicKeyHex: bytesToHex(identity.ed25519.publicKey),
        x25519PublicKeyHex: bytesToHex(identity.x25519.publicKey),
        issuedAtMs: 0,
        expiresAtMs: 0,
        revoked: false,
        isThisDevice: true,
        certificate: null,
      }];
    }
    const entry = ext.directory[ext.user.userIdHex];
    const revoked = entry !== undefined ? this.revokedDeviceIds(entry) : new Set<string>();
    const certs = new Map<string, DeviceCertificate>();
    for (const cert of entry?.devices ?? []) certs.set(cert.deviceIdHex.toLowerCase(), cert);
    if (ext.user.ownCertificate !== null) {
      certs.set(ext.user.ownCertificate.deviceIdHex.toLowerCase(), ext.user.ownCertificate);
    }
    const devices: OwnDeviceInfo[] = [...certs.values()].map((cert) => ({
      deviceIdHex: cert.deviceIdHex,
      label: cert.label,
      ed25519PublicKeyHex: cert.deviceEd25519PublicKeyHex,
      x25519PublicKeyHex: cert.deviceX25519PublicKeyHex,
      issuedAtMs: cert.issuedAtMs,
      expiresAtMs: cert.expiresAtMs,
      revoked: revoked.has(cert.deviceIdHex.toLowerCase()),
      isThisDevice: cert.deviceIdHex.toLowerCase() === ownHex,
      certificate: cert,
    }));
    if (!devices.some((d) => d.isThisDevice)) {
      devices.unshift({
        deviceIdHex: ownHex,
        label: 'This device',
        ed25519PublicKeyHex: bytesToHex(identity.ed25519.publicKey),
        x25519PublicKeyHex: bytesToHex(identity.x25519.publicKey),
        issuedAtMs: 0,
        expiresAtMs: 0,
        revoked: revoked.has(ownHex),
        isThisDevice: true,
        certificate: ext.user.ownCertificate,
      });
    }
    devices.sort((a, b) => a.deviceIdHex.localeCompare(b.deviceIdHex));
    return devices;
  }

  private ownDirectoryEntry(ext: IdentityExtension, user: StoredUserIdentity): UserDirectoryEntry {
    let entry = ext.directory[user.userIdHex];
    if (entry === undefined) {
      entry = { userEd25519PublicKeyHex: user.userEd25519PublicKeyHex, devices: [], revocations: [] };
      ext.directory[user.userIdHex] = entry;
    }
    return entry;
  }

  private async issueDeviceCertificateRpc(p: Record<string, unknown>): Promise<DeviceCertificate> {
    const { ext, user } = await this.ensureUserStored();
    const priv = this.requireUserPrivateKey(user);
    const cert = await issueDeviceCertificate({
      userPrivateKey: priv,
      userPublicKey: hexToBytes(user.userEd25519PublicKeyHex),
      deviceId: hexField(p, 'deviceIdHex', 16),
      deviceEd25519PublicKey: hexField(p, 'ed25519PubKeyHex', 32),
      deviceX25519PublicKey: hexField(p, 'x25519PubKeyHex', 32),
      label: optString(p, 'label') ?? 'New device',
      issuedAtMs: Date.now(),
    });
    memzero(priv);
    const entry = this.ownDirectoryEntry(ext, user);
    entry.devices = [...entry.devices.filter((c) => c.deviceIdHex.toLowerCase() !== cert.deviceIdHex.toLowerCase()), cert];
    await this.saveExt(ext);
    return cert;
  }

  private async revokeDeviceRpc(p: Record<string, unknown>): Promise<DeviceRevocation> {
    const { ext, user } = await this.ensureUserStored();
    const priv = this.requireUserPrivateKey(user);
    const rev = await createDeviceRevocation({
      userPrivateKey: priv,
      userPublicKey: hexToBytes(user.userEd25519PublicKeyHex),
      deviceId: hexField(p, 'deviceIdHex', 16),
      revokedAtMs: Date.now(),
      reason: optString(p, 'reason') ?? 'revoked by owner',
    });
    memzero(priv);
    const entry = this.ownDirectoryEntry(ext, user);
    entry.revocations = [
      ...entry.revocations.filter((r) => r.deviceIdHex.toLowerCase() !== rev.deviceIdHex.toLowerCase()),
      rev,
    ];
    await this.saveExt(ext);
    return rev;
  }

  private directoryView(ext: IdentityExtension): DeviceDirectoryView {
    const users: DirectoryUserView[] = [];
    for (const userIdHex of Object.keys(ext.directory).sort()) {
      const entry = ext.directory[userIdHex] as UserDirectoryEntry;
      const revoked = this.revokedDeviceIds(entry);
      const devices: DirectoryDeviceView[] = entry.devices
        .map((cert) => ({
          deviceIdHex: cert.deviceIdHex,
          label: cert.label,
          ed25519PublicKeyHex: cert.deviceEd25519PublicKeyHex,
          x25519PublicKeyHex: cert.deviceX25519PublicKeyHex,
          issuedAtMs: cert.issuedAtMs,
          expiresAtMs: cert.expiresAtMs,
          revoked: revoked.has(cert.deviceIdHex.toLowerCase()),
          certificate: cert,
        }))
        .sort((a, b) => a.issuedAtMs - b.issuedAtMs || a.deviceIdHex.localeCompare(b.deviceIdHex));
      users.push({
        userIdHex: userIdHex.toLowerCase(),
        userEd25519PublicKeyHex: entry.userEd25519PublicKeyHex,
        devices,
        revocations: [...entry.revocations],
      });
    }
    return {
      ownUserIdHex: ext.user !== null ? ext.user.userIdHex : null,
      hasOwnUserPrivateKey: ext.user?.userEd25519PrivateKeyHex != null,
      users,
    };
  }

  private async getDeviceDirectoryRpc(): Promise<DeviceDirectoryView> {
    return this.directoryView(await this.loadExt());
  }

  private async importUserDevicesRpc(p: Record<string, unknown>): Promise<{ imported: number; revocations: number }> {
    const userIdHex = bytesToHex(hexField(p, 'userIdHex', 16));
    const userPubHex = bytesToHex(hexField(p, 'userEd25519PublicKeyHex', 32));
    const derived = await deriveUserId(hexToBytes(userPubHex));
    if (bytesToHex(derived) !== userIdHex) {
      throw new Error('vault: userId does not derive from the user key');
    }
    const certsRaw = p['certificates'];
    if (!Array.isArray(certsRaw)) throw new Error('vault: missing certificates');
    const revsRaw = p['revocations'] ?? [];
    if (!Array.isArray(revsRaw)) throw new Error('vault: invalid revocations');
    const certs = certsRaw.map((c) => parseDeviceCertificate(c));
    const revs = revsRaw.map((r) => parseDeviceRevocation(r));
    const now = Date.now();
    for (const cert of certs) {
      if (cert.userIdHex.toLowerCase() !== userIdHex) throw new Error('vault: certificate user mismatch');
      if (!(await verifyDeviceCertificate(cert, userPubHex, now))) {
        throw new Error('vault: device certificate verification failed');
      }
    }
    for (const rev of revs) {
      if (rev.userIdHex.toLowerCase() !== userIdHex) throw new Error('vault: revocation user mismatch');
      if (!(await verifyDeviceRevocation(rev, userPubHex))) {
        throw new Error('vault: revocation verification failed');
      }
    }
    const ext = await this.loadExt();
    for (const cert of certs) {
      const pinned = await this.db.getPeerDevice(cert.deviceIdHex);
      if (pinned?.ed25519PubKeyHex && pinned.ed25519PubKeyHex !== cert.deviceEd25519PublicKeyHex) {
        throw new Error('vault: conflicting peer identity');
      }
      for (const [id, known] of Object.entries(ext.directory)) {
        if (known.devices.some((d) => d.deviceIdHex === cert.deviceIdHex &&
            (id !== userIdHex || d.deviceEd25519PublicKeyHex !== cert.deviceEd25519PublicKeyHex))) {
          throw new Error('vault: conflicting device certificate');
        }
      }
    }
    let entry = ext.directory[userIdHex];
    if (entry !== undefined && entry.userEd25519PublicKeyHex.toLowerCase() !== userPubHex) {
      throw new Error('vault: user key mismatch for existing directory entry');
    }
    if (entry === undefined) {
      entry = { userEd25519PublicKeyHex: userPubHex, devices: [], revocations: [] };
      ext.directory[userIdHex] = entry;
    }
    const byId = new Map(entry.devices.map((c) => [c.deviceIdHex.toLowerCase(), c]));
    for (const cert of certs) byId.set(cert.deviceIdHex.toLowerCase(), cert);
    entry.devices = [...byId.values()];
    const revById = new Map(entry.revocations.map((r) => [r.deviceIdHex.toLowerCase(), r]));
    for (const rev of revs) revById.set(rev.deviceIdHex.toLowerCase(), rev);
    entry.revocations = [...revById.values()];
    await this.saveExt(ext);
    return { imported: certs.length, revocations: revs.length };
  }

  private async createLinkRequestRpc(p: Record<string, unknown>): Promise<{ request: unknown; requestText: string }> {
    const identity = await this.requireIdentity();
    const generated = await generateLinkRequest(identity, optString(p, 'label') ?? 'New device');
    const ext = await this.loadExt();
    ext.pendingLinkEphemeralPrivateKeyHex = bytesToHex(generated.ephemeralPrivateKey);
    memzero(generated.ephemeralPrivateKey);
    await this.saveExt(ext);
    return { request: generated.request, requestText: generated.requestText };
  }

  private async createLinkTransferRpc(p: Record<string, unknown>): Promise<{ transferText: string; certificate: DeviceCertificate }> {
    const request = parseLinkRequest(reqString(p, 'requestText'));
    const { ext, user } = await this.ensureUserStored();
    const priv = this.requireUserPrivateKey(user);
    const identity = await this.requireIdentity();
    const cert = await issueDeviceCertificate({
      userPrivateKey: priv,
      userPublicKey: hexToBytes(user.userEd25519PublicKeyHex),
      deviceId: hexToBytes(request.deviceIdHex),
      deviceEd25519PublicKey: hexToBytes(request.deviceEd25519PublicKeyHex),
      deviceX25519PublicKey: hexToBytes(request.deviceX25519PublicKeyHex),
      label: request.label,
      issuedAtMs: Date.now(),
    });
    memzero(priv);
    const entry = this.ownDirectoryEntry(ext, user);
    entry.devices = [...entry.devices.filter((c) => c.deviceIdHex.toLowerCase() !== cert.deviceIdHex.toLowerCase()), cert];
    await this.saveExt(ext);

    const includeHistory = optBoolean(p, 'includeRecentMessages') ?? true;
    const recentLimit = clampInt(optNumber(p, 'recentLimitPerConversation') ?? 30, 0, 100);
    const conversations = await this.db.listConversations();
    const contacts = await this.db.listContacts();
    const messages: unknown[] = [];
    if (includeHistory && recentLimit > 0) {
      for (const conv of conversations) {
        const page = await this.db.getMessagesPage(conv.id, null, recentLimit);
        for (const record of page) {
          if (record.kind !== 'text') continue; // media bytes are not transferred in v1
          messages.push({
            id: record.id,
            conversationId: record.conversationId,
            senderDeviceIdHex: record.senderDeviceId,
            createdAt: record.createdAt,
            status: 'delivered',
            kind: record.kind,
            payload: record.payload,
          });
        }
      }
    }
    const bundle = {
      version: 1,
      createdAtMs: Date.now(),
      userIdHex: user.userIdHex,
      userEd25519PublicKeyHex: user.userEd25519PublicKeyHex,
      certificate: cert,
      ownDevices: entry.devices,
      revocations: entry.revocations,
      directory: ext.directory,
      contacts,
      conversations,
      messages,
      groups: Object.values(ext.groups),
      displayName: contacts.find((c) => c.peerUserId === bytesToHex(identity.deviceId))?.displayName ?? null,
      serverUrl: await this.db.getSyncWatermark('serverUrl'),
      theme: await this.db.getSyncWatermark('theme'),
    };
    const envelope = await encryptLinkTransfer(bundle, request.ephemeralPublicKeyHex);
    return { transferText: encodeLinkTransferText(envelope), certificate: cert };
  }

  private async installLinkTransferRpc(p: Record<string, unknown>): Promise<{
    userIdHex: string;
    contactsImported: number;
    conversationsImported: number;
    messagesImported: number;
    groupsImported: number;
  }> {
    const identity = await this.requireIdentity();
    const ownHex = bytesToHex(identity.deviceId);
    const ext = await this.loadExt();
    const pendingHex = ext.pendingLinkEphemeralPrivateKeyHex;
    if (pendingHex === null) throw new Error('vault: no pending link request on this device');
    const envelope = decodeLinkTransferText(reqString(p, 'transferText'));
    const ephemeralPriv = hexToBytes(pendingHex);
    let bundle: Record<string, unknown>;
    try {
      bundle = await decryptLinkTransfer(envelope, ephemeralPriv);
    } finally {
      memzero(ephemeralPriv);
    }
    if (bundle['version'] !== 1) throw new Error('vault: unsupported link transfer');
    const userIdHex = reqString(bundle, 'userIdHex').toLowerCase();
    const userPubHex = reqString(bundle, 'userEd25519PublicKeyHex').toLowerCase();
    const cert = parseDeviceCertificate(bundle['certificate']);
    if (cert.deviceIdHex.toLowerCase() !== ownHex) throw new Error('vault: certificate is for a different device');
    if (cert.deviceEd25519PublicKeyHex.toLowerCase() !== bytesToHex(identity.ed25519.publicKey) ||
      cert.deviceX25519PublicKeyHex.toLowerCase() !== bytesToHex(identity.x25519.publicKey)) {
      throw new Error('vault: certificate keys do not match this device');
    }
    const now = Date.now();
    if (!(await verifyDeviceCertificate(cert, userPubHex, now))) {
      throw new Error('vault: device certificate verification failed');
    }
    const ownDevicesRaw = bundle['ownDevices'];
    if (!Array.isArray(ownDevicesRaw)) throw new Error('vault: invalid link transfer devices');
    const ownDevices: DeviceCertificate[] = [];
    for (const raw of ownDevicesRaw) {
      try {
        const parsed = parseDeviceCertificate(raw);
        if (await verifyDeviceCertificate(parsed, userPubHex, now)) ownDevices.push(parsed);
      } catch { /* skip malformed entries */ }
    }
    if (!ownDevices.some((c) => c.deviceIdHex.toLowerCase() === ownHex)) {
      throw new Error('vault: certificate missing from device list');
    }
    const revsRaw = bundle['revocations'] ?? [];
    const revocations: DeviceRevocation[] = [];
    if (Array.isArray(revsRaw)) {
      for (const raw of revsRaw) {
        try {
          const parsed = parseDeviceRevocation(raw);
          if (await verifyDeviceRevocation(parsed, userPubHex)) revocations.push(parsed);
        } catch { /* skip malformed entries */ }
      }
    }
    if (revocations.some((r) => r.deviceIdHex.toLowerCase() === ownHex)) {
      throw new Error('vault: this device certificate has been revoked');
    }

    // Merge the transferred directory (verifying every entry; bad ones skipped).
    const directory = await this.mergeVerifiedDirectory({}, bundle['directory'], now);
    directory[userIdHex] = { userEd25519PublicKeyHex: userPubHex, devices: ownDevices, revocations };

    const groups: Record<string, SignedGroupMetadata> = {};
    if (Array.isArray(bundle['groups'])) {
      for (const raw of bundle['groups'] as unknown[]) {
        try {
          const meta = parseSignedGroupMetadata(raw);
          if (await verifyGroupMetadata(meta)) groups[meta.groupIdHex.toLowerCase()] = meta;
        } catch { /* skip invalid group */ }
      }
    }

    ext.user = {
      userIdHex,
      userEd25519PublicKeyHex: userPubHex,
      userEd25519PrivateKeyHex: null,
      ownCertificate: cert,
    };
    ext.directory = directory;
    ext.groups = groups;
    ext.pendingLinkEphemeralPrivateKeyHex = null;
    await this.saveExt(ext);

    // Contacts (skipping the source device's self-contact entries).
    const ownDeviceIds = new Set(ownDevices.map((c) => c.deviceIdHex.toLowerCase()));
    let contactsImported = 0;
    let selfDisplayName: string | null = null;
    if (Array.isArray(bundle['contacts'])) {
      for (const raw of bundle['contacts'] as unknown[]) {
        if (typeof raw !== 'object' || raw === null) continue;
        const c = raw as Record<string, unknown>;
        const peerUserId = c['peerUserId'];
        const displayName = c['displayName'];
        if (typeof peerUserId !== 'string' || typeof displayName !== 'string') continue;
        if (ownDeviceIds.has(peerUserId.toLowerCase())) {
          if (selfDisplayName === null) selfDisplayName = displayName;
          continue;
        }
        await this.db.upsertContact({
          peerUserId,
          displayName,
          verified: c['verified'] === true,
          safetyNumber: typeof c['safetyNumber'] === 'string' ? c['safetyNumber'] : null,
        }).then(() => { contactsImported += 1; }).catch(() => undefined);
      }
    }
    const bundleName = bundle['displayName'];
    const selfName = (typeof bundleName === 'string' && bundleName.length > 0 ? bundleName : selfDisplayName) ?? 'You';
    await this.db.upsertContact({ peerUserId: ownHex, displayName: selfName }).catch(() => undefined);

    let conversationsImported = 0;
    if (Array.isArray(bundle['conversations'])) {
      for (const raw of bundle['conversations'] as unknown[]) {
        if (typeof raw !== 'object' || raw === null) continue;
        const c = raw as Record<string, unknown>;
        if (typeof c['id'] !== 'string' || typeof c['kind'] !== 'string') continue;
        if (ownDeviceIds.has(c['id'].toLowerCase()) && c['id'].toLowerCase() !== ownHex) {
          // Source device's self-conversation placeholder: skip.
          continue;
        }
        await this.db.upsertConversation({
          id: c['id'],
          kind: c['kind'],
          title: typeof c['title'] === 'string' ? c['title'] : null,
          lastMessagePreview: typeof c['lastMessagePreview'] === 'string' ? c['lastMessagePreview'] : null,
          unreadCount: 0,
          updatedAt: typeof c['updatedAt'] === 'number' ? c['updatedAt'] : undefined,
          lastMessageAt: typeof c['lastMessageAt'] === 'number' ? c['lastMessageAt'] : null,
        }).then(() => { conversationsImported += 1; }).catch(() => undefined);
      }
    }
    for (const meta of Object.values(groups)) {
      await this.db.upsertConversation({ id: meta.groupIdHex, kind: 'group', title: meta.name }).catch(() => undefined);
    }

    let messagesImported = 0;
    if (Array.isArray(bundle['messages'])) {
      for (const raw of bundle['messages'] as unknown[]) {
        if (typeof raw !== 'object' || raw === null) continue;
        const m = raw as Record<string, unknown>;
        if (typeof m['id'] !== 'string' || typeof m['conversationId'] !== 'string' ||
          typeof m['senderDeviceIdHex'] !== 'string' || typeof m['createdAt'] !== 'number' ||
          typeof m['kind'] !== 'string') continue;
        await this.db.putMessage({
          id: m['id'],
          conversationId: m['conversationId'],
          senderDeviceId: m['senderDeviceIdHex'],
          createdAt: m['createdAt'],
          status: 'delivered',
          kind: m['kind'],
          payload: m['payload'] ?? null,
        }).then(() => { messagesImported += 1; }).catch(() => undefined);
      }
    }

    const serverUrl = bundle['serverUrl'];
    if (typeof serverUrl === 'string' && serverUrl.length > 0) {
      await this.db.setSyncWatermark('serverUrl', serverUrl).catch(() => undefined);
    }
    const theme = bundle['theme'];
    if (theme === 'light' || theme === 'dark') {
      await this.db.setSyncWatermark('theme', theme).catch(() => undefined);
    }

    return {
      userIdHex,
      contactsImported,
      conversationsImported,
      messagesImported,
      groupsImported: Object.keys(groups).length,
    };
  }

  private parseGroupMembers(raw: unknown): Array<{ userIdHex: string; displayName: string }> {
    if (!Array.isArray(raw)) throw new Error('vault: invalid group members');
    return raw.map((entry) => {
      if (typeof entry !== 'object' || entry === null) throw new Error('vault: invalid group member');
      const m = entry as Record<string, unknown>;
      const userIdHex = m['userIdHex'];
      const displayName = m['displayName'];
      if (typeof userIdHex !== 'string' || typeof displayName !== 'string') {
        throw new Error('vault: invalid group member');
      }
      hexToBytes(userIdHex); // throws on malformed hex
      return { userIdHex: userIdHex.toLowerCase(), displayName };
    });
  }

  private async createGroupRpc(p: Record<string, unknown>): Promise<SignedGroupMetadata> {
    const { ext, user, identity } = await this.ensureUserStored();
    const priv = this.requireUserPrivateKey(user);
    const members = this.parseGroupMembers(p['members']);
    if (!members.some((m) => m.userIdHex.toLowerCase() === user.userIdHex.toLowerCase())) {
      const self = await this.db.getContact(bytesToHex(identity.deviceId)).catch(() => null);
      members.unshift({ userIdHex: user.userIdHex, displayName: self?.displayName ?? 'You' });
    }
    const meta = await createSignedGroupMetadata({
      creatorUserPrivateKey: priv,
      creatorUserPublicKey: hexToBytes(user.userEd25519PublicKeyHex),
      name: reqString(p, 'name'),
      members,
      createdAtMs: Date.now(),
    });
    memzero(priv);
    ext.groups[meta.groupIdHex.toLowerCase()] = meta;
    await this.saveExt(ext);
    await this.db.upsertConversation({ id: meta.groupIdHex, kind: 'group', title: meta.name }).catch(() => undefined);
    return meta;
  }

  private async getGroupRpc(p: Record<string, unknown>): Promise<SignedGroupMetadata | null> {
    const ext = await this.loadExt();
    return ext.groups[reqString(p, 'groupIdHex').toLowerCase()] ?? null;
  }

  private async putGroupRpc(p: Record<string, unknown>): Promise<SignedGroupMetadata> {
    const meta = parseSignedGroupMetadata(p['meta']);
    if (!(await verifyGroupMetadata(meta))) {
      throw new Error('vault: group metadata verification failed');
    }
    const ext = await this.loadExt();
    const key = meta.groupIdHex.toLowerCase();
    const existing = ext.groups[key];
    if (existing && (existing.creatorUserEd25519PublicKeyHex !== meta.creatorUserEd25519PublicKeyHex ||
        (existing.epoch === meta.epoch && existing.signatureHex !== meta.signatureHex))) {
      throw new Error('vault: conflicting group metadata');
    }
    if (existing?.epoch === meta.epoch && await this.db.getConversation(key)) return existing;
    if (existing !== undefined && existing.epoch > meta.epoch) {
      return existing; // anti-rollback: never downgrade epoch
    }
    ext.groups[key] = meta;
    await this.saveExt(ext);
    await this.db.upsertConversation({ id: meta.groupIdHex, kind: 'group', title: meta.name }).catch(() => undefined);
    return meta;
  }

  private async updateGroupMembershipRpc(p: Record<string, unknown>): Promise<SignedGroupMetadata> {
    const groupIdHex = reqString(p, 'groupIdHex').toLowerCase();
    const action = reqString(p, 'action');
    if (action !== 'add' && action !== 'remove') throw new Error('vault: invalid group action');
    const { ext, user } = await this.ensureUserStored();
    const meta = ext.groups[groupIdHex];
    if (meta === undefined) throw new Error('vault: group not found');
    if (meta.creatorUserIdHex.toLowerCase() !== user.userIdHex.toLowerCase()) {
      throw new Error('vault: only the group creator can change membership');
    }
    const priv = this.requireUserPrivateKey(user);
    const targetUserIdHex = reqString(p, 'userIdHex').toLowerCase();
    const unsigned = withMembershipChange(meta, action === 'add'
      ? { add: { userIdHex: targetUserIdHex, displayName: optString(p, 'displayName') ?? 'Member' } }
      : { removeUserIdHex: targetUserIdHex });
    const signed = await signGroupMetadata(unsigned, priv);
    memzero(priv);
    ext.groups[groupIdHex] = signed;
    await this.saveExt(ext);
    await this.db.upsertConversation({ id: signed.groupIdHex, kind: 'group', title: signed.name }).catch(() => undefined);
    return signed;
  }

  // --- zero-knowledge backup (Prompt 10) ---------------------------------------
  // The dedicated Backup Master Key never leaves this worker: it is sealed
  // under the vault master key in the identity extension (fast path) and
  // only ever derived from phrase/passphrase at creation/restore. Chunk
  // encryption/decryption and payload collection/application all happen
  // here; the main thread only moves sealed bytes through adapters.

  private async mergeVerifiedDirectory(
    existing: Record<string, UserDirectoryEntry>,
    rawDirectory: unknown,
    nowMs: number,
  ): Promise<Record<string, UserDirectoryEntry>> {
    const directory: Record<string, UserDirectoryEntry> = { ...existing };
    if (typeof rawDirectory !== 'object' || rawDirectory === null) return directory;
    for (const [uidRaw, rawEntry] of Object.entries(rawDirectory as Record<string, unknown>)) {
      if (typeof rawEntry !== 'object' || rawEntry === null) continue;
      const entryObj = rawEntry as Record<string, unknown>;
      const pub = entryObj['userEd25519PublicKeyHex'];
      if (typeof pub !== 'string') continue;
      const devices: DeviceCertificate[] = [];
      if (Array.isArray(entryObj['devices'])) {
        for (const raw of entryObj['devices'] as unknown[]) {
          try {
            const parsed = parseDeviceCertificate(raw);
            if (parsed.userIdHex.toLowerCase() === uidRaw.toLowerCase() &&
              (await verifyDeviceCertificate(parsed, pub, nowMs))) {
              devices.push(parsed);
            }
          } catch { /* skip */ }
        }
      }
      const revs: DeviceRevocation[] = [];
      if (Array.isArray(entryObj['revocations'])) {
        for (const raw of entryObj['revocations'] as unknown[]) {
          try {
            const parsed = parseDeviceRevocation(raw);
            if (await verifyDeviceRevocation(parsed, pub)) revs.push(parsed);
          } catch { /* skip */ }
        }
      }
      if (devices.length > 0) {
        directory[uidRaw.toLowerCase()] = { userEd25519PublicKeyHex: pub.toLowerCase(), devices, revocations: revs };
      }
    }
    return directory;
  }

  private async sealBackupKeyIntoExt(
    ext: IdentityExtension,
    key: Uint8Array,
    mode: StoredBackupState['mode'],
    saltHex: string | null,
  ): Promise<void> {
    const sealed = await seal(key, this.masterKey, BACKUP_KEY_AD);
    ext.backup = {
      mode,
      saltHex,
      sealedKeyHex: bytesToHex(concatBytes(sealed.nonce, sealed.ciphertext)),
    };
  }

  private async resolveBackupKey(): Promise<Uint8Array> {
    if (this.backupKeyCache !== null) return this.backupKeyCache;
    const ext = await this.loadExt();
    if (ext.backup === null) throw new Error('vault: no backup key configured');
    const packed = hexToBytes(ext.backup.sealedKeyHex);
    if (packed.length < 24) throw new Error('vault: corrupted backup key state');
    const key = await open(packed.subarray(24), packed.subarray(0, 24), this.masterKey, BACKUP_KEY_AD);
    this.backupKeyCache = key;
    return key;
  }

  private deriveKeyFromMnemonic(phrase: string): Uint8Array {
    const normalized = phrase.trim().toLowerCase().split(/\s+/).join(' ');
    try {
      if (!validateMnemonic(normalized, bip39English)) {
        throw new Error('backup: invalid recovery phrase');
      }
      return mnemonicToEntropy(normalized, bip39English);
    } catch (error) {
      if (error instanceof Error && error.message.startsWith('backup:')) throw error;
      throw new Error('backup: invalid recovery phrase');
    }
  }

  private async backupCreateRpc(p: Record<string, unknown>): Promise<{ mode: string; mnemonic?: string }> {
    const mode = reqString(p, 'mode');
    const ext = await this.loadExt();
    const S = await initSodium();
    if (mode === 'phrase') {
      const entropy = S.randombytes_buf(32);
      const mnemonic = entropyToMnemonic(entropy, bip39English);
      const key = entropy.slice();
      memzero(entropy);
      await this.sealBackupKeyIntoExt(ext, key, 'entropy', null);
      await this.saveExt(ext);
      this.backupKeyCache = key;
      return { mode: 'entropy', mnemonic };
    }
    if (mode === 'passphrase') {
      const passphrase = reqString(p, 'passphrase');
      if (passphrase.length < 8) throw new Error('backup: passphrase must be at least 8 characters');
      const salt = S.randombytes_buf(16);
      const key = await deriveBackupKey(passphrase, salt);
      const saltHex = bytesToHex(salt);
      memzero(salt);
      await this.sealBackupKeyIntoExt(ext, key, 'argon2id', saltHex);
      await this.saveExt(ext);
      this.backupKeyCache = key;
      return { mode: 'argon2id' };
    }
    throw new Error('vault: invalid backup mode');
  }

  private async backupKeyStatusRpc(): Promise<{ hasKey: boolean; mode: string | null; unlocked: boolean }> {
    const ext = await this.loadExt();
    return {
      hasKey: ext.backup !== null,
      mode: ext.backup?.mode ?? null,
      unlocked: this.backupKeyCache !== null || ext.backup !== null,
    };
  }

  private async backupShowMnemonicRpc(): Promise<{ mnemonic: string }> {
    const ext = await this.loadExt();
    if (ext.backup === null || ext.backup.mode !== 'entropy') {
      throw new Error('backup: no recovery phrase for passphrase backups');
    }
    const key = await this.resolveBackupKey();
    return { mnemonic: entropyToMnemonic(key, bip39English) };
  }

  private async keycheckBytesFor(key: Uint8Array, mode: StoredBackupState['mode'], saltHex: string | null): Promise<Uint8Array> {
    const sealed = await seal(utf8Encode(BACKUP_CANARY), key, BACKUP_CHECK_AD);
    const envelope = {
      v: 1,
      kdf: mode,
      saltHex,
      nonceHex: bytesToHex(sealed.nonce),
      ctHex: bytesToHex(sealed.ciphertext),
    };
    return utf8Encode(JSON.stringify(envelope));
  }

  private parseKeycheck(bytes: Uint8Array): { mode: StoredBackupState['mode']; saltHex: string | null; nonceHex: string; ctHex: string } {
    let obj: Record<string, unknown>;
    try {
      obj = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as Record<string, unknown>;
    } catch {
      throw new Error('backup: invalid keycheck');
    }
    if (obj['v'] !== 1 || (obj['kdf'] !== 'entropy' && obj['kdf'] !== 'argon2id')) {
      throw new Error('backup: invalid keycheck');
    }
    const nonceHex = obj['nonceHex'];
    const ctHex = obj['ctHex'];
    const saltHexRaw = obj['saltHex'];
    if (typeof nonceHex !== 'string' || typeof ctHex !== 'string' ||
      (saltHexRaw !== null && saltHexRaw !== undefined && typeof saltHexRaw !== 'string')) {
      throw new Error('backup: invalid keycheck');
    }
    return {
      mode: obj['kdf'] as StoredBackupState['mode'],
      saltHex: typeof saltHexRaw === 'string' ? saltHexRaw : null,
      nonceHex,
      ctHex,
    };
  }

  private async backupCreateKeyCheckRpc(): Promise<{ bytes: Uint8Array }> {
    const ext = await this.loadExt();
    if (ext.backup === null) throw new Error('vault: no backup key configured');
    const key = await this.resolveBackupKey();
    return { bytes: await this.keycheckBytesFor(key, ext.backup.mode, ext.backup.saltHex) };
  }

  private async backupVerifyKeyCheckRpc(p: Record<string, unknown>): Promise<{ ok: boolean; mode: string }> {
    const bytes = bytesParam(p, 'keycheckBytes', 'keycheckHex');
    const env = this.parseKeycheck(bytes);
    let key: Uint8Array;
    if (env.mode === 'argon2id') {
      if (env.saltHex === null) throw new Error('backup: invalid keycheck');
      key = await deriveBackupKey(reqString(p, 'passphrase'), hexToBytes(env.saltHex));
    } else {
      key = this.deriveKeyFromMnemonic(reqString(p, 'mnemonic'));
    }
    try {
      const opened = await open(hexToBytes(env.ctHex), hexToBytes(env.nonceHex), key, BACKUP_CHECK_AD);
      const text = new TextDecoder('utf-8', { fatal: true }).decode(opened);
      memzero(opened);
      if (text !== BACKUP_CANARY) throw new Error('backup: keycheck mismatch');
    } catch {
      memzero(key);
      throw new Error('backup: incorrect passphrase or recovery phrase');
    }
    const ext = await this.loadExt();
    await this.sealBackupKeyIntoExt(ext, key, env.mode, env.saltHex);
    await this.saveExt(ext);
    this.backupKeyCache = key;
    return { ok: true, mode: env.mode };
  }

  private async sealChunk(kind: string, plaintext: Uint8Array): Promise<Uint8Array> {
    const kindByte = BACKUP_KIND_BYTE[kind];
    if (kindByte === undefined) throw new Error('vault: invalid backup chunk kind');
    const header = concatBytes(BACKUP_CHUNK_MAGIC, new Uint8Array([1, kindByte]));
    const key = await this.resolveBackupKey();
    const sealed = await seal(plaintext, key, header);
    return concatBytes(header, sealed.nonce, sealed.ciphertext);
  }

  private async openChunk(bytes: Uint8Array): Promise<{ kind: string; plaintext: Uint8Array }> {
    if (bytes.length < 6 + 24 + 16) throw new Error('backup: invalid chunk');
    const header = bytes.subarray(0, 6);
    if (!BACKUP_CHUNK_MAGIC.every((b, i) => bytes[i] === b) || bytes[4] !== 1) {
      throw new Error('backup: invalid chunk');
    }
    const kind = BACKUP_KIND_NAME[bytes[5] as number];
    if (kind === undefined) throw new Error('backup: invalid chunk kind');
    const key = await this.resolveBackupKey();
    const plaintext = await open(bytes.subarray(30), bytes.subarray(6, 30), key, header.slice());
    return { kind, plaintext };
  }

  /** True when the sealed/cached backup key opens this keycheck canary. */
  private async backupKeycheckMatchesRpc(p: Record<string, unknown>): Promise<{ matches: boolean }> {
    try {
      const bytes = bytesParam(p, 'keycheckBytes', 'keycheckHex');
      const env = this.parseKeycheck(bytes);
      const key = await this.resolveBackupKey();
      const opened = await open(hexToBytes(env.ctHex), hexToBytes(env.nonceHex), key, BACKUP_CHECK_AD);
      const text = new TextDecoder('utf-8', { fatal: true }).decode(opened);
      memzero(opened);
      return { matches: text === BACKUP_CANARY };
    } catch {
      return { matches: false };
    }
  }

  private async backupEncryptChunkRpc(p: Record<string, unknown>): Promise<{ bytes: Uint8Array }> {
    const kind = reqString(p, 'kind');
    const plaintext = bytesParam(p, 'plaintext', 'plaintextHex');
    const bytes = await this.sealChunk(kind, plaintext);
    memzero(plaintext);
    return { bytes };
  }

  private async backupDecryptChunkRpc(p: Record<string, unknown>): Promise<{ kind: string; plaintext: Uint8Array }> {
    const bytes = bytesParam(p, 'bytes', 'bytesHex');
    return this.openChunk(bytes);
  }

  private parseBackupCursor(raw: string | null): { ts: number; id: string } {
    if (raw === null) return { ts: 0, id: '' };
    const sep = raw.indexOf(':');
    if (sep < 0) return { ts: 0, id: '' };
    const ts = Number(raw.slice(0, sep));
    return { ts: Number.isFinite(ts) ? ts : 0, id: raw.slice(sep + 1) };
  }

  private async collectDelta(includeMedia: boolean): Promise<{
    payload: Record<string, unknown>;
    cursor: string;
    mediaHashes: string[];
    messages: Awaited<ReturnType<VaultDatabase['listMessagesSince']>>;
    hasChanges: boolean;
  }> {
    const identity = await this.requireIdentity();
    const ext = await this.loadExt();
    const cursorRaw = await this.db.getSyncWatermark('backupCursor');
    const cursor = this.parseBackupCursor(cursorRaw);
    const messages = await this.db.listMessagesSince(cursor.ts, cursor.id, 500);
    const contacts = await this.db.listContacts();
    const conversations = await this.db.listConversations();
    const peerRecords = await this.db.listPeerDevices();
    const peerDevices = peerRecords.map((r) => ({
      deviceIdHex: r.deviceId,
      userId: r.userId,
      ed25519PubKeyHex: r.ed25519PubKeyHex,
    }));
    const payload: Record<string, unknown> = {
      version: 1,
      type: 'delta',
      deviceIdHex: bytesToHex(identity.deviceId),
      exportedAtMs: Date.now(),
      messages,
      contacts,
      conversations,
      peerDevices,
      groups: Object.values(ext.groups),
      directory: ext.directory,
    };
    const nextCursor = messages.length > 0
      ? `${(messages[messages.length - 1] as { createdAt: number }).createdAt}:${(messages[messages.length - 1] as { id: string }).id}`
      : (cursorRaw ?? '0:');
    const mediaHashes: string[] = [];
    if (includeMedia) {
      const seen = new Set<string>();
      for (const m of messages) {
        const rec = m.payload as Record<string, unknown> | null;
        const hash = rec !== null && typeof rec === 'object' ? rec['mediaHash'] : undefined;
        if (typeof hash === 'string' && hash.length > 0 && !seen.has(hash)) {
          seen.add(hash);
          mediaHashes.push(hash);
        }
      }
    }
    return { payload, cursor: nextCursor, mediaHashes, messages, hasChanges: messages.length > 0 || cursorRaw === null };
  }

  private async backupCollectDeltaRpc(p: Record<string, unknown>): Promise<{
    payload: Record<string, unknown>;
    cursor: string;
    mediaHashes: string[];
    hasChanges: boolean;
  }> {
    const collected = await this.collectDelta(optBoolean(p, 'includeMedia') ?? false);
    return {
      payload: collected.payload,
      cursor: collected.cursor,
      mediaHashes: collected.mediaHashes,
      hasChanges: collected.hasChanges,
    };
  }

  private async backupPendingEstimateRpc(p: Record<string, unknown>): Promise<{
    deltaBytes: number;
    mediaBytes: number;
    totalBytes: number;
    pendingMessages: number;
    hasChanges: boolean;
  }> {
    const includeMedia = optBoolean(p, 'includeMedia') ?? false;
    const collected = await this.collectDelta(includeMedia);
    const encoded = utf8Encode(JSON.stringify(collected.payload));
    const deltaBytes = encoded.length;
    memzero(encoded);
    let mediaBytes = 0;
    if (includeMedia) {
      for (const hash of collected.mediaHashes) {
        mediaBytes += (await this.mediaStore.sizeOf(hash).catch(() => null)) ?? 0;
      }
    }
    return {
      deltaBytes,
      mediaBytes,
      totalBytes: deltaBytes + mediaBytes,
      pendingMessages: collected.messages.length,
      hasChanges: collected.hasChanges,
    };
  }

  private async backupAllocateSeqRpc(p: Record<string, unknown>): Promise<{ seq: number; timestampMs: number }> {
    const current = Number.parseInt((await this.db.getSyncWatermark('backupSeq')) ?? '0', 10);
    const seq = (Number.isFinite(current) ? current : 0) + 1;
    await this.db.setSyncWatermark('backupSeq', String(seq));
    return { seq, timestampMs: Math.trunc(optNumber(p, 'timestampMs') ?? Date.now()) };
  }

  private async backupEncryptMediaRpc(p: Record<string, unknown>): Promise<{ bytes: Uint8Array }> {
    const hashHex = reqString(p, 'hashHex').toLowerCase();
    const plaintext = await this.mediaStore.get(hashHex);
    try {
      return { bytes: await this.sealChunk('media', plaintext) };
    } finally {
      memzero(plaintext);
    }
  }

  private async buildSnapshotPayload(): Promise<Record<string, unknown>> {
    const identity = await this.requireIdentity();
    const ext = await this.loadExt();
    const collected = await this.collectDelta(false);
    const allMessages = await this.db.listMessagesSince(0, '', 10000);
    return {
      version: 1,
      type: 'snapshot',
      deviceIdHex: bytesToHex(identity.deviceId),
      exportedAtMs: Date.now(),
      deviceIdentity: serializeIdentityObject(identity),
      user: ext.user,
      directory: ext.directory,
      groups: Object.values(ext.groups),
      contacts: collected.payload['contacts'],
      conversations: collected.payload['conversations'],
      peerDevices: collected.payload['peerDevices'],
      messages: allMessages,
      mediaHashes: await this.mediaStore.listHashes(),
    };
  }

  private async backupCreateSnapshotRpc(): Promise<{ payload: Record<string, unknown> }> {
    return { payload: await this.buildSnapshotPayload() };
  }

  private async applyStatePayload(
    payload: Record<string, unknown>,
    withIdentity: boolean,
  ): Promise<{ messages: number; contacts: number; conversations: number; groups: number; peerDevices: number; identityRestored: boolean }> {
    let identityRestored = false;
    if (withIdentity && payload['deviceIdentity'] !== undefined) {
      await this.db.saveIdentity(parseDeviceIdentityObject(payload['deviceIdentity']));
      identityRestored = true;
    }
    const ext = await this.loadExt();
    let extDirty = false;

    const rawUser = payload['user'];
    if (typeof rawUser === 'object' && rawUser !== null) {
      const u = rawUser as Record<string, unknown>;
      const userIdHex = u['userIdHex'];
      const pubHex = u['userEd25519PublicKeyHex'];
      const privHex = u['userEd25519PrivateKeyHex'];
      if (typeof userIdHex === 'string' && typeof pubHex === 'string' && /^[0-9a-fA-F]{64}$/.test(pubHex)) {
        const derived = await deriveUserId(hexToBytes(pubHex));
        if (bytesToHex(derived) === userIdHex.toLowerCase()) {
          let ownCertificate: DeviceCertificate | null = null;
          try {
            ownCertificate = u['ownCertificate'] != null ? parseDeviceCertificate(u['ownCertificate']) : null;
          } catch { ownCertificate = null; }
          ext.user = {
            userIdHex: userIdHex.toLowerCase(),
            userEd25519PublicKeyHex: pubHex.toLowerCase(),
            userEd25519PrivateKeyHex: typeof privHex === 'string' && /^[0-9a-fA-F]{128}$/.test(privHex) ? privHex.toLowerCase() : null,
            ownCertificate,
          };
          extDirty = true;
        }
      }
    }

    if (payload['directory'] !== undefined) {
      ext.directory = await this.mergeVerifiedDirectory(ext.directory, payload['directory'], Date.now());
      extDirty = true;
    }

    let groupsApplied = 0;
    if (Array.isArray(payload['groups'])) {
      for (const raw of payload['groups'] as unknown[]) {
        try {
          const meta = parseSignedGroupMetadata(raw);
          if (!(await verifyGroupMetadata(meta))) continue;
          const key = meta.groupIdHex.toLowerCase();
          const existing = ext.groups[key];
          if (existing === undefined || meta.epoch >= existing.epoch) {
            ext.groups[key] = meta;
            groupsApplied += 1;
          }
        } catch { /* skip invalid group */ }
      }
      if (groupsApplied > 0) extDirty = true;
    }
    if (extDirty) await this.saveExt(ext);

    let contactsApplied = 0;
    if (Array.isArray(payload['contacts'])) {
      for (const raw of payload['contacts'] as unknown[]) {
        if (typeof raw !== 'object' || raw === null) continue;
        const c = raw as Record<string, unknown>;
        if (typeof c['peerUserId'] !== 'string' || typeof c['displayName'] !== 'string') continue;
        await this.db.upsertContact({
          peerUserId: c['peerUserId'],
          displayName: c['displayName'],
          verified: c['verified'] === true,
          safetyNumber: typeof c['safetyNumber'] === 'string' ? c['safetyNumber'] : null,
        }).then(() => { contactsApplied += 1; }).catch(() => undefined);
      }
    }

    let conversationsApplied = 0;
    if (Array.isArray(payload['conversations'])) {
      for (const raw of payload['conversations'] as unknown[]) {
        if (typeof raw !== 'object' || raw === null) continue;
        const c = raw as Record<string, unknown>;
        if (typeof c['id'] !== 'string' || typeof c['kind'] !== 'string') continue;
        await this.db.upsertConversation({
          id: c['id'],
          kind: c['kind'],
          title: typeof c['title'] === 'string' ? c['title'] : null,
          lastMessagePreview: typeof c['lastMessagePreview'] === 'string' ? c['lastMessagePreview'] : null,
          unreadCount: typeof c['unreadCount'] === 'number' ? c['unreadCount'] : 0,
          updatedAt: typeof c['updatedAt'] === 'number' ? c['updatedAt'] : undefined,
          lastMessageAt: typeof c['lastMessageAt'] === 'number' ? c['lastMessageAt'] : null,
        }).then(() => { conversationsApplied += 1; }).catch(() => undefined);
      }
    }

    let peerDevicesApplied = 0;
    if (Array.isArray(payload['peerDevices'])) {
      for (const raw of payload['peerDevices'] as unknown[]) {
        if (typeof raw !== 'object' || raw === null) continue;
        const d = raw as Record<string, unknown>;
        const deviceIdHex = typeof d['deviceIdHex'] === 'string' ? d['deviceIdHex'] : d['deviceId'];
        if (typeof deviceIdHex !== 'string') continue;
        await this.db.upsertPeerDevice({
          deviceId: deviceIdHex,
          userId: typeof d['userId'] === 'string' ? d['userId'] : null,
          ed25519PubKeyHex: typeof d['ed25519PubKeyHex'] === 'string' ? d['ed25519PubKeyHex'] : null,
        }).then(() => { peerDevicesApplied += 1; }).catch(() => undefined);
      }
    }

    let messagesApplied = 0;
    if (Array.isArray(payload['messages'])) {
      for (const raw of payload['messages'] as unknown[]) {
        if (typeof raw !== 'object' || raw === null) continue;
        const m = raw as Record<string, unknown>;
        const senderDeviceId = typeof m['senderDeviceIdHex'] === 'string' ? m['senderDeviceIdHex'] : m['senderDeviceId'];
        if (typeof m['id'] !== 'string' || typeof m['conversationId'] !== 'string' ||
          typeof senderDeviceId !== 'string' || typeof m['createdAt'] !== 'number' ||
          typeof m['kind'] !== 'string') continue;
        await this.db.putMessage({
          id: m['id'],
          conversationId: m['conversationId'],
          senderDeviceId,
          createdAt: m['createdAt'],
          status: typeof m['status'] === 'string' ? m['status'] : 'delivered',
          kind: m['kind'],
          payload: m['payload'] ?? null,
        }).then(() => { messagesApplied += 1; }).catch(() => undefined);
      }
    }

    return {
      messages: messagesApplied,
      contacts: contactsApplied,
      conversations: conversationsApplied,
      groups: groupsApplied,
      peerDevices: peerDevicesApplied,
      identityRestored,
    };
  }

  private async backupDecryptAndApplyRpc(p: Record<string, unknown>): Promise<{
    kind: string;
    messages: number;
    contacts: number;
    conversations: number;
    groups: number;
    peerDevices: number;
    identityRestored: boolean;
  }> {
    const bytes = bytesParam(p, 'bytes', 'bytesHex');
    const applyAs = reqString(p, 'applyAs');
    const { kind, plaintext } = await this.openChunk(bytes);
    if (applyAs === 'log' && kind !== 'log') throw new Error('backup: snapshot chunk cannot apply as log');
    if (applyAs === 'snapshot' && kind !== 'snapshot') throw new Error('backup: log chunk cannot apply as snapshot');
    let payload: unknown;
    try {
      payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
    } catch {
      memzero(plaintext);
      throw new Error('backup: invalid chunk payload');
    }
    memzero(plaintext);
    if (typeof payload !== 'object' || payload === null) throw new Error('backup: invalid chunk payload');
    const obj = payload as Record<string, unknown>;
    if (obj['version'] !== 1) throw new Error('backup: unsupported chunk payload');
    if (applyAs === 'snapshot' && obj['type'] !== 'snapshot') throw new Error('backup: invalid snapshot payload');
    if (applyAs === 'log' && obj['type'] !== 'delta') throw new Error('backup: invalid delta payload');
    const counts = await this.applyStatePayload(obj, applyAs === 'snapshot');
    return { kind, ...counts };
  }

  private async backupDecryptAndImportMediaRpc(p: Record<string, unknown>): Promise<{ hashHex: string; size: number }> {
    const bytes = bytesParam(p, 'bytes', 'bytesHex');
    const expected = reqString(p, 'expectedHashHex').toLowerCase();
    const { kind, plaintext } = await this.openChunk(bytes);
    if (kind !== 'media') {
      memzero(plaintext);
      throw new Error('backup: chunk is not media');
    }
    const size = plaintext.length;
    const stored = await this.mediaStore.put(plaintext);
    memzero(plaintext);
    if (stored.hashHex !== expected) throw new Error('backup: media hash mismatch');
    return { hashHex: stored.hashHex, size };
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
          ...(header.groupIdHex !== undefined ? { groupIdHex: header.groupIdHex } : {}),
          ...(header.senderUserIdHex !== undefined ? { senderUserIdHex: header.senderUserIdHex } : {}),
          ...(header.peerUserIdHex !== undefined ? { peerUserIdHex: header.peerUserIdHex } : {}),
          ...(header.midHex !== undefined ? { midHex: header.midHex } : {}),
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
  backendPinStore?: import('../storage/backend').BackendPinStore;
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
        ...(this.options.backendPinStore !== undefined ? { backendPinStore: this.options.backendPinStore } : {}),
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
    const secret = p.passphrase ?? p.pin;
    try {
      await vault.unlockPasswordless();
      try {
        return vault.getMasterKey();
      } finally {
        vault.lock();
      }
    } catch {
      // Bug 1 (P0): NEVER generate a fresh master key over an existing
      // setup. The previous code created (and overwrote the wrap with) a
      // brand-new key on ANY transient unlock failure when the caller
      // passed create:true — orphaning the database sealed under the old
      // key and making every later open fail with VaultUnlockError
      // ("Could not unlock the local vault", permanently). Creation is
      // now gated on the store being verifiably empty.
      let hasSetup: boolean;
      try {
        hasSetup = await vault.hasAnySetup();
      } catch {
        // Cannot even probe the key store: fail closed, never create.
        throw new Error('vault: unable to unlock (key store unavailable)');
      }
      if (hasSetup) {
        if (secret !== undefined) {
          try {
            await vault.unlockWithPassphrase(secret);
            try {
              return vault.getMasterKey();
            } finally {
              vault.lock();
            }
          } catch {
            throw new Error('vault: unable to unlock (wrong passphrase/PIN?)');
          }
        }
        throw new Error('vault: unable to unlock (passwordless unlock failed)');
      }
      // Truly first-run on this origin: safe to create.
      if (p.create !== true) {
        throw new Error('vault: unable to unlock (no passwordless key, passphrase required)');
      }
      const created = await KeyVault.create({
        store,
        ...(this.options.keyringHook !== undefined ? { keyringHook: this.options.keyringHook } : {}),
        ...(secret !== undefined ? { passphrase: secret } : {}),
      });
      try {
        return created.getMasterKey();
      } finally {
        created.lock();
      }
    }
  }

  /**
   * Local-vault reset (Bug 1 escape hatch): close the service, then wipe
   * the keyvault wrap, the vault database(s), the backend pin, and OPFS
   * media/pool directories — best-effort per store so one failing store
   * never blocks the rest. After reset, the next init({create:true})
   * legitimately creates a fresh vault. No secrets are logged.
   */
  async resetVault(): Promise<{ ok: true }> {
    await this.close().catch(() => undefined);
    const store = this.options.keyVaultStore ?? new IdbKeyVaultStore();
    try {
      if (typeof store.clearAll === 'function') {
        await store.clearAll();
      } else {
        for (const key of KEYVAULT_METADATA_KEYS) {
          await store.deleteMetadata(key).catch(() => undefined);
        }
        await store.clearCryptoKey().catch(() => undefined);
      }
    } catch {
      // continue wiping the remaining stores
    }
    if (this.options.backend !== undefined) {
      await this.options.backend.clearAll?.().catch(() => undefined);
    } else if (typeof indexedDB !== 'undefined') {
      for (const name of ['nullwire-vault-db', 'nullwire-backend-pin']) {
        await deleteIndexedDatabase(name).catch(() => undefined);
      }
    }
    if (this.options.mediaBackend !== undefined) {
      const names = await this.options.mediaBackend.list().catch(() => [] as string[]);
      for (const name of names) {
        await this.options.mediaBackend.delete(name).catch(() => undefined);
      }
    } else if (typeof indexedDB !== 'undefined') {
      await deleteIndexedDatabase('nullwire-media').catch(() => undefined);
    }
    try {
      const nav = (globalThis as { navigator?: Navigator }).navigator;
      if (typeof nav?.storage?.getDirectory === 'function') {
        const root = await nav.storage.getDirectory();
        for (const entry of ['nullwire-sahpool', 'media'] as const) {
          await root.removeEntry(entry, { recursive: true }).catch(() => undefined);
        }
      }
    } catch {
      // OPFS unavailable: nothing to wipe there.
    }
    return { ok: true };
  }

  async handle(method: string, params: unknown): Promise<unknown> {
    if (method === 'init') {
      return this.init(params);
    }
    if (method === 'close') {
      await this.close();
      return { ok: true };
    }
    if (method === 'resetVault') {
      return this.resetVault();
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
