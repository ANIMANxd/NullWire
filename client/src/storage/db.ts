/**
 * Encrypted local vault database (Prompt 04).
 *
 * Architecture: `VaultDatabase` implements the typed, encrypted data
 * layer over a raw record backend (backend.ts). Sensitive fields are
 * sealed with the Local Storage Master Key (XChaCha20-Poly1305) with
 * AD binding `table:key`, so rows cannot be swapped or spliced, and
 * plaintext content (message text, contact display names, conversation
 * titles/previews, identity private keys, peer session state, outbox
 * frames) never appears in raw storage — a property the plaintext-leak
 * audit test proves against `rawDump()`. Non-sensitive query columns
 * (ids, timestamps, status, counts, public keys, safety numbers) stay
 * readable so pagination/indexing work without decryption.
 *
 * Backend selection (`resolveBackend`): SQLite-WASM via the
 * `opfs-sahpool` VFS where OPFS is available (worker context — no
 * COOP/COEP headers), then IndexedDB, then in-memory (Node/Vitest).
 * Single-tab coordination uses the Web Locks API (`nullwire-vault-lock`,
 * `ifAvailable`): a second tab's open fails cleanly with
 * {@link VaultLockError} instead of corrupting state / SQLITE_BUSY.
 *
 * Migrations are versioned and idempotent (`schema_migrations` rows);
 * the SQLite backend additionally executes the full domain DDL below.
 */

import { open, seal } from '../crypto/aead';
import { assertLength, bytesToHex, compareBytes, concatBytes, hexToBytes, utf8Encode } from '../crypto/bytes';
import type { DeviceIdentity } from '../crypto/identity';
import type { DeviceCertificate, DeviceRevocation } from '../crypto/deviceLink';
import type { SignedGroupMetadata } from '../crypto/group';
import { memzero } from '../crypto/kdf';
import { initSodium } from '../crypto/sodium';
import {
  IdbBackend,
  IdbBackendPinStore,
  MemoryBackend,
  SqliteOpfsBackend,
  isTransientBackendError,
  type BackendPinStore,
  type RawBackend,
  type RawRecord,
} from './backend';

export { isTransientBackendError };

export const VAULT_DB_NAME = 'nullwire-vault';
export const VAULT_LOCK_NAME = 'nullwire-vault-lock';
export const DEFAULT_PAGE_SIZE = 30;

export const VAULT_TABLES = [
  'schema_migrations',
  'identity_state',
  'contacts',
  'peer_devices',
  'conversations',
  'messages',
  'outbox',
  'sync_state',
  'call_logs',
] as const;

/** Domain DDL (executed by the SQLite backend; idempotent). */
export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS identity_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  encrypted_blob TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS contacts (
  peer_user_id TEXT PRIMARY KEY,
  display_name_enc TEXT,
  verified INTEGER NOT NULL DEFAULT 0,
  safety_number TEXT,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS peer_devices (
  device_id TEXT PRIMARY KEY,
  user_id TEXT,
  ed25519_pubkey TEXT,
  session_state_enc TEXT,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS conversations (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  title_enc TEXT,
  last_message_preview_enc TEXT,
  unread_count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  last_message_at INTEGER
);
CREATE TABLE IF NOT EXISTS messages (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  sender_device_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  status TEXT NOT NULL,
  kind TEXT NOT NULL,
  ciphertext_payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_conversation_created
  ON messages (conversation_id, created_at DESC, id DESC);
CREATE TABLE IF NOT EXISTS outbox (
  id TEXT PRIMARY KEY,
  conversation_id TEXT,
  frame_enc TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER
);
CREATE TABLE IF NOT EXISTS sync_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS call_logs (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  ciphertext_payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_call_logs_conversation_created
  ON call_logs (conversation_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_call_logs_created
  ON call_logs (created_at DESC, id DESC);`;

interface Migration {
  version: number;
  name: string;
}

const MIGRATIONS: readonly Migration[] = [
  { version: 1, name: 'core-schema' },
  // Bug 4: encrypted call logs. Idempotent on every reopen (existing
  // vaults gain the row + table/store without touching other data).
  { version: 2, name: 'call-logs' },
];

const ROW_AD_PREFIX = 'NullWire-v1-Row:';
const VAULT_MAGIC = 'NullWireVaultV1';

export class VaultLockError extends Error {
  constructor(message = 'vault: already open in another tab') {
    super(message);
    this.name = 'VaultLockError';
  }
}

export class VaultUnlockError extends Error {
  constructor(message = 'vault: unable to unlock with the provided master key') {
    super(message);
    this.name = 'VaultUnlockError';
  }
}

/** The pinned OPFS/SQLite backend stayed busy across all open retries
 *  (previous worker still holding sync access handles). The UI maps this
 *  to the actionable `ERR_OPFS_HANDLE` diagnostic (Bug 1). */
export class BackendBusyError extends Error {
  constructor(message = 'vault: backend busy — OPFS access handle unavailable') {
    super(message);
    this.name = 'BackendBusyError';
  }
}

/** Minimal structural Web Locks surface (injectable for tests). */
export interface LockLike {
  readonly name: string;
}

export interface LockManagerLike {
  request(
    name: string,
    options: { mode: 'exclusive'; ifAvailable?: boolean },
    callback: (lock: LockLike | null) => Promise<unknown>,
  ): Promise<unknown>;
}

export interface VaultDatabaseOptions {
  masterKey: Uint8Array;
  backend?: RawBackend;
  lockManager?: LockManagerLike | null;
  now?: () => number;
  /** Backend-pin persistence seam (tests); defaults to the IDB pin store. */
  backendPinStore?: BackendPinStore;
  /** Open-retry backoff in ms (tests may shrink it); default 200ms x8. */
  retryDelayMs?: number;
}

// --- record types ---------------------------------------------------------------

export interface ContactInput {
  peerUserId: string;
  displayName: string;
  verified?: boolean;
  safetyNumber?: string | null;
}

export interface ContactRecord {
  peerUserId: string;
  displayName: string;
  verified: boolean;
  safetyNumber: string | null;
  updatedAt: number;
}

export interface PeerDeviceInput {
  deviceId: string;
  userId?: string | null;
  ed25519PubKeyHex?: string | null;
  sessionStateEnc?: Uint8Array | null;
}

export interface PeerDeviceRecord {
  deviceId: string;
  userId: string | null;
  ed25519PubKeyHex: string | null;
  /** Packed nonce(24B)‖ciphertext of the encrypted ratchet session. */
  sessionStateEnc: Uint8Array | null;
  updatedAt: number;
}

export interface ConversationInput {
  id: string;
  kind: string;
  title?: string | null;
  lastMessagePreview?: string | null;
  unreadCount?: number;
  updatedAt?: number;
  lastMessageAt?: number | null;
}

export interface ConversationRecord {
  id: string;
  kind: string;
  title: string | null;
  lastMessagePreview: string | null;
  unreadCount: number;
  updatedAt: number;
  lastMessageAt: number | null;
}

export type MessageStatus = 'queued' | 'sent' | 'delivered' | 'failed' | (string & {});

export interface MessageInput {
  id: string;
  conversationId: string;
  senderDeviceId: string;
  createdAt: number;
  status: MessageStatus;
  kind: string;
  /** Sensitive payload (text/media metadata); always encrypted at rest. */
  payload: unknown;
}

export interface MessageRecord {
  id: string;
  conversationId: string;
  senderDeviceId: string;
  createdAt: number;
  status: MessageStatus;
  kind: string;
  payload: unknown;
}

export interface OutboxRecord {
  id: string;
  conversationId: string | null;
  frame: Uint8Array;
  createdAt: number;
  attempts: number;
  nextAttemptAt: number | null;
}

// --- call logs (Bug 4: encrypted at rest like message payloads) ----------------

export type CallMediaType = 'voice' | 'video';
export type CallDirection = 'outgoing' | 'incoming';
export type CallOutcome = 'completed' | 'missed' | 'declined' | 'failed';

export interface CallLogInput {
  id: string;
  conversationId: string;
  peerUserId: string;
  mediaType: CallMediaType;
  direction: CallDirection;
  outcome: CallOutcome;
  durationSec: number;
  createdAt: number;
}

export type CallLogRecord = CallLogInput;

// --- multi-device / group extension (Prompt 09, sealed inside identity_state) ---

export interface StoredUserIdentity {
  userIdHex: string;
  userEd25519PublicKeyHex: string;
  /** Present only on the primary device that holds the User master key. */
  userEd25519PrivateKeyHex: string | null;
  ownCertificate: DeviceCertificate | null;
}

export interface UserDirectoryEntry {
  userEd25519PublicKeyHex: string;
  devices: DeviceCertificate[];
  revocations: DeviceRevocation[];
}

export interface StoredBackupState {
  /** 'entropy' = 24-word recovery phrase encodes the key; 'argon2id' = passphrase-derived. */
  mode: 'entropy' | 'argon2id';
  saltHex: string | null;
  /** Backup master key sealed under the vault master key (nonce‖ct hex). */
  sealedKeyHex: string;
}

export interface IdentityExtension {
  user: StoredUserIdentity | null;
  /** userIdHex → certified device set for that user (self + contacts). */
  directory: Record<string, UserDirectoryEntry>;
  /** groupIdHex → signed group metadata. */
  groups: Record<string, SignedGroupMetadata>;
  pendingLinkEphemeralPrivateKeyHex: string | null;
  /** Backup key custody (Prompt 10); null until a backup key is created/adopted. */
  backup: StoredBackupState | null;
}

export function emptyIdentityExtension(): IdentityExtension {
  return { user: null, directory: {}, groups: {}, pendingLinkEphemeralPrivateKeyHex: null, backup: null };
}

// --- backend resolution ------------------------------------------------------------

function hasOpfs(): boolean {
  const nav = (globalThis as { navigator?: { storage?: { getDirectory?: unknown } } }).navigator;
  return typeof nav?.storage?.getDirectory === 'function';
}

function hasIndexedDb(): boolean {
  return typeof (globalThis as { indexedDB?: unknown }).indexedDB === 'object' && (globalThis as { indexedDB?: unknown }).indexedDB !== undefined && (globalThis as { indexedDB?: unknown }).indexedDB !== null;
}

/**
 * Resolve the raw backend: explicit override → SQLite/opfs-sahpool
 * (attempted where OPFS exists; failure falls through) → IndexedDB →
 * in-memory. Exported for tests/diagnostics; `kind` is surfaced by
 * {@link VaultDatabase.backendKind}.
 */
async function trySqliteOpfsBackend(): Promise<SqliteOpfsBackend> {
  const backend = new SqliteOpfsBackend();
  try {
    await backend.init(VAULT_TABLES, SCHEMA_SQL);
    return backend;
  } catch (error) {
    // Release any partially-acquired sync access handles before the
    // caller decides (retry vs. fallback) — leaking them poisoned the
    // next attempt within the same worker (Bug 1 root cause).
    await backend.close().catch(() => undefined);
    throw error;
  }
}

export async function resolveBackend(
  explicit?: RawBackend,
  options: { pinStore?: BackendPinStore } = {},
): Promise<RawBackend> {
  if (explicit !== undefined) {
    return explicit;
  }
  const pinStore: BackendPinStore = options.pinStore ?? new IdbBackendPinStore();
  const pin = hasIndexedDb() ? await pinStore.get().catch(() => null) : null;
  const inWorker = typeof (globalThis as { WorkerGlobalScope?: unknown }).WorkerGlobalScope !== 'undefined'
    || typeof (globalThis as { DedicatedWorkerGlobalScope?: unknown }).DedicatedWorkerGlobalScope !== 'undefined';
  const canTrySqlite = hasOpfs() && inWorker;

  if (pin === 'indexeddb') {
    // Pinned at first open: never re-attempt OPFS (the vault lives in IDB).
    return new IdbBackend(VAULT_DB_NAME);
  }
  if (pin === 'sqlite-opfs') {
    // Pinned: the vault lives in OPFS. Transient busy errors propagate to
    // VaultDatabase.open's retry loop; a permanent failure fails LOUDLY
    // instead of silently opening a different, empty IDB vault.
    if (!canTrySqlite) {
      throw new BackendBusyError('vault: backend busy — pinned OPFS backend unavailable in this context');
    }
    return trySqliteOpfsBackend();
  }

  // First ever open on this origin: decide once, then pin the choice.
  if (canTrySqlite) {
    try {
      const backend = await trySqliteOpfsBackend();
      await pinStore.set('sqlite-opfs');
      return backend;
    } catch (error) {
      if (isTransientBackendError(error)) {
        // Previous worker still releasing handles: let VaultDatabase.open
        // retry (bounded) instead of flipping to the IDB backend.
        throw error;
      }
      // Permanent SAHPool unavailability (private mode, older Safari):
      // fall through to IndexedDB and pin that choice (Bug 1 fix 3).
    }
  }
  if (hasIndexedDb()) {
    await pinStore.set('indexeddb');
    return new IdbBackend(VAULT_DB_NAME);
  }
  return new MemoryBackend();
}

function defaultLockManager(): LockManagerLike | null {
  const nav = (globalThis as { navigator?: { locks?: LockManagerLike } }).navigator;
  return nav?.locks ?? null;
}

// --- VaultDatabase -------------------------------------------------------------------

export class VaultDatabase {
  readonly backendKind: RawBackend['kind'];
  private masterKey: Uint8Array;
  private backend: RawBackend;
  private lockManager: LockManagerLike | null;
  private now: () => number;
  private releaseLock: (() => void) | null = null;
  private lockHeld: Promise<unknown> | null = null;
  private closed = false;

  private constructor(options: VaultDatabaseOptions, backend: RawBackend) {
    assertLength(options.masterKey, 32, 'vault master key');
    this.masterKey = options.masterKey.slice();
    this.backend = backend;
    this.backendKind = backend.kind;
    this.lockManager = options.lockManager === undefined ? defaultLockManager() : options.lockManager;
    this.now = options.now ?? (() => Date.now());
  }

  /**
   * Open (initialising/migrating if needed) and unlock-verify the vault.
   * Reopening an existing vault with a wrong master key fails cleanly
   * with {@link VaultUnlockError}.
   */
  static async open(options: VaultDatabaseOptions): Promise<VaultDatabase> {
    // Retry with a growing backoff (10 attempts over ~5s) when another
    // instance (usually the previous page's still-terminating worker
    // after a reload/close+reopen) momentarily holds the vault lock /
    // OPFS access handle. Slow phones can take several seconds to
    // release SAHPool handles (field report: ERR_OPFS_HANDLE on Android
    // reopen), so the earlier flat 8x200ms budget was too tight. A
    // genuinely open second tab still fails cleanly with VaultLockError
    // after the retries. Crucially, any backend opened by a failed
    // attempt is CLOSED before the next attempt: the previous loop
    // leaked SAHPool sync access handles, so every retry collided with
    // its own leaked handle and silently flipped to IndexedDB.
    const backoffMs = [200, 250, 350, 450, 550, 700, 850, 1000, 1200];
    const attempts = backoffMs.length + 1;
    let lastError: unknown = null;
    for (let attempt = 0; attempt < attempts; attempt++) {
      let backend: RawBackend | undefined;
      try {
        backend = await resolveBackend(options.backend, {
          ...(options.backendPinStore !== undefined ? { pinStore: options.backendPinStore } : {}),
        });
        const db = new VaultDatabase(options, backend);
        await db.initialize();
        return db;
      } catch (error) {
        lastError = error;
        if (backend !== undefined) {
          await backend.close().catch(() => undefined);
        }
        const retryable = error instanceof VaultLockError || isTransientBackendError(error);
        if (!retryable) throw error;
        if (attempt === attempts - 1) {
          throw error instanceof VaultLockError ? error : new BackendBusyError();
        }
        const delayMs = options.retryDelayMs ?? backoffMs[attempt] ?? 1200;
        if (delayMs > 0) {
          await new Promise((resolve) => setTimeout(resolve, delayMs));
        }
      }
    }
    throw lastError;
  }

  private async initialize(): Promise<void> {
    const init = async (): Promise<void> => {
      await this.backend.init(VAULT_TABLES, SCHEMA_SQL);
      try {
        await this.runMigrations();
      } catch (error) {
        // Stable, secret-free tag so the unlock error screen can show
        // ERR_MIGRATION instead of a generic failure (Bug 1 fix 4).
        throw new Error(`vault: migration failed (${error instanceof Error ? error.name : 'error'})`);
      }
      await this.verifyOrInitialize();
    };
    if (this.lockManager === null) {
      await init();
      return;
    }
    let signalInit!: (error?: unknown) => void;
    const initSettled = new Promise<void>((resolve, reject) => {
      signalInit = (error) => (error === undefined ? resolve() : reject(error));
    });
    const closedGate = new Promise<void>((resolve) => {
      this.releaseLock = resolve;
    });
    const lockHeld = this.lockManager.request(
      VAULT_LOCK_NAME,
      { mode: 'exclusive', ifAvailable: true },
      async (lock) => {
        if (lock === null) {
          const error = new VaultLockError();
          signalInit(error);
          throw error;
        }
        try {
          await init();
          signalInit();
        } catch (error) {
          signalInit(error);
          throw error;
        }
        await closedGate; // hold the lock until close()
      },
    );
    // The lock promise settles at close(); init errors are reported via
    // initSettled. If request() itself rejects before the callback ever
    // runs (lock backend failure), propagate that too — otherwise
    // initSettled would never settle and open() would hang forever.
    // close() awaits lockHeld so a subsequent open in the same context
    // deterministically sees the lock released.
    this.lockHeld = lockHeld;
    lockHeld.catch((error: unknown) => {
      signalInit(error);
    });
    await initSettled;
  }

  async close(): Promise<void> {
    if (this.closed) {
      return;
    }
    this.closed = true;
    const release = this.releaseLock;
    this.releaseLock = null;
    release?.();
    if (this.lockHeld !== null) {
      await this.lockHeld.catch(() => undefined);
      this.lockHeld = null;
    }
    await this.backend.close();
    memzero(this.masterKey);
  }

  private async runMigrations(): Promise<void> {
    const applied = new Set<number>();
    for (const row of await this.backend.scan('schema_migrations')) {
      const version = row.record['version'];
      if (typeof version === 'number') {
        applied.add(version);
      }
    }
    for (const migration of MIGRATIONS) {
      if (!applied.has(migration.version)) {
        await this.backend.put('schema_migrations', String(migration.version), {
          version: migration.version,
          name: migration.name,
          applied_at: this.now(),
        });
      }
    }
  }

  private async verifyOrInitialize(): Promise<void> {
    const existing = await this.backend.get('identity_state', '1');
    if (existing !== null) {
      // Must decrypt with this master key, independent of whether an
      // identity has been saved yet (the probe row has the same shape).
      try {
        const text = await this.decryptText('identity_state', '1', String(existing['encrypted_blob']));
        const parsed = JSON.parse(text) as { magic?: unknown };
        if (parsed.magic !== VAULT_MAGIC) {
          throw new VaultUnlockError();
        }
      } catch (error) {
        if (error instanceof VaultUnlockError) {
          throw error;
        }
        throw new VaultUnlockError();
      }
      return;
    }
    const blob = await this.encryptText(
      'identity_state',
      '1',
      JSON.stringify({ magic: VAULT_MAGIC, createdAt: this.now() }),
    );
    await this.backend.put('identity_state', '1', {
      id: 1,
      encrypted_blob: blob,
      updated_at: this.now(),
    });
  }

  // --- row encryption helpers -------------------------------------------------------

  private rowAd(table: string, key: string): Uint8Array {
    return utf8Encode(`${ROW_AD_PREFIX}${table}:${key}`);
  }

  private async encryptBytes(table: string, key: string, plaintext: Uint8Array): Promise<string> {
    const sealed = await seal(plaintext, this.masterKey, this.rowAd(table, key));
    return bytesToHex(concatBytes(sealed.nonce, sealed.ciphertext));
  }

  private async decryptBytes(table: string, key: string, hex: string): Promise<Uint8Array> {
    const packed = hexToBytes(hex);
    if (packed.length < 24) {
      throw new VaultUnlockError('vault: corrupted encrypted row');
    }
    return open(packed.subarray(24), packed.subarray(0, 24), this.masterKey, this.rowAd(table, key));
  }

  private async encryptText(table: string, key: string, text: string): Promise<string> {
    return this.encryptBytes(table, key, utf8Encode(text));
  }

  private async decryptText(table: string, key: string, hex: string): Promise<string> {
    const bytes = await this.decryptBytes(table, key, hex);
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } finally {
      memzero(bytes);
    }
  }

  private async encryptJson(table: string, key: string, value: unknown): Promise<string> {
    return this.encryptText(table, key, JSON.stringify(value));
  }

  private async decryptJson<T>(table: string, key: string, hex: string): Promise<T> {
    return JSON.parse(await this.decryptText(table, key, hex)) as T;
  }

  // --- identity -----------------------------------------------------------------------

  /**
   * Read the raw decrypted identity blob object (device fields plus any
   * Prompt 09 extension fields), or null when no row/probe decrypts.
   */
  private async readIdentityRaw(): Promise<Record<string, unknown> | null> {
    const row = await this.backend.get('identity_state', '1');
    if (row === null) return null;
    try {
      return await this.decryptJson<Record<string, unknown>>('identity_state', '1', String(row['encrypted_blob']));
    } catch {
      return null;
    }
  }

  async saveIdentity(identity: DeviceIdentity): Promise<void> {
    // Preserve the Prompt 09 extension (user identity, device directory,
    // groups, pending link ephemeral) across device-identity re-saves
    // (prekey replenishment / OPK consumption rewrite this blob).
    const existingRaw = await this.readIdentityRaw();
    const preserved: Record<string, unknown> = {};
    if (existingRaw !== null) {
      for (const key of ['user', 'directory', 'groups', 'pendingLinkEphemeralPrivateKeyHex', 'backup']) {
        if (key in existingRaw) preserved[key] = existingRaw[key];
      }
    }
    const serialized = {
      ...preserved,
      magic: VAULT_MAGIC,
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
    const blob = await this.encryptJson('identity_state', '1', serialized);
    await this.backend.put('identity_state', '1', {
      id: 1,
      encrypted_blob: blob,
      updated_at: this.now(),
    });
  }

  async loadIdentity(): Promise<DeviceIdentity | null> {
    const row = await this.backend.get('identity_state', '1');
    if (row === null) {
      return null;
    }
    const parsed = await this.decryptJson<{
      magic?: string;
      deviceIdHex?: string;
      ed25519?: { publicKeyHex: string; privateKeyHex: string };
      x25519?: { publicKeyHex: string; privateKeyHex: string };
      signedPreKey?: { publicKeyHex: string; privateKeyHex: string; signatureHex: string };
      oneTimePreKeys?: Array<{ keyIdHex: string; publicKeyHex: string; privateKeyHex: string }>;
    }>('identity_state', '1', String(row['encrypted_blob']));
    if (parsed.magic !== VAULT_MAGIC || parsed.ed25519 === undefined || parsed.x25519 === undefined || parsed.signedPreKey === undefined) {
      return null; // probe-only row (no identity saved yet)
    }
    return {
      deviceId: hexToBytes(parsed.deviceIdHex ?? ''),
      ed25519: {
        publicKey: hexToBytes(parsed.ed25519.publicKeyHex),
        privateKey: hexToBytes(parsed.ed25519.privateKeyHex),
      },
      x25519: {
        publicKey: hexToBytes(parsed.x25519.publicKeyHex),
        privateKey: hexToBytes(parsed.x25519.privateKeyHex),
      },
      signedPreKey: {
        publicKey: hexToBytes(parsed.signedPreKey.publicKeyHex),
        privateKey: hexToBytes(parsed.signedPreKey.privateKeyHex),
        signature: hexToBytes(parsed.signedPreKey.signatureHex),
      },
      oneTimePreKeys: (parsed.oneTimePreKeys ?? []).map((opk) => ({
        keyId: hexToBytes(opk.keyIdHex),
        publicKey: hexToBytes(opk.publicKeyHex),
        privateKey: hexToBytes(opk.privateKeyHex),
      })),
    };
  }

  /**
   * Load the Prompt 09 extension (user identity / device directory /
   * groups) from the sealed identity blob. Absent fields default empty;
   * the extension never contains plaintext device keys beyond the stored
   * (already-sealed-blob) user private key on the primary device.
   */
  async loadIdentityExtension(): Promise<IdentityExtension> {
    const raw = await this.readIdentityRaw();
    if (raw === null) return emptyIdentityExtension();
    const directory =
      typeof raw['directory'] === 'object' && raw['directory'] !== null
        ? (raw['directory'] as Record<string, UserDirectoryEntry>)
        : {};
    const groups =
      typeof raw['groups'] === 'object' && raw['groups'] !== null
        ? (raw['groups'] as Record<string, SignedGroupMetadata>)
        : {};
    const user =
      typeof raw['user'] === 'object' && raw['user'] !== null
        ? (raw['user'] as StoredUserIdentity)
        : null;
    const pending = raw['pendingLinkEphemeralPrivateKeyHex'];
    const backupRaw = raw['backup'];
    const backup =
      typeof backupRaw === 'object' && backupRaw !== null &&
      ((backupRaw as StoredBackupState).mode === 'entropy' || (backupRaw as StoredBackupState).mode === 'argon2id') &&
      typeof (backupRaw as StoredBackupState).sealedKeyHex === 'string'
        ? (backupRaw as StoredBackupState)
        : null;
    return {
      user,
      directory,
      groups,
      pendingLinkEphemeralPrivateKeyHex: typeof pending === 'string' ? pending : null,
      backup,
    };
  }

  /** Replace the Prompt 09 extension fields, preserving device identity fields. */
  async saveIdentityExtension(ext: IdentityExtension): Promise<void> {
    const raw = await this.readIdentityRaw();
    if (raw === null || raw['magic'] !== VAULT_MAGIC || raw['ed25519'] === undefined) {
      throw new Error('vault: identity not initialized');
    }
    raw['user'] = ext.user;
    raw['directory'] = ext.directory;
    raw['groups'] = ext.groups;
    raw['pendingLinkEphemeralPrivateKeyHex'] = ext.pendingLinkEphemeralPrivateKeyHex;
    raw['backup'] = ext.backup;
    const blob = await this.encryptJson('identity_state', '1', raw);
    await this.backend.put('identity_state', '1', {
      id: 1,
      encrypted_blob: blob,
      updated_at: this.now(),
    });
  }

  // --- contacts -------------------------------------------------------------------------

  async upsertContact(input: ContactInput): Promise<ContactRecord> {
    const existing = await this.backend.get('contacts', input.peerUserId);
    const displayNameEnc = await this.encryptText('contacts', input.peerUserId, input.displayName);
    const record: RawRecord = {
      peer_user_id: input.peerUserId,
      display_name_enc: displayNameEnc,
      verified: input.verified ?? (existing?.['verified'] === 1 ? true : false) ? 1 : 0,
      safety_number: input.safetyNumber === undefined ? (existing?.['safety_number'] as string | null) ?? null : input.safetyNumber,
      updated_at: this.now(),
    };
    await this.backend.put('contacts', input.peerUserId, record);
    return {
      peerUserId: input.peerUserId,
      displayName: input.displayName,
      verified: record['verified'] === 1,
      safetyNumber: record['safety_number'] as string | null,
      updatedAt: record['updated_at'] as number,
    };
  }

  async getContact(peerUserId: string): Promise<ContactRecord | null> {
    const row = await this.backend.get('contacts', peerUserId);
    if (row === null) {
      return null;
    }
    return this.contactFromRow(row);
  }

  async listContacts(): Promise<ContactRecord[]> {
    const out: ContactRecord[] = [];
    for (const { record } of await this.backend.scan('contacts')) {
      out.push(await this.contactFromRow(record));
    }
    out.sort((a, b) => compareBytes(utf8Encode(a.peerUserId), utf8Encode(b.peerUserId)));
    return out;
  }

  private async contactFromRow(row: RawRecord): Promise<ContactRecord> {
    const peerUserId = String(row['peer_user_id']);
    const enc = row['display_name_enc'];
    return {
      peerUserId,
      displayName: typeof enc === 'string' ? await this.decryptText('contacts', peerUserId, enc) : '',
      verified: row['verified'] === 1,
      safetyNumber: (row['safety_number'] as string | null) ?? null,
      updatedAt: row['updated_at'] as number,
    };
  }

  // --- peer devices -----------------------------------------------------------------------

  async upsertPeerDevice(input: PeerDeviceInput): Promise<PeerDeviceRecord> {
    const existing = await this.backend.get('peer_devices', input.deviceId);
    let sessionHex: string | null = null;
    if (input.sessionStateEnc !== undefined) {
      sessionHex = input.sessionStateEnc === null ? null : await this.encryptBytes('peer_devices', input.deviceId, input.sessionStateEnc);
    } else if (existing !== null) {
      sessionHex = (existing['session_state_enc'] as string | null) ?? null;
    }
    const record: RawRecord = {
      device_id: input.deviceId,
      user_id: input.userId === undefined ? ((existing?.['user_id'] as string | null) ?? null) : input.userId,
      ed25519_pubkey: input.ed25519PubKeyHex === undefined ? ((existing?.['ed25519_pubkey'] as string | null) ?? null) : input.ed25519PubKeyHex,
      session_state_enc: sessionHex,
      updated_at: this.now(),
    };
    await this.backend.put('peer_devices', input.deviceId, record);
    return {
      deviceId: input.deviceId,
      userId: record['user_id'] as string | null,
      ed25519PubKeyHex: record['ed25519_pubkey'] as string | null,
      sessionStateEnc: sessionHex === null ? null : (input.sessionStateEnc ?? null),
      updatedAt: record['updated_at'] as number,
    };
  }

  private async peerDeviceFromRow(row: RawRecord): Promise<PeerDeviceRecord> {
    const deviceId = String(row['device_id']);
    const enc = row['session_state_enc'];
    return {
      deviceId,
      userId: (row['user_id'] as string | null) ?? null,
      ed25519PubKeyHex: (row['ed25519_pubkey'] as string | null) ?? null,
      sessionStateEnc: typeof enc === 'string' ? await this.decryptBytes('peer_devices', deviceId, enc) : null,
      updatedAt: row['updated_at'] as number,
    };
  }

  async getPeerDevice(deviceId: string): Promise<PeerDeviceRecord | null> {
    const row = await this.backend.get('peer_devices', deviceId);
    if (row === null) {
      return null;
    }
    return this.peerDeviceFromRow(row);
  }

  /** All peer device rows (worker-side; sessions decrypted for in-worker use). */
  async listPeerDevices(): Promise<PeerDeviceRecord[]> {
    const out: PeerDeviceRecord[] = [];
    for (const { record } of await this.backend.scan('peer_devices')) {
      out.push(await this.peerDeviceFromRow(record));
    }
    out.sort((a, b) => compareBytes(utf8Encode(a.deviceId), utf8Encode(b.deviceId)));
    return out;
  }

  // --- conversations ------------------------------------------------------------------------

  async upsertConversation(input: ConversationInput): Promise<ConversationRecord> {
    const existing = await this.backend.get('conversations', input.id);
    const titleEnc = input.title === undefined
      ? ((existing?.['title_enc'] as string | null) ?? null)
      : input.title === null
        ? null
        : await this.encryptText('conversations', `${input.id}:title`, input.title);
    const previewEnc = input.lastMessagePreview === undefined
      ? ((existing?.['last_message_preview_enc'] as string | null) ?? null)
      : input.lastMessagePreview === null
        ? null
        : await this.encryptText('conversations', `${input.id}:preview`, input.lastMessagePreview);
    const record: RawRecord = {
      id: input.id,
      kind: input.kind,
      title_enc: titleEnc,
      last_message_preview_enc: previewEnc,
      unread_count: input.unreadCount ?? ((existing?.['unread_count'] as number) ?? 0),
      updated_at: input.updatedAt ?? this.now(),
      last_message_at: input.lastMessageAt === undefined ? ((existing?.['last_message_at'] as number | null) ?? null) : input.lastMessageAt,
    };
    await this.backend.put('conversations', input.id, record);
    return this.conversationFromRow(record, titleEnc, previewEnc, input);
  }

  private async conversationFromRow(
    row: RawRecord,
    titleEnc: string | null,
    previewEnc: string | null,
    input?: ConversationInput,
  ): Promise<ConversationRecord> {
    const id = String(row['id']);
    return {
      id,
      kind: String(row['kind']),
      title: input?.title !== undefined ? input.title : titleEnc === null ? null : await this.decryptText('conversations', `${id}:title`, titleEnc),
      lastMessagePreview:
        input?.lastMessagePreview !== undefined
          ? input.lastMessagePreview
          : previewEnc === null
            ? null
            : await this.decryptText('conversations', `${id}:preview`, previewEnc),
      unreadCount: row['unread_count'] as number,
      updatedAt: row['updated_at'] as number,
      lastMessageAt: (row['last_message_at'] as number | null) ?? null,
    };
  }

  async getConversation(id: string): Promise<ConversationRecord | null> {
    const row = await this.backend.get('conversations', id);
    if (row === null) {
      return null;
    }
    return this.conversationFromRow(row, (row['title_enc'] as string | null) ?? null, (row['last_message_preview_enc'] as string | null) ?? null);
  }

  async listConversations(): Promise<ConversationRecord[]> {
    const out: ConversationRecord[] = [];
    for (const { record } of await this.backend.scan('conversations')) {
      out.push(await this.conversationFromRow(record, (record['title_enc'] as string | null) ?? null, (record['last_message_preview_enc'] as string | null) ?? null));
    }
    out.sort((a, b) => b.updatedAt - a.updatedAt);
    return out;
  }

  // --- messages --------------------------------------------------------------------------------

  async putMessage(input: MessageInput): Promise<MessageRecord> {
    const payloadEnc = await this.encryptJson('messages', input.id, input.payload ?? null);
    await this.backend.put('messages', input.id, {
      id: input.id,
      conversation_id: input.conversationId,
      sender_device_id: input.senderDeviceId,
      created_at: input.createdAt,
      status: input.status,
      kind: input.kind,
      ciphertext_payload: payloadEnc,
    });
    return { ...input };
  }

  private async messageFromRow(row: RawRecord): Promise<MessageRecord> {
    const id = String(row['id']);
    return {
      id,
      conversationId: String(row['conversation_id']),
      senderDeviceId: String(row['sender_device_id']),
      createdAt: row['created_at'] as number,
      status: String(row['status']),
      kind: String(row['kind']),
      payload: await this.decryptJson('messages', id, String(row['ciphertext_payload'])),
    };
  }

  async getMessage(id: string): Promise<MessageRecord | null> {
    const row = await this.backend.get('messages', id);
    return row === null ? null : this.messageFromRow(row);
  }

  /**
   * Cursor pagination (newest first): messages with
   * `created_at < beforeTs` (all when beforeTs is null), ordered
   * `created_at DESC, id DESC`, at most `limit` rows (default 30).
   * Chat histories are never loaded wholesale into UI state.
   */
  async getMessagesPage(conversationId: string, beforeTs: number | null = null, limit = DEFAULT_PAGE_SIZE): Promise<MessageRecord[]> {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new Error('vault: invalid page limit');
    }
    const rows = (await this.backend.scan('messages'))
      .map((entry) => entry.record)
      .filter((row) => row['conversation_id'] === conversationId)
      .filter((row) => beforeTs === null || (row['created_at'] as number) < beforeTs);
    rows.sort((a, b) => {
      const byTime = (b['created_at'] as number) - (a['created_at'] as number);
      if (byTime !== 0) {
        return byTime;
      }
      return compareBytes(utf8Encode(String(b['id'])), utf8Encode(String(a['id'])));
    });
    const page: MessageRecord[] = [];
    for (const row of rows.slice(0, limit)) {
      page.push(await this.messageFromRow(row));
    }
    return page;
  }

  /**
   * Backup cursor scan (Prompt 10): messages strictly after the
   * (created_at, id) cursor, ascending. Used by delta collection.
   */
  async listMessagesSince(afterTs: number, afterId: string, limit = 500): Promise<MessageRecord[]> {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new Error('vault: invalid page limit');
    }
    const rows = (await this.backend.scan('messages'))
      .map((entry) => entry.record)
      .filter((row) => {
        const ts = row['created_at'] as number;
        const id = String(row['id']);
        return ts > afterTs || (ts === afterTs && compareBytes(utf8Encode(id), utf8Encode(afterId)) > 0);
      });
    rows.sort((a, b) => {
      const byTime = (a['created_at'] as number) - (b['created_at'] as number);
      if (byTime !== 0) return byTime;
      return compareBytes(utf8Encode(String(a['id'])), utf8Encode(String(b['id'])));
    });
    const out: MessageRecord[] = [];
    for (const row of rows.slice(0, limit)) {
      out.push(await this.messageFromRow(row));
    }
    return out;
  }

  async updateMessageStatus(id: string, status: MessageStatus): Promise<boolean> {
    const row = await this.backend.get('messages', id);
    if (row === null) {
      return false;
    }
    row['status'] = status;
    await this.backend.put('messages', id, row);
    return true;
  }

  async deleteMessage(id: string): Promise<boolean> {
    const existed = (await this.backend.get('messages', id)) !== null;
    if (existed) {
      await this.backend.delete('messages', id);
    }
    return existed;
  }

  // --- call logs (Bug 4) ---------------------------------------------------------------

  async putCallLog(input: CallLogInput): Promise<CallLogRecord> {
    const payloadEnc = await this.encryptJson('call_logs', input.id, {
      peerUserId: input.peerUserId,
      mediaType: input.mediaType,
      direction: input.direction,
      outcome: input.outcome,
      durationSec: input.durationSec,
    });
    await this.backend.put('call_logs', input.id, {
      id: input.id,
      conversation_id: input.conversationId,
      created_at: input.createdAt,
      ciphertext_payload: payloadEnc,
    });
    return { ...input };
  }

  private async callLogFromRow(row: RawRecord): Promise<CallLogRecord> {
    const id = String(row['id']);
    const payload = await this.decryptJson<{
      peerUserId?: unknown;
      mediaType?: unknown;
      direction?: unknown;
      outcome?: unknown;
      durationSec?: unknown;
    }>('call_logs', id, String(row['ciphertext_payload']));
    const mediaType = payload.mediaType === 'video' ? 'video' : 'voice';
    const direction = payload.direction === 'incoming' ? 'incoming' : 'outgoing';
    const outcome =
      payload.outcome === 'missed' || payload.outcome === 'declined' || payload.outcome === 'failed' || payload.outcome === 'completed'
        ? payload.outcome
        : 'failed';
    const durationSec =
      typeof payload.durationSec === 'number' && Number.isFinite(payload.durationSec) && payload.durationSec >= 0
        ? Math.trunc(payload.durationSec)
        : 0;
    return {
      id,
      conversationId: String(row['conversation_id']),
      peerUserId: typeof payload.peerUserId === 'string' ? payload.peerUserId : '',
      mediaType,
      direction,
      outcome,
      durationSec,
      createdAt: row['created_at'] as number,
    };
  }

  /** Recent call logs, newest first (bounded; call logs are small). */
  async listCallLogs(limit = 100): Promise<CallLogRecord[]> {
    if (!Number.isInteger(limit) || limit < 1) {
      throw new Error('vault: invalid page limit');
    }
    const capped = Math.min(limit, 500);
    const rows = (await this.backend.scan('call_logs')).map((entry) => entry.record);
    rows.sort((a, b) => {
      const byTime = (b['created_at'] as number) - (a['created_at'] as number);
      if (byTime !== 0) return byTime;
      return compareBytes(utf8Encode(String(b['id'])), utf8Encode(String(a['id'])));
    });
    const out: CallLogRecord[] = [];
    for (const row of rows.slice(0, capped)) {
      out.push(await this.callLogFromRow(row));
    }
    return out;
  }

  // --- outbox -------------------------------------------------------------------------------------

  async enqueueOutbox(input: { id: string; conversationId?: string | null; frame: Uint8Array }): Promise<OutboxRecord> {
    const frameEnc = await this.encryptBytes('outbox', input.id, input.frame);
    const record: OutboxRecord = {
      id: input.id,
      conversationId: input.conversationId ?? null,
      frame: input.frame.slice(),
      createdAt: this.now(),
      attempts: 0,
      nextAttemptAt: null,
    };
    await this.backend.put('outbox', input.id, {
      id: input.id,
      conversation_id: record.conversationId,
      frame_enc: frameEnc,
      created_at: record.createdAt,
      attempts: 0,
      next_attempt_at: null,
    });
    return record;
  }

  async listOutbox(): Promise<OutboxRecord[]> {
    const out: OutboxRecord[] = [];
    for (const { record } of await this.backend.scan('outbox')) {
      const id = String(record['id']);
      out.push({
        id,
        conversationId: (record['conversation_id'] as string | null) ?? null,
        frame: await this.decryptBytes('outbox', id, String(record['frame_enc'])),
        createdAt: record['created_at'] as number,
        attempts: record['attempts'] as number,
        nextAttemptAt: (record['next_attempt_at'] as number | null) ?? null,
      });
    }
    out.sort((a, b) => a.createdAt - b.createdAt || compareBytes(utf8Encode(a.id), utf8Encode(b.id)));
    return out;
  }

  async removeOutbox(id: string): Promise<boolean> {
    const existed = (await this.backend.get('outbox', id)) !== null;
    if (existed) {
      await this.backend.delete('outbox', id);
    }
    return existed;
  }

  async incrementOutboxAttempt(id: string, nextAttemptAt: number | null): Promise<boolean> {
    const row = await this.backend.get('outbox', id);
    if (row === null) {
      return false;
    }
    row['attempts'] = ((row['attempts'] as number) ?? 0) + 1;
    row['next_attempt_at'] = nextAttemptAt;
    await this.backend.put('outbox', id, row);
    return true;
  }

  // --- sync state -------------------------------------------------------------------------------------

  async setSyncWatermark(key: string, value: string): Promise<void> {
    await this.backend.put('sync_state', key, { key, value, updated_at: this.now() });
  }

  async getSyncWatermark(key: string): Promise<string | null> {
    const row = await this.backend.get('sync_state', key);
    return row === null ? null : String(row['value']);
  }

  // --- audits ------------------------------------------------------------------------------------------

  /** Textual dump of all raw persisted records (leak-audit tests). */
  async rawDump(): Promise<string> {
    return this.backend.rawDump();
  }

  /** Names of applied schema migration versions (diagnostics/tests). */
  async appliedMigrations(): Promise<number[]> {
    const versions: number[] = [];
    for (const { record } of await this.backend.scan('schema_migrations')) {
      if (typeof record['version'] === 'number') {
        versions.push(record['version']);
      }
    }
    return versions.sort((a, b) => a - b);
  }
}

/** Re-exported for callers that only need the sodium init side (tests). */
export { initSodium };
