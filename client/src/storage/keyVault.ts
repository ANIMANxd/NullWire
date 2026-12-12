/**
 * Local Storage Master Key custody (Prompt 04):
 *
 *  - Passwordless fast-unlock: the 32-byte master key is wrapped with a
 *    **non-extractable** WebCrypto AES-GCM key whose `CryptoKey` handle is
 *    persisted in IndexedDB (the key material itself never leaves the
 *    browser's key store and cannot be exported by page script).
 *  - Optional passphrase/PIN protection: the master key is additionally
 *    sealed under an Argon2id-derived vault key (`deriveVaultKey`, fresh
 *    16B salt stored alongside). PINs use the same path — Argon2id
 *    stretching is what makes a short PIN expensive to brute-force
 *    offline, but a passphrase remains stronger against a copied vault.
 *  - Tauri hook: {@link KeyringHook} lets the desktop shell (Prompt 10)
 *    delegate custody to the OS keyring instead of IndexedDB, with no
 *    changes to callers.
 *
 * This module runs inside the vault worker. The master key is held only
 * in a private field, handed out as copies via {@link KeyVault.getMasterKey},
 * and zeroed on {@link KeyVault.lock}. Nothing here logs key material.
 */

import { open, seal, AEAD_NONCE_BYTES } from '../crypto/aead';
import { assertLength, bytesToHex, concatBytes, hexToBytes, utf8Encode } from '../crypto/bytes';
import { DOMAIN_VAULT, deriveVaultKey, memzero } from '../crypto/kdf';
import { initSodium } from '../crypto/sodium';
import type { PassphraseKdfOptions } from '../crypto/kdf';

export const MASTER_KEY_BYTES = 32;
export const KEYRING_ID = 'nullwire-master-key';
const WRAP_DOMAIN = 'NullWire-v1-KeyWrap';
const META_PASSWORDLESS = 'wrapped-passwordless';
const META_PASSPHRASE = 'wrapped-passphrase';

/** Persistence for wrapped-key metadata + the non-extractable CryptoKey. */
export interface KeyVaultStore {
  getMetadata(key: string): Promise<string | null>;
  setMetadata(key: string, value: string): Promise<void>;
  deleteMetadata(key: string): Promise<void>;
  getCryptoKey(): Promise<CryptoKey | null>;
  setCryptoKey(key: CryptoKey): Promise<void>;
  clearCryptoKey(): Promise<void>;
  /** Wipe every stored wrap (local-vault reset). Optional for test doubles. */
  clearAll?(): Promise<void>;
}

/** Metadata keys whose presence means a vault was already set up (Bug 1). */
export const KEYVAULT_METADATA_KEYS: readonly string[] = [META_PASSWORDLESS, META_PASSPHRASE];

/** OS keyring integration hook (Tauri desktop, Prompt 10). */
export interface KeyringHook {
  loadMasterKey(id: string): Promise<Uint8Array | null>;
  storeMasterKey(id: string, masterKey: Uint8Array): Promise<void>;
  deleteMasterKey?(id: string): Promise<void>;
}

// --- IndexedDB-backed store -----------------------------------------------------

function idbRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new Error('keyvault: indexeddb request failed'));
  });
}

function idbTransactionDone(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(new Error('keyvault: indexeddb transaction failed'));
    transaction.onabort = () => reject(new Error('keyvault: indexeddb transaction aborted'));
  });
}

/**
 * Default store: IndexedDB database `nullwire-keyvault` with `meta`
 * (JSON strings) and `cryptokeys` (CryptoKey handles) object stores.
 */
export class IdbKeyVaultStore implements KeyVaultStore {
  private dbName: string;

  constructor(dbName = 'nullwire-keyvault') {
    this.dbName = dbName;
  }

  private open(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(this.dbName, 1);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains('meta')) {
          db.createObjectStore('meta', { keyPath: 'key' });
        }
        if (!db.objectStoreNames.contains('cryptokeys')) {
          db.createObjectStore('cryptokeys', { keyPath: 'key' });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(new Error('keyvault: indexeddb open failed'));
    });
  }

  async getMetadata(key: string): Promise<string | null> {
    const db = await this.open();
    try {
      const value = (await idbRequest(db.transaction('meta', 'readonly').objectStore('meta').get(key))) as
        | { key: string; value: string }
        | undefined;
      return value === undefined ? null : value.value;
    } finally {
      db.close();
    }
  }

  async setMetadata(key: string, value: string): Promise<void> {
    const db = await this.open();
    try {
      const tx = db.transaction('meta', 'readwrite');
      tx.objectStore('meta').put({ key, value });
      await idbTransactionDone(tx);
    } finally {
      db.close();
    }
  }

  async deleteMetadata(key: string): Promise<void> {
    const db = await this.open();
    try {
      const tx = db.transaction('meta', 'readwrite');
      tx.objectStore('meta').delete(key);
      await idbTransactionDone(tx);
    } finally {
      db.close();
    }
  }

  async getCryptoKey(): Promise<CryptoKey | null> {
    const db = await this.open();
    try {
      const value = (await idbRequest(
        db.transaction('cryptokeys', 'readonly').objectStore('cryptokeys').get('aes-wrap-key'),
      )) as { key: string; cryptoKey: CryptoKey } | undefined;
      return value === undefined ? null : value.cryptoKey;
    } finally {
      db.close();
    }
  }

  async setCryptoKey(key: CryptoKey): Promise<void> {
    const db = await this.open();
    try {
      const tx = db.transaction('cryptokeys', 'readwrite');
      tx.objectStore('cryptokeys').put({ key: 'aes-wrap-key', cryptoKey: key });
      await idbTransactionDone(tx);
    } finally {
      db.close();
    }
  }

  async clearCryptoKey(): Promise<void> {
    const db = await this.open();
    try {
      const tx = db.transaction('cryptokeys', 'readwrite');
      tx.objectStore('cryptokeys').delete('aes-wrap-key');
      await idbTransactionDone(tx);
    } finally {
      db.close();
    }
  }

  async clearAll(): Promise<void> {
    const db = await this.open();
    try {
      for (const storeName of ['meta', 'cryptokeys'] as const) {
        const tx = db.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).clear();
        await idbTransactionDone(tx);
      }
    } finally {
      db.close();
    }
  }
}

/** In-memory store for Node/Vitest and ephemeral sessions. */
export class MemoryKeyVaultStore implements KeyVaultStore {
  private metadata = new Map<string, string>();
  private cryptoKey: CryptoKey | null = null;

  async getMetadata(key: string): Promise<string | null> {
    return this.metadata.get(key) ?? null;
  }

  async setMetadata(key: string, value: string): Promise<void> {
    this.metadata.set(key, value);
  }

  async deleteMetadata(key: string): Promise<void> {
    this.metadata.delete(key);
  }

  async getCryptoKey(): Promise<CryptoKey | null> {
    return this.cryptoKey;
  }

  async setCryptoKey(key: CryptoKey): Promise<void> {
    this.cryptoKey = key;
  }

  async clearCryptoKey(): Promise<void> {
    this.cryptoKey = null;
  }

  async clearAll(): Promise<void> {
    this.metadata.clear();
    this.cryptoKey = null;
  }
}

// --- KeyVault ---------------------------------------------------------------------

export interface KeyVaultOptions {
  store?: KeyVaultStore;
  keyringHook?: KeyringHook | null;
}

function subtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (subtle === undefined) {
    throw new Error('keyvault: WebCrypto is unavailable in this context (secure context required)');
  }
  return subtle;
}

export class KeyVaultLockedError extends Error {
  constructor(message = 'keyvault: locked') {
    super(message);
    this.name = 'KeyVaultLockedError';
  }
}

export class KeyVault {
  private store: KeyVaultStore;
  private keyringHook: KeyringHook | null;
  private masterKey: Uint8Array | null = null;

  constructor(options: KeyVaultOptions = {}) {
    this.store = options.store ?? new IdbKeyVaultStore();
    this.keyringHook = options.keyringHook ?? null;
  }

  /** Install/replace the OS keyring hook (Tauri integration point). */
  setKeyringHook(hook: KeyringHook | null): void {
    this.keyringHook = hook;
  }

  /**
   * Create a fresh vault: generate a master key and set it up for
   * passwordless unlock (keyring hook if present, else non-extractable
   * AES-GCM wrap), plus passphrase protection when `passphrase` is given.
   */
  static async create(options: KeyVaultOptions & { passphrase?: string | Uint8Array } = {}): Promise<KeyVault> {
    const S = await initSodium();
    const vault = new KeyVault(options);
    const masterKey = S.randombytes_buf(MASTER_KEY_BYTES);
    vault.masterKey = masterKey;
    try {
      await vault.setupPasswordless();
      if (options.passphrase !== undefined) {
        await vault.setupPassphrase(options.passphrase);
      }
    } catch (error) {
      vault.lock();
      throw error;
    }
    return vault;
  }

  /** Open an existing vault in the locked state. */
  static open(options: KeyVaultOptions = {}): KeyVault {
    return new KeyVault(options);
  }

  isUnlocked(): boolean {
    return this.masterKey !== null;
  }

  /**
   * True when any wrap material already exists in the store (Bug 1):
   * passwordless metadata, passphrase metadata, or the non-extractable
   * wrap CryptoKey. Callers must NEVER generate a fresh master key over
   * an existing setup — doing so orphans the database sealed under the
   * old key and permanently breaks unlock. Probe errors propagate so
   * the caller can fail closed instead of guessing "not set up".
   */
  async hasAnySetup(): Promise<boolean> {
    if (this.keyringHook !== null) {
      const loaded = await this.keyringHook.loadMasterKey(KEYRING_ID);
      return loaded !== null;
    }
    const [passwordless, passphrase, wrapKey] = await Promise.all([
      this.store.getMetadata(META_PASSWORDLESS),
      this.store.getMetadata(META_PASSPHRASE),
      this.store.getCryptoKey(),
    ]);
    return passwordless !== null || passphrase !== null || wrapKey !== null;
  }

  /** Copy of the master key (worker-internal use); throws when locked. */
  getMasterKey(): Uint8Array {
    if (this.masterKey === null) {
      throw new KeyVaultLockedError();
    }
    return this.masterKey.slice();
  }

  /** Zero the in-memory master key copy. */
  lock(): void {
    if (this.masterKey !== null) {
      memzero(this.masterKey);
      this.masterKey = null;
    }
  }

  private async setupPasswordless(): Promise<void> {
    const masterKey = this.getMasterKey();
    try {
      if (this.keyringHook !== null) {
        await this.keyringHook.storeMasterKey(KEYRING_ID, masterKey);
        return;
      }
      const subtle = subtleCrypto();
      const wrapKey = await subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false, // non-extractable: usable for wrap/unwrap, never exportable
        ['encrypt', 'decrypt'],
      );
      await this.store.setCryptoKey(wrapKey);
      const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
      const wrapped = new Uint8Array(
        await subtle.encrypt(
          { name: 'AES-GCM', iv: iv as BufferSource, additionalData: utf8Encode(WRAP_DOMAIN) as BufferSource },
          wrapKey,
          masterKey as BufferSource,
        ),
      );
      await this.store.setMetadata(
        META_PASSWORDLESS,
        JSON.stringify({ ivHex: bytesToHex(iv), ctHex: bytesToHex(wrapped) }),
      );
    } finally {
      memzero(masterKey);
    }
  }

  /** Passwordless unlock via keyring hook or the non-extractable AES-GCM key. */
  async unlockPasswordless(): Promise<void> {
    if (this.keyringHook !== null) {
      const loaded = await this.keyringHook.loadMasterKey(KEYRING_ID);
      if (loaded === null) {
        throw new KeyVaultLockedError('keyvault: no master key in keyring');
      }
      assertLength(loaded, MASTER_KEY_BYTES, 'master key');
      this.masterKey = loaded.slice();
      return;
    }
    const metaRaw = await this.store.getMetadata(META_PASSWORDLESS);
    const wrapKey = await this.store.getCryptoKey();
    if (metaRaw === null || wrapKey === null) {
      throw new KeyVaultLockedError('keyvault: passwordless unlock is not set up');
    }
    const meta = JSON.parse(metaRaw) as { ivHex: string; ctHex: string };
    const subtle = subtleCrypto();
    let plaintext: ArrayBuffer;
    try {
      plaintext = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: hexToBytes(meta.ivHex) as BufferSource,
          additionalData: utf8Encode(WRAP_DOMAIN) as BufferSource,
        },
        wrapKey,
        hexToBytes(meta.ctHex) as BufferSource,
      );
    } catch {
      throw new KeyVaultLockedError('keyvault: passwordless unlock failed');
    }
    this.masterKey = new Uint8Array(plaintext);
    assertLength(this.masterKey, MASTER_KEY_BYTES, 'master key');
  }

  /**
   * Add/replace passphrase (or PIN) protection for the currently
   * unlocked master key. Stores a fresh random salt + AEAD-sealed copy.
   */
  async setupPassphrase(
    passphrase: string | Uint8Array,
    options: PassphraseKdfOptions = {},
  ): Promise<void> {
    const masterKey = this.getMasterKey();
    const S = await initSodium();
    const salt = S.randombytes_buf(16);
    const derived = await deriveVaultKey(passphrase, salt, options);
    try {
      const sealed = await seal(masterKey, derived, utf8Encode(`${DOMAIN_VAULT}:${WRAP_DOMAIN}`));
      await this.store.setMetadata(
        META_PASSPHRASE,
        JSON.stringify({
          saltHex: bytesToHex(salt),
          nonceHex: bytesToHex(sealed.nonce),
          ctHex: bytesToHex(sealed.ciphertext),
        }),
      );
    } finally {
      memzero(masterKey);
      memzero(derived);
    }
  }

  /** Unlock with the passphrase set up via {@link setupPassphrase}. */
  async unlockWithPassphrase(
    passphrase: string | Uint8Array,
    options: PassphraseKdfOptions = {},
  ): Promise<void> {
    const metaRaw = await this.store.getMetadata(META_PASSPHRASE);
    if (metaRaw === null) {
      throw new KeyVaultLockedError('keyvault: passphrase unlock is not set up');
    }
    const meta = JSON.parse(metaRaw) as { saltHex: string; nonceHex: string; ctHex: string };
    const derived = await deriveVaultKey(passphrase, hexToBytes(meta.saltHex), options);
    try {
      const masterKey = await open(
        hexToBytes(meta.ctHex),
        hexToBytes(meta.nonceHex),
        derived,
        utf8Encode(`${DOMAIN_VAULT}:${WRAP_DOMAIN}`),
      );
      assertLength(masterKey, MASTER_KEY_BYTES, 'master key');
      this.masterKey = masterKey;
    } catch {
      throw new KeyVaultLockedError('keyvault: incorrect passphrase');
    } finally {
      memzero(derived);
    }
  }

  /**
   * Unlock with an app PIN. Same Argon2id-stretched protection as a
   * passphrase; suitable for local unlock convenience, not a substitute
   * for a strong passphrase against copied-vault attacks.
   */
  async unlockWithPin(pin: string | Uint8Array, options: PassphraseKdfOptions = {}): Promise<void> {
    await this.unlockWithPassphrase(pin, options);
  }

  /** Attach a packed sealed blob helper for callers (session/media keys). */
  static packSealed(nonce: Uint8Array, ciphertext: Uint8Array): Uint8Array {
    assertLength(nonce, AEAD_NONCE_BYTES, 'sealed nonce');
    return concatBytes(nonce, ciphertext);
  }
}
