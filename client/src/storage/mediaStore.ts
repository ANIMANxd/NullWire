/**
 * Encrypted media file store (Prompt 04).
 *
 * Media bytes are NEVER stored in SQLite. Each file is sealed with the
 * Local Storage Master Key (XChaCha20-Poly1305, AD binding the content
 * hash) and written as `<blake2b-256-hex>.enc` to:
 *  1. OPFS `/media/` (preferred — `navigator.storage.getDirectory()`),
 *  2. IndexedDB Blob storage (fallback),
 *  3. Memory (Node/Vitest/last resort).
 *
 * Files are content-addressed by their plaintext BLAKE2b-256, so putting
 * the same content twice is a no-op. An LRU index (in-memory, rebuilt
 * from the backend on open) enforces a byte quota: least-recently-used
 * files are evicted (and their bytes dropped) before the quota is
 * exceeded. `getObjectUrl` returns a revocable object URL for UI use;
 * callers MUST call the returned `revoke()` when the element unmounts.
 */

import { open, seal } from '../crypto/aead';
import { assertLength, bytesToHex, concatBytes, utf8Encode } from '../crypto/bytes';
import { mediaContentHash } from '../crypto/mediaCrypto';
import { memzero } from '../crypto/kdf';
import { initSodium } from '../crypto/sodium';

export const MEDIA_STORE_DIR = 'media';
export const DEFAULT_MEDIA_QUOTA_BYTES = 256 * 1024 * 1024;
const MEDIA_AD_PREFIX = 'NullWire-v1-MediaFile:';

export interface MediaBlobBackend {
  readonly kind: 'opfs' | 'indexeddb' | 'memory';
  init(): Promise<void>;
  put(name: string, bytes: Uint8Array): Promise<void>;
  get(name: string): Promise<Uint8Array | null>;
  stat(name: string): Promise<number | null>;
  delete(name: string): Promise<void>;
  list(): Promise<string[]>;
}

// --- OPFS backend ----------------------------------------------------------------------

export class OpfsMediaBackend implements MediaBlobBackend {
  readonly kind = 'opfs' as const;
  private dir: FileSystemDirectoryHandle | null = null;

  async init(): Promise<void> {
    const root = await navigator.storage.getDirectory();
    this.dir = await root.getDirectoryHandle(MEDIA_STORE_DIR, { create: true });
  }

  private requireDir(): FileSystemDirectoryHandle {
    if (this.dir === null) {
      throw new Error('media: OPFS backend not initialized');
    }
    return this.dir;
  }

  async put(name: string, bytes: Uint8Array): Promise<void> {
    const handle = await this.requireDir().getFileHandle(name, { create: true });
    const writable = await handle.createWritable();
    try {
      await writable.write(bytes as BufferSource);
      await writable.close();
    } catch (error) {
      try {
        await writable.abort();
      } catch {
        // ignore abort failure; original error matters
      }
      throw error;
    }
  }

  async get(name: string): Promise<Uint8Array | null> {
    try {
      const handle = await this.requireDir().getFileHandle(name);
      const file = await handle.getFile();
      return new Uint8Array(await file.arrayBuffer());
    } catch {
      return null;
    }
  }

  async stat(name: string): Promise<number | null> {
    try {
      const handle = await this.requireDir().getFileHandle(name);
      const file = await handle.getFile();
      return file.size;
    } catch {
      return null;
    }
  }

  async delete(name: string): Promise<void> {
    try {
      await this.requireDir().removeEntry(name);
    } catch {
      // Already gone.
    }
  }

  async list(): Promise<string[]> {
    const names: string[] = [];
    const dir = this.requireDir();
    // Bug 1 root cause: iterating the directory handle directly
    // (`for await (const e of dir)`) does NOT yield usable handles in
    // Chrome — entries arrive without a string `.name`, so
    // MediaStore.rebuildIndex crashed on the first stored media file
    // and every reopen after any media existed failed to unlock.
    // `dir.values()` yields proper FileSystemHandles with names.
    const handle = dir as FileSystemDirectoryHandle & {
      values?: () => AsyncIterable<FileSystemHandle>;
    };
    const iterable: AsyncIterable<FileSystemHandle> =
      typeof handle.values === 'function'
        ? handle.values()
        : (dir as unknown as AsyncIterable<FileSystemHandle>);
    for await (const entry of iterable) {
      const name = (entry as FileSystemHandle | undefined)?.name;
      if (typeof name === 'string' && name.length > 0) names.push(name);
    }
    return names;
  }
}

// --- IndexedDB backend --------------------------------------------------------------------

function idbRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(new Error('media: indexeddb request failed'));
  });
}

function idbTransactionDone(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(new Error('media: indexeddb transaction failed'));
    transaction.onabort = () => reject(new Error('media: indexeddb transaction aborted'));
  });
}

export class IdbMediaBackend implements MediaBlobBackend {
  readonly kind = 'indexeddb' as const;
  private dbName: string;
  private dbPromise: Promise<IDBDatabase> | null = null;

  constructor(dbName = 'nullwire-media') {
    this.dbName = dbName;
  }

  private open(): Promise<IDBDatabase> {
    if (this.dbPromise === null) {
      const dbName = this.dbName;
      this.dbPromise = new Promise((resolve, reject) => {
        const request = indexedDB.open(dbName, 1);
        request.onupgradeneeded = () => {
          if (!request.result.objectStoreNames.contains('media')) {
            request.result.createObjectStore('media');
          }
        };
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(new Error('media: indexeddb open failed'));
      });
    }
    return this.dbPromise;
  }

  async init(): Promise<void> {
    await this.open();
  }

  async put(name: string, bytes: Uint8Array): Promise<void> {
    const db = await this.open();
    const tx = db.transaction('media', 'readwrite');
    tx.objectStore('media').put(bytes.slice(), name);
    await idbTransactionDone(tx);
  }

  async get(name: string): Promise<Uint8Array | null> {
    const db = await this.open();
    const value = (await idbRequest(db.transaction('media', 'readonly').objectStore('media').get(name))) as Uint8Array | undefined;
    return value === undefined ? null : value.slice();
  }

  async stat(name: string): Promise<number | null> {
    const value = await this.get(name);
    return value === null ? null : value.length;
  }

  async delete(name: string): Promise<void> {
    const db = await this.open();
    const tx = db.transaction('media', 'readwrite');
    tx.objectStore('media').delete(name);
    await idbTransactionDone(tx);
  }

  async list(): Promise<string[]> {
    const db = await this.open();
    return (await idbRequest(db.transaction('media', 'readonly').objectStore('media').getAllKeys())) as string[];
  }
}

// --- memory backend --------------------------------------------------------------------------

export class MemoryMediaBackend implements MediaBlobBackend {
  readonly kind = 'memory' as const;
  private files = new Map<string, Uint8Array>();

  async init(): Promise<void> {}

  async put(name: string, bytes: Uint8Array): Promise<void> {
    this.files.set(name, bytes.slice());
  }

  async get(name: string): Promise<Uint8Array | null> {
    return this.files.get(name)?.slice() ?? null;
  }

  async stat(name: string): Promise<number | null> {
    return this.files.get(name)?.length ?? null;
  }

  async delete(name: string): Promise<void> {
    this.files.delete(name);
  }

  async list(): Promise<string[]> {
    return Array.from(this.files.keys());
  }
}

// --- MediaStore -----------------------------------------------------------------------------------

export interface MediaStoreOptions {
  masterKey: Uint8Array;
  backend?: MediaBlobBackend;
  quotaBytes?: number;
}

interface LruEntry {
  size: number;
  lastAccess: number;
}

async function resolveMediaBackend(explicit?: MediaBlobBackend): Promise<MediaBlobBackend> {
  if (explicit !== undefined) {
    return explicit;
  }
  const nav = (globalThis as { navigator?: { storage?: { getDirectory?: unknown } } }).navigator;
  if (typeof nav?.storage?.getDirectory === 'function') {
    try {
      const backend = new OpfsMediaBackend();
      await backend.init();
      return backend;
    } catch {
      // Private mode / quota / older WebKit: fall through.
    }
  }
  if (typeof (globalThis as { indexedDB?: unknown }).indexedDB !== 'undefined') {
    try {
      const backend = new IdbMediaBackend();
      await backend.init();
      return backend;
    } catch {
      // Fall through to memory.
    }
  }
  return new MemoryMediaBackend();
}

export class MediaStore {
  readonly backendKind: MediaBlobBackend['kind'];
  private masterKey: Uint8Array;
  private backend: MediaBlobBackend;
  private quotaBytes: number;
  private index = new Map<string, LruEntry>();
  private totalBytes = 0;
  private accessCounter = 0;

  private constructor(options: MediaStoreOptions, backend: MediaBlobBackend) {
    assertLength(options.masterKey, 32, 'media master key');
    this.masterKey = options.masterKey.slice();
    this.backend = backend;
    this.backendKind = backend.kind;
    this.quotaBytes = options.quotaBytes ?? DEFAULT_MEDIA_QUOTA_BYTES;
  }

  static async open(options: MediaStoreOptions): Promise<MediaStore> {
    await initSodium();
    const backend = await resolveMediaBackend(options.backend);
    const store = new MediaStore(options, backend);
    await store.rebuildIndex();
    return store;
  }

  private async rebuildIndex(): Promise<void> {
    this.index.clear();
    this.totalBytes = 0;
    for (const name of await this.backend.list()) {
      if (typeof name !== 'string' || !name.endsWith('.enc')) {
        continue;
      }
      const size = await this.backend.stat(name);
      if (size === null) {
        continue;
      }
      this.accessCounter += 1;
      this.index.set(name, { size, lastAccess: this.accessCounter });
      this.totalBytes += size;
    }
  }

  private touch(name: string): void {
    const entry = this.index.get(name);
    if (entry !== undefined) {
      this.accessCounter += 1;
      entry.lastAccess = this.accessCounter;
    }
  }

  private async evictUntilFits(incomingSize: number, protectedName: string): Promise<void> {
    while (this.totalBytes + incomingSize > this.quotaBytes) {
      let lruName: string | null = null;
      let lruAccess = Number.POSITIVE_INFINITY;
      for (const [name, entry] of this.index) {
        if (name === protectedName) {
          continue;
        }
        if (entry.lastAccess < lruAccess) {
          lruAccess = entry.lastAccess;
          lruName = name;
        }
      }
      if (lruName === null) {
        break;
      }
      const evicted = this.index.get(lruName);
      this.index.delete(lruName);
      if (evicted !== undefined) {
        this.totalBytes -= evicted.size;
      }
      await this.backend.delete(lruName);
    }
  }

  /**
   * Seal + store plaintext under its BLAKE2b-256 content address.
   * Returns the content hash (hex) used as the media reference.
   */
  async put(plaintext: Uint8Array): Promise<{ hashHex: string; size: number }> {
    const hash = await mediaContentHash(plaintext);
    const hashHex = bytesToHex(hash);
    const name = `${hashHex}.enc`;
    const existingSize = await this.backend.stat(name);
    if (existingSize !== null) {
      if (!this.index.has(name)) {
        this.index.set(name, { size: existingSize, lastAccess: 0 });
        this.totalBytes += existingSize;
      }
      this.touch(name);
      return { hashHex, size: plaintext.length };
    }
    const sealed = await seal(plaintext, this.masterKey, utf8Encode(`${MEDIA_AD_PREFIX}${hashHex}`));
    const packed = concatBytes(sealed.nonce, sealed.ciphertext);
    if (packed.length > this.quotaBytes) {
      throw new Error('media: file exceeds store quota');
    }
    await this.backend.put(name, packed);
    this.index.set(name, { size: packed.length, lastAccess: ++this.accessCounter });
    this.totalBytes += packed.length;
    await this.evictUntilFits(0, name);
    return { hashHex, size: plaintext.length };
  }

  /** Decrypt a stored file back to plaintext bytes. */
  async get(hashHex: string): Promise<Uint8Array> {
    const name = `${hashHex}.enc`;
    const packed = await this.backend.get(name);
    if (packed === null) {
      throw new Error('media: file not found');
    }
    if (packed.length < 24) {
      throw new Error('aead: decryption failed');
    }
    const plaintext = await open(
      packed.subarray(24),
      packed.subarray(0, 24),
      this.masterKey,
      utf8Encode(`${MEDIA_AD_PREFIX}${hashHex}`),
    );
    this.touch(name);
    return plaintext;
  }

  /** Decrypt into a Blob (caller owns the plaintext copy). */
  async getBlob(hashHex: string, type = 'application/octet-stream'): Promise<Blob> {
    return new Blob([await this.get(hashHex) as BlobPart], { type });
  }

  /**
   * Decrypt into a revocable object URL for `<img>`/`<audio>` usage.
   * The caller MUST invoke `revoke()` when the consuming element goes
   * away. Returns null where `URL.createObjectURL` is unavailable.
   */
  async getObjectUrl(hashHex: string, type = 'application/octet-stream'): Promise<{ url: string; revoke: () => void } | null> {
    if (typeof URL.createObjectURL !== 'function') {
      return null;
    }
    const blob = await this.getBlob(hashHex, type);
    const url = URL.createObjectURL(blob);
    return {
      url,
      revoke: () => URL.revokeObjectURL(url),
    };
  }

  async has(hashHex: string): Promise<boolean> {
    return (await this.backend.stat(`${hashHex}.enc`)) !== null;
  }

  async delete(hashHex: string): Promise<boolean> {
    const name = `${hashHex}.enc`;
    const entry = this.index.get(name);
    const existed = entry !== undefined || (await this.backend.stat(name)) !== null;
    if (entry !== undefined) {
      this.totalBytes -= entry.size;
      this.index.delete(name);
    }
    await this.backend.delete(name);
    return existed;
  }

  /** Current tracked bytes (diagnostics/tests; never exposed remotely). */
  totalStoredBytes(): number {
    return this.totalBytes;
  }

  /** Sealed size of one stored file, or null when absent (backup estimates). */
  async sizeOf(hashHex: string): Promise<number | null> {
    return this.backend.stat(`${hashHex}.enc`);
  }

  /** All stored content hashes (backup snapshot enumeration). */
  async listHashes(): Promise<string[]> {
    const names = await this.backend.list();
    return names
      .filter((n): n is string => typeof n === 'string' && n.endsWith('.enc'))
      .map((n) => n.slice(0, -4))
      .sort();
  }

  /** Delete every stored media file (Settings → Clear Media Cache). */
  async clearAll(): Promise<number> {
    const names = await this.backend.list();
    let removed = 0;
    for (const name of names) {
      if (typeof name !== 'string' || !name.endsWith('.enc')) continue;
      await this.backend.delete(name);
      removed += 1;
    }
    this.index.clear();
    this.totalBytes = 0;
    return removed;
  }

  close(): void {
    memzero(this.masterKey);
  }
}
