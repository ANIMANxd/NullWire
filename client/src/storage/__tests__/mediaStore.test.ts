import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes } from '../../crypto/bytes';
import { mediaContentHash } from '../../crypto/mediaCrypto';
import { initSodium } from '../../crypto/sodium';
import { MediaStore, MemoryMediaBackend } from '../mediaStore';

const MASTER_KEY = hexToBytes('44'.repeat(32));
const WRONG_KEY = hexToBytes('55'.repeat(32));

beforeAll(async () => {
  await initSodium();
});

describe('MediaStore (encrypted at rest in OPFS-style blobs)', () => {
  it('round-trips bytes, is content-addressed, and deduplicates', async () => {
    const backend = new MemoryMediaBackend();
    const store = await MediaStore.open({ masterKey: MASTER_KEY, backend });
    const data = new Uint8Array(256);
    for (let i = 0; i < data.length; i++) {
      data[i] = i;
    }
    const { hashHex, size } = await store.put(data);
    expect(size).toBe(data.length);
    expect(hashHex).toBe(bytesToHex(await mediaContentHash(data)));
    expect(store.backendKind).toBe('memory');

    const again = await store.put(data);
    expect(again.hashHex).toBe(hashHex);
    expect((await backend.list()).filter((n) => n.endsWith('.enc'))).toHaveLength(1);

    await expect(store.get(hashHex)).resolves.toEqual(data);
    const blob = await store.getBlob(hashHex, 'application/octet-stream');
    expect(blob.size).toBe(data.length);
    expect(new Uint8Array(await blob.arrayBuffer())).toEqual(data);

    // Stored bytes are sealed: the plaintext byte sequence must not be
    // visible in the raw backend blob.
    const raw = await backend.get(`${hashHex}.enc`);
    expect(raw).not.toBeNull();
    expect(bytesToHex(raw as Uint8Array).includes(bytesToHex(data.slice(0, 32)))).toBe(false);
    expect(await store.has(hashHex)).toBe(true);
    expect(await store.delete(hashHex)).toBe(true);
    expect(await store.has(hashHex)).toBe(false);
    store.close();
  });

  it('LRU quota evicts least-recently-used files first', async () => {
    const backend = new MemoryMediaBackend();
    // Each 100-byte plaintext seals to 140 bytes (24 nonce + 100 + 16 tag):
    // quota 300 fits exactly two files.
    const store = await MediaStore.open({ masterKey: MASTER_KEY, backend, quotaBytes: 300 });
    const a = (await store.put(new Uint8Array(100).fill(0xa1))).hashHex;
    const b = (await store.put(new Uint8Array(100).fill(0xb2))).hashHex;
    // Touch A so B becomes least-recently-used.
    await store.get(a);
    const c = (await store.put(new Uint8Array(100).fill(0xc3))).hashHex;

    expect(store.totalStoredBytes()).toBeLessThanOrEqual(300);
    await expect(store.get(a)).resolves.toHaveLength(100);
    await expect(store.get(c)).resolves.toHaveLength(100);
    await expect(store.get(b)).rejects.toThrowError('media: file not found');
    store.close();
  });

  it('tampered stored bytes and wrong master key fail decryption', async () => {
    const backend = new MemoryMediaBackend();
    const store = await MediaStore.open({ masterKey: MASTER_KEY, backend });
    const { hashHex } = await store.put(new Uint8Array([1, 2, 3, 4, 5]));
    const raw = (await backend.get(`${hashHex}.enc`)) as Uint8Array;
    const tampered = raw.slice();
    (tampered[tampered.length - 1] as number) ^= 0x01;
    await backend.put(`${hashHex}.enc`, tampered);
    await expect(store.get(hashHex)).rejects.toThrowError('aead: decryption failed');
    store.close();

    const backend2 = new MemoryMediaBackend();
    const writer = await MediaStore.open({ masterKey: MASTER_KEY, backend: backend2 });
    const written = await writer.put(new Uint8Array([9, 9, 9]));
    writer.close();
    const wrongReader = await MediaStore.open({ masterKey: WRONG_KEY, backend: backend2 });
    await expect(wrongReader.get(written.hashHex)).rejects.toThrowError('aead: decryption failed');
    wrongReader.close();
  });

  it('rejects a single file larger than the quota', async () => {
    const store = await MediaStore.open({
      masterKey: MASTER_KEY,
      backend: new MemoryMediaBackend(),
      quotaBytes: 64,
    });
    await expect(store.put(new Uint8Array(100))).rejects.toThrowError('exceeds store quota');
    store.close();
  });

  // Bug 1 root-cause regression: Chrome's OPFS directory async iterator
  // (used by the old OpfsMediaBackend.list) yields entries without a
  // usable `.name`, so rebuildIndex crashed with
  // "Cannot read properties of undefined (reading 'endsWith')" on every
  // reopen once any media file existed. list() now uses values() and
  // rebuildIndex skips non-string names defensively.
  it('reopen survives backend list() entries with undefined names (Chrome OPFS iterator)', async () => {
    class NamelessEntriesBackend extends MemoryMediaBackend {
      override async list(): Promise<string[]> {
        const names = await super.list();
        return [undefined as unknown as string, ...names];
      }
    }
    const backend = new NamelessEntriesBackend();
    const writer = await MediaStore.open({ masterKey: MASTER_KEY, backend });
    const { hashHex } = await writer.put(new Uint8Array([1, 2, 3, 4]));
    writer.close();

    // Before the fix this open threw inside rebuildIndex.
    const reopened = await MediaStore.open({ masterKey: MASTER_KEY, backend });
    expect(reopened.totalStoredBytes()).toBeGreaterThan(0);
    await expect(reopened.listHashes()).resolves.toContain(hashHex);
    await expect(reopened.get(hashHex)).resolves.toEqual(new Uint8Array([1, 2, 3, 4]));
    reopened.close();
  });

  it('exposes a revocable object URL where the platform supports it', async () => {
    const store = await MediaStore.open({ masterKey: MASTER_KEY, backend: new MemoryMediaBackend() });
    const { hashHex } = await store.put(new Uint8Array([7, 7, 7]));
    const handle = await store.getObjectUrl(hashHex);
    if (handle !== null) {
      expect(handle.url.startsWith('blob:')).toBe(true);
      expect(() => handle.revoke()).not.toThrow();
    }
    store.close();
  });
});
