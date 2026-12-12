import { beforeAll, describe, expect, it } from 'vitest';

import { utf8Encode } from '../bytes';
import {
  decryptMedia,
  decryptMediaChunk,
  encryptMedia,
  generateMediaKey,
  mediaContentHash,
  type EncryptedMedia,
} from '../mediaCrypto';
import { initSodium } from '../sodium';

beforeAll(async () => {
  await initSodium();
});

function cloneMedia(media: EncryptedMedia): EncryptedMedia {
  return {
    fileId: media.fileId.slice(),
    contentHash: media.contentHash.slice(),
    chunkCount: media.chunkCount,
    chunkSize: media.chunkSize,
    chunks: media.chunks.map((c) => c.slice()),
  };
}

describe('mediaCrypto chunked encryption', () => {
  it('round-trips multi-chunk, exact-multiple, and empty plaintexts', async () => {
    const key = await generateMediaKey();
    expect(key).toHaveLength(32);

    const text = utf8Encode('hello chunked world, this spans chunks');
    const enc = await encryptMedia(text, key, 8);
    expect(enc.chunkCount).toBe(Math.ceil(text.length / 8));
    expect(enc.chunks).toHaveLength(enc.chunkCount);
    expect(enc.contentHash).toEqual(await mediaContentHash(text));
    await expect(decryptMedia(key, enc)).resolves.toEqual(text);

    const exact = new Uint8Array(16).fill(0x5a);
    const encExact = await encryptMedia(exact, key, 8);
    expect(encExact.chunkCount).toBe(2); // no trailing empty chunk
    await expect(decryptMedia(key, encExact)).resolves.toEqual(exact);

    const encEmpty = await encryptMedia(new Uint8Array(0), key, 8);
    expect(encEmpty.chunkCount).toBe(0);
    await expect(decryptMedia(key, encEmpty)).resolves.toEqual(new Uint8Array(0));
  });

  it('rejects reordered chunks', async () => {
    const key = await generateMediaKey();
    const enc = await encryptMedia(utf8Encode('0123456789abcdef'), key, 4);
    const reordered = cloneMedia(enc);
    const first = reordered.chunks[0] as Uint8Array;
    reordered.chunks[0] = reordered.chunks[1] as Uint8Array;
    reordered.chunks[1] = first;
    await expect(decryptMedia(key, reordered)).rejects.toThrowError('aead: decryption failed');
  });

  it('rejects truncated file (dropped last chunk)', async () => {
    const key = await generateMediaKey();
    const enc = await encryptMedia(utf8Encode('0123456789abcdef'), key, 4);
    const truncated = cloneMedia(enc);
    truncated.chunks.pop();
    await expect(decryptMedia(key, truncated)).rejects.toThrowError('chunk count mismatch');
  });

  it('rejects tampered chunk ciphertext and wrong key', async () => {
    const key = await generateMediaKey();
    const enc = await encryptMedia(utf8Encode('tamper-evident payload'), key, 8);
    const tampered = cloneMedia(enc);
    const chunk = (tampered.chunks[0] as Uint8Array).slice();
    (chunk[chunk.length - 1] as number) ^= 0x01;
    tampered.chunks[0] = chunk;
    await expect(decryptMedia(key, tampered)).rejects.toThrowError('aead: decryption failed');

    const otherKey = await generateMediaKey();
    await expect(decryptMedia(otherKey, enc)).rejects.toThrowError('aead: decryption failed');
  });

  it('per-chunk primitives reject wrong content hash and index', async () => {
    const key = await generateMediaKey();
    const data = utf8Encode('12345678');
    const enc = await encryptMedia(data, key, 4);
    const hash = enc.contentHash.slice();
    await expect(
      decryptMediaChunk(key, enc.fileId, hash, 0, enc.chunkCount, enc.chunks[0] as Uint8Array),
    ).resolves.toEqual(utf8Encode('1234'));
    // Wrong index (chunk 0 presented as chunk 1).
    await expect(
      decryptMediaChunk(key, enc.fileId, hash, 1, enc.chunkCount, enc.chunks[0] as Uint8Array),
    ).rejects.toThrowError('aead: decryption failed');
    // Wrong content hash binds all chunk ADs.
    hash[0] = (hash[0] as number) ^ 0x01;
    await expect(
      decryptMediaChunk(key, enc.fileId, hash, 0, enc.chunkCount, enc.chunks[0] as Uint8Array),
    ).rejects.toThrowError('aead: decryption failed');
  });
});
