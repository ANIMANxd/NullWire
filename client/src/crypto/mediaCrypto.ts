/**
 * Chunked media/file encryption (AGENTS.md §2 & Prompt 06 dual-lane
 * design): each file gets a fresh random 32-byte key and a random 16-byte
 * file ID; the plaintext is split into fixed-size chunks encrypted
 * independently with XChaCha20-Poly1305. Every chunk's AD binds
 *
 *   "NullWire-v1-MediaChunk" ‖ fileId ‖ chunkIndex(u32BE)
 *     ‖ chunkCount(u32BE) ‖ contentHash(32B)
 *
 * where contentHash is BLAKE2b-256 of the full plaintext — so chunks
 * cannot be reordered, spliced across files, dropped (count is bound),
 * or substituted without failing authentication, and the reassembled
 * plaintext is hash-verified before it is released on decrypt.
 *
 * This module is buffer-oriented (whole plaintext in memory): at this
 * layer media is already compressed and ≤ ~2 MB on the relay lane, and
 * large-file P2P streaming (Prompt 06) can hash-then-chunk from slices
 * using the same per-chunk primitives exported here. Keys are returned
 * to the caller, who must wrap/encrypt them before storage or transport
 * (per-file keys travel inside the E2EE ratchet envelope, never bare).
 */

import { sealWithNonce, open, AEAD_NONCE_BYTES } from './aead';
import { assertLength, concatBytes, equalBytes, u32be, utf8Encode } from './bytes';
import { DOMAIN_MEDIA_CHUNK, memzero } from './kdf';
import { initSodium } from './sodium';

export const MEDIA_KEY_BYTES = 32;
export const MEDIA_FILE_ID_BYTES = 16;
export const MEDIA_HASH_BYTES = 32;
/** Default chunk size (64 KiB) matching the P2P transfer chunking. */
export const MEDIA_CHUNK_SIZE = 64 * 1024;

export interface EncryptedMedia {
  fileId: Uint8Array;
  contentHash: Uint8Array;
  chunkCount: number;
  chunkSize: number;
  /** Each chunk: nonce(24B) ‖ ciphertext+tag. */
  chunks: Uint8Array[];
}

/** Fresh random per-file encryption key. */
export async function generateMediaKey(): Promise<Uint8Array> {
  const S = await initSodium();
  return S.randombytes_buf(MEDIA_KEY_BYTES);
}

/** BLAKE2b-256 (32-byte generichash) of `data`. */
export async function mediaContentHash(data: Uint8Array): Promise<Uint8Array> {
  const S = await initSodium();
  return S.crypto_generichash(MEDIA_HASH_BYTES, data, null);
}

function chunkAd(fileId: Uint8Array, contentHash: Uint8Array, index: number, count: number): Uint8Array {
  return concatBytes(utf8Encode(DOMAIN_MEDIA_CHUNK), fileId, u32be(index), u32be(count), contentHash);
}

/** Encrypt a single chunk (exported for streaming constructions). */
export async function encryptMediaChunk(
  key: Uint8Array,
  fileId: Uint8Array,
  contentHash: Uint8Array,
  index: number,
  chunkCount: number,
  data: Uint8Array,
): Promise<Uint8Array> {
  const S = await initSodium();
  assertLength(key, MEDIA_KEY_BYTES, 'media key');
  assertLength(fileId, MEDIA_FILE_ID_BYTES, 'media fileId');
  assertLength(contentHash, MEDIA_HASH_BYTES, 'media contentHash');
  const nonce = S.randombytes_buf(AEAD_NONCE_BYTES);
  const ciphertext = await sealWithNonce(data, key, nonce, chunkAd(fileId, contentHash, index, chunkCount));
  return concatBytes(nonce, ciphertext);
}

/** Decrypt a single chunk produced by {@link encryptMediaChunk}. */
export async function decryptMediaChunk(
  key: Uint8Array,
  fileId: Uint8Array,
  contentHash: Uint8Array,
  index: number,
  chunkCount: number,
  chunk: Uint8Array,
): Promise<Uint8Array> {
  assertLength(key, MEDIA_KEY_BYTES, 'media key');
  assertLength(fileId, MEDIA_FILE_ID_BYTES, 'media fileId');
  assertLength(contentHash, MEDIA_HASH_BYTES, 'media contentHash');
  if (chunk.length < AEAD_NONCE_BYTES + 16) {
    throw new Error('aead: decryption failed');
  }
  const nonce = chunk.slice(0, AEAD_NONCE_BYTES);
  const ciphertext = chunk.slice(AEAD_NONCE_BYTES);
  return open(ciphertext, nonce, key, chunkAd(fileId, contentHash, index, chunkCount));
}

/**
 * Encrypt a whole buffer into chunked form under `key`. Returns the
 * metadata + chunks; the caller keeps `key` (wrapped) and transmits the
 * returned structure inside the E2EE envelope/metadata channel.
 */
export async function encryptMedia(
  plaintext: Uint8Array,
  key: Uint8Array,
  chunkSize: number = MEDIA_CHUNK_SIZE,
): Promise<EncryptedMedia> {
  const S = await initSodium();
  assertLength(key, MEDIA_KEY_BYTES, 'media key');
  if (!Number.isInteger(chunkSize) || chunkSize < 1) {
    throw new Error('invalid media chunk size');
  }
  const fileId = S.randombytes_buf(MEDIA_FILE_ID_BYTES);
  const contentHash = await mediaContentHash(plaintext);
  const chunkCount = plaintext.length === 0 ? 0 : Math.ceil(plaintext.length / chunkSize);
  const chunks: Uint8Array[] = [];
  for (let i = 0; i < chunkCount; i++) {
    const slice = plaintext.subarray(i * chunkSize, Math.min(plaintext.length, (i + 1) * chunkSize));
    chunks.push(await encryptMediaChunk(key, fileId, contentHash, i, chunkCount, slice));
  }
  return { fileId, contentHash, chunkCount, chunkSize, chunks };
}

/**
 * Decrypt + reassemble + hash-verify. Throws on any chunk authentication
 * failure, count mismatch (truncation/duplication), or final content
 * hash mismatch. The plaintext is released only after full verification.
 */
export async function decryptMedia(key: Uint8Array, encrypted: EncryptedMedia): Promise<Uint8Array> {
  assertLength(key, MEDIA_KEY_BYTES, 'media key');
  assertLength(encrypted.fileId, MEDIA_FILE_ID_BYTES, 'media fileId');
  assertLength(encrypted.contentHash, MEDIA_HASH_BYTES, 'media contentHash');
  if (encrypted.chunks.length !== encrypted.chunkCount) {
    throw new Error('media: chunk count mismatch');
  }
  const parts: Uint8Array[] = [];
  let total = 0;
  for (let i = 0; i < encrypted.chunkCount; i++) {
    const chunk = encrypted.chunks[i] as Uint8Array;
    const part = await decryptMediaChunk(key, encrypted.fileId, encrypted.contentHash, i, encrypted.chunkCount, chunk);
    parts.push(part);
    total += part.length;
  }
  const plaintext = concatBytes(...parts);
  if (plaintext.length !== total) {
    throw new Error('media: length mismatch');
  }
  const actualHash = await mediaContentHash(plaintext);
  try {
    if (!equalBytes(actualHash, encrypted.contentHash)) {
      throw new Error('media: content hash mismatch');
    }
  } finally {
    memzero(actualHash);
  }
  return plaintext;
}
