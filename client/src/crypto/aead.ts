/**
 * Authenticated encryption wrappers: XChaCha20-Poly1305-IETF via libsodium
 * (`crypto_aead_xchacha20poly1305_ietf_*`), the only AEAD NullWire uses
 * (AGENTS.md §5).
 *
 * Every seal/open requires explicit associated data (AD) — there is no
 * AD-less entry point — so callers must bind protocol context (headers,
 * device IDs, chunk indices) into the authentication tag. Nonces are
 * fresh random 24-byte values per seal ({@link seal}); the deterministic
 * {@link sealWithNonce} exists for chunked-media construction where the
 * chunk index is bound in AD and the nonce is still drawn fresh by the
 * caller — prefer {@link seal} everywhere else.
 *
 * Decryption failures throw a single generic error: authentication
 * failure details are never distinguished for callers.
 */

import { assertLength } from './bytes';
import { initSodium } from './sodium';

export const AEAD_KEY_BYTES = 32;
export const AEAD_NONCE_BYTES = 24;
export const AEAD_TAG_BYTES = 16;

export interface SealedMessage {
  nonce: Uint8Array;
  ciphertext: Uint8Array;
}

/**
 * Seal `message` under `key` with associated data `ad` and a fresh random
 * 24-byte nonce. The AD argument is mandatory (pass an empty array only
 * when there is genuinely no context to bind).
 */
export async function seal(
  message: Uint8Array,
  key: Uint8Array,
  ad: Uint8Array,
): Promise<SealedMessage> {
  const S = await initSodium();
  assertLength(key, AEAD_KEY_BYTES, 'AEAD key');
  const nonce = S.randombytes_buf(AEAD_NONCE_BYTES);
  const ciphertext = S.crypto_aead_xchacha20poly1305_ietf_encrypt(
    message,
    ad,
    null,
    nonce,
    key,
  );
  return { nonce, ciphertext };
}

/**
 * Seal with a caller-supplied nonce. The caller is responsible for never
 * reusing a (key, nonce) pair; chunked media derives uniqueness from
 * fresh random nonces per chunk.
 */
export async function sealWithNonce(
  message: Uint8Array,
  key: Uint8Array,
  nonce: Uint8Array,
  ad: Uint8Array,
): Promise<Uint8Array> {
  const S = await initSodium();
  assertLength(key, AEAD_KEY_BYTES, 'AEAD key');
  assertLength(nonce, AEAD_NONCE_BYTES, 'AEAD nonce');
  return S.crypto_aead_xchacha20poly1305_ietf_encrypt(message, ad, null, nonce, key);
}

/**
 * Open a ciphertext sealed under `key`/`nonce`/`ad`. Throws a generic
 * `aead: decryption failed` on any authentication failure (wrong key,
 * wrong AD, tampered ciphertext/nonce, truncation).
 */
export async function open(
  ciphertext: Uint8Array,
  nonce: Uint8Array,
  key: Uint8Array,
  ad: Uint8Array,
): Promise<Uint8Array> {
  const S = await initSodium();
  assertLength(key, AEAD_KEY_BYTES, 'AEAD key');
  assertLength(nonce, AEAD_NONCE_BYTES, 'AEAD nonce');
  if (ciphertext.length < AEAD_TAG_BYTES) {
    throw new Error('aead: decryption failed');
  }
  try {
    return S.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      ciphertext,
      ad,
      nonce,
      key,
    );
  } catch {
    throw new Error('aead: decryption failed');
  }
}
