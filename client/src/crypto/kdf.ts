/**
 * Key derivation for NullWire (libsodium HMAC-SHA256 / Argon2id only —
 * AGENTS.md §5, never custom primitives):
 *
 *  - {@link hkdfSha256}: RFC 5869 HKDF-SHA256 built on
 *    `crypto_auth_hmacsha256`, with the salt and `info` handled exactly as
 *    the RFC specifies. All NullWire derivations route through explicit
 *    domain-separation constants below so keys for different purposes are
 *    cryptographically independent even from identical input keying
 *    material.
 *  - {@link deriveBackupKey} / {@link deriveVaultKey}: Argon2id
 *    (`crypto_pwhash`, interactive limits by default) followed by a
 *    domain-separated HKDF squeeze, so backup and vault keys differ even
 *    for the same passphrase + salt.
 *  - {@link memzero}: secure zero-fill for key material once consumed.
 *
 * Nothing in this module logs keys, passphrases, or derived material.
 */

import { assertLength, concatBytes, utf8Encode } from './bytes';
import { initSodium } from './sodium';

/** Domain-separation info strings (UTF-8) for every NullWire KDF use. */
export const DOMAIN_X3DH = 'NullWire-v1-X3DH';
export const DOMAIN_ROOT_RATCHET = 'NullWire-v1-RootRatchet';
export const DOMAIN_CHAIN_RATCHET = 'NullWire-v1-ChainRatchet';
export const DOMAIN_BACKUP = 'NullWire-v1-Backup';
export const DOMAIN_VAULT = 'NullWire-v1-Vault';
export const DOMAIN_IDENTITY_ED_SEED = 'NullWire-v1-IdentityEdSeed';
export const DOMAIN_IDENTITY_X_SEED = 'NullWire-v1-IdentityXSeed';
export const DOMAIN_SIGNED_PREKEY_SEED = 'NullWire-v1-SignedPreKeySeed';
export const DOMAIN_ONE_TIME_PREKEY_SEED_PREFIX = 'NullWire-v1-OneTimePreKeySeed:';
export const DOMAIN_ONE_TIME_PREKEY_ID_PREFIX = 'NullWire-v1-OneTimePreKeyID:';
export const DOMAIN_MEDIA_CHUNK = 'NullWire-v1-MediaChunk';
export const DOMAIN_SESSION_STATE = 'NullWire-v1-SessionState';
export const DOMAIN_USER_SEED = 'NullWire-v1-UserSeed';
export const DOMAIN_LINK_TRANSFER = 'NullWire-v1-LinkTransfer';

/** Maximum HKDF output length (255 blocks × 32 bytes, RFC 5869). */
export const HKDF_MAX_LEN = 255 * 32;

const HMAC_BYTES = 32;
const HMAC_BLOCK_BYTES = 64;

/**
 * HMAC-SHA256 for the HKDF extract step, where the key (salt) may have
 * any length per RFC 5869. libsodium's `crypto_auth_hmacsha256` requires
 * an exactly 32-byte key; per the HMAC key-processing rules that is
 * equivalent for salts of length ≤ 32 (zero-padded) and > 64 (hashed to
 * 32 bytes). Salts of 33–64 bytes fall back to the textbook HMAC
 * construction over libsodium's SHA-256. All internal NullWire salts are
 * 32 bytes (or the zero salt), taking the direct libsodium path.
 */
type SodiumModule = Awaited<ReturnType<typeof initSodium>>;

function manualHmacSha256(S: SodiumModule, key: Uint8Array, message: Uint8Array): Uint8Array {
  const hashedKey = key.length > HMAC_BLOCK_BYTES ? S.crypto_hash_sha256(key) : key;
  const padded = new Uint8Array(HMAC_BLOCK_BYTES);
  padded.set(hashedKey);
  const innerPad = new Uint8Array(HMAC_BLOCK_BYTES);
  const outerPad = new Uint8Array(HMAC_BLOCK_BYTES);
  for (let i = 0; i < HMAC_BLOCK_BYTES; i++) {
    const b = padded[i] ?? 0;
    innerPad[i] = b ^ 0x36;
    outerPad[i] = b ^ 0x5c;
  }
  const innerHash = S.crypto_hash_sha256(concatBytes(innerPad, message));
  return S.crypto_hash_sha256(concatBytes(outerPad, innerHash));
}

function hmacWithExtractKey(S: SodiumModule, salt: Uint8Array, ikm: Uint8Array): Uint8Array {
  if (salt.length === HMAC_BYTES) {
    return S.crypto_auth_hmacsha256(ikm, salt);
  }
  if (salt.length < HMAC_BYTES) {
    const padded = new Uint8Array(HMAC_BYTES);
    padded.set(salt);
    return S.crypto_auth_hmacsha256(ikm, padded);
  }
  if (salt.length > HMAC_BLOCK_BYTES) {
    return S.crypto_auth_hmacsha256(ikm, S.crypto_hash_sha256(salt));
  }
  return manualHmacSha256(S, salt, ikm);
}

/**
 * RFC 5869 HKDF-SHA256.
 *
 * @param ikm input keying material
 * @param salt extraction salt; `null` means zeros(HMAC length) per RFC
 * @param info context/application-specific info bytes
 * @param length desired output length in bytes (1..8160)
 */
export async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array | null,
  info: Uint8Array,
  length: number,
): Promise<Uint8Array> {
  if (!Number.isInteger(length) || length < 1 || length > HKDF_MAX_LEN) {
    throw new Error(`invalid HKDF output length: ${length}`);
  }
  const S = await initSodium();
  const prk = hmacWithExtractKey(S, salt ?? new Uint8Array(HMAC_BYTES), ikm);

  const blocks = Math.ceil(length / HMAC_BYTES);
  let previous: Uint8Array = new Uint8Array(0);
  const parts: Uint8Array[] = [];
  for (let i = 1; i <= blocks; i++) {
    previous = S.crypto_auth_hmacsha256(
      concatBytes(previous, info, new Uint8Array([i])),
      prk,
    );
    parts.push(previous);
  }
  return concatBytes(...parts).subarray(0, length);
}

/**
 * Domain-separated HKDF: `info` is the UTF-8 encoding of `domain`.
 * `salt` defaults to the RFC 5869 all-zero salt.
 */
export async function deriveKey(
  ikm: Uint8Array,
  domain: string,
  length: number,
  salt: Uint8Array | null = null,
): Promise<Uint8Array> {
  return hkdfSha256(ikm, salt, utf8Encode(domain), length);
}

/**
 * Securely zero a buffer in place (libsodium `memzero` semantics; a
 * filled Uint8Array is wiped before the caller's reference is dropped).
 * Returns the same buffer for convenience.
 */
export function memzero(buf: Uint8Array): Uint8Array {
  buf.fill(0);
  return buf;
}

/** Optional Argon2id cost overrides (defaults: libsodium interactive). */
export interface PassphraseKdfOptions {
  opsLimit?: number;
  memLimit?: number;
}

/**
 * Derive a 32-byte key from a passphrase with Argon2id, then squeeze it
 * through domain-separated HKDF so distinct domains yield independent
 * keys from identical passphrase+salt inputs.
 *
 * @param passphrase user passphrase (string is UTF-8 encoded by libsodium)
 * @param salt 16-byte `crypto_pwhash` salt (caller-generated/stored)
 * @param domain domain-separation info string, e.g. DOMAIN_BACKUP
 */
export async function deriveKeyFromPassphrase(
  passphrase: string | Uint8Array,
  salt: Uint8Array,
  domain: string,
  options: PassphraseKdfOptions = {},
): Promise<Uint8Array> {
  const S = await initSodium();
  assertLength(salt, S.crypto_pwhash_SALTBYTES, 'passphrase salt');
  const opsLimit = options.opsLimit ?? S.crypto_pwhash_OPSLIMIT_INTERACTIVE;
  const memLimit = options.memLimit ?? S.crypto_pwhash_MEMLIMIT_INTERACTIVE;
  const raw = S.crypto_pwhash(
    32,
    passphrase,
    salt,
    opsLimit,
    memLimit,
    S.crypto_pwhash_ALG_ARGON2ID13,
  );
  try {
    return await deriveKey(raw, domain, 32);
  } finally {
    memzero(raw);
  }
}

/** Backup-master-key derivation (24-word phrase or passphrase → key). */
export async function deriveBackupKey(
  passphrase: string | Uint8Array,
  salt: Uint8Array,
  options: PassphraseKdfOptions = {},
): Promise<Uint8Array> {
  return deriveKeyFromPassphrase(passphrase, salt, DOMAIN_BACKUP, options);
}

/** Local vault key derivation (PIN/passphrase → storage master key). */
export async function deriveVaultKey(
  passphrase: string | Uint8Array,
  salt: Uint8Array,
  options: PassphraseKdfOptions = {},
): Promise<Uint8Array> {
  return deriveKeyFromPassphrase(passphrase, salt, DOMAIN_VAULT, options);
}
