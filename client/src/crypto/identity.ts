/**
 * Per-device identity material (AGENTS.md §2/§5):
 *
 *  - Ed25519 identity keypair (signing; server authentication + signed
 *    prekey signatures + safety numbers)
 *  - paired X25519 identity keypair (agreement; X3DH)
 *  - random 16-byte DeviceID
 *  - signed prekey: X25519 keypair whose public key is signed by the
 *    Ed25519 identity key (signature over the 32-byte public key only,
 *    docs/PROTOCOL.md §4.4)
 *  - batch of 32 one-time X25519 prekeys (16-byte keyId + keypair each)
 *
 * X25519 keypairs are derived as (random scalar, `scalarmult_base`), the
 * construction libsodium's `crypto_scalarmult` itself clamps at use time;
 * DH outputs are therefore identical to any other X25519 implementation.
 *
 * Deterministic reconstruction from a 32-byte master seed is provided via
 * {@link identityFromSeed} (HKDF domain-separated sub-seeds) for backup
 * restore/tests. Private keys returned here must be encrypted before
 * storage (Prompt 04's vault worker owns that); nothing here logs them.
 */

import { assertLength, bytesToHex, compareBytes, concatBytes } from './bytes';
import { deriveKey, DOMAIN_IDENTITY_ED_SEED, DOMAIN_IDENTITY_X_SEED, DOMAIN_ONE_TIME_PREKEY_ID_PREFIX, DOMAIN_ONE_TIME_PREKEY_SEED_PREFIX, DOMAIN_SIGNED_PREKEY_SEED, memzero } from './kdf';
import { initSodium } from './sodium';

export const DEVICE_ID_BYTES = 16;
export const ED25519_PUBLIC_KEY_BYTES = 32;
export const ED25519_PRIVATE_KEY_BYTES = 64;
export const ED25519_SIGNATURE_BYTES = 64;
export const X25519_KEY_BYTES = 32;
export const ONE_TIME_PREKEY_COUNT = 32;
export const ONE_TIME_PREKEY_ID_BYTES = 16;

export interface Ed25519KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface X25519KeyPair {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface OneTimePreKey {
  keyId: Uint8Array;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
}

export interface SignedPreKey {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
  /** Ed25519 signature by the identity key over `publicKey` (32B). */
  signature: Uint8Array;
}

export interface DeviceIdentity {
  deviceId: Uint8Array;
  ed25519: Ed25519KeyPair;
  x25519: X25519KeyPair;
  signedPreKey: SignedPreKey;
  oneTimePreKeys: OneTimePreKey[];
}

/** Fresh random X25519 keypair (random scalar + scalarmult_base). */
export async function generateX25519KeyPair(): Promise<X25519KeyPair> {
  const S = await initSodium();
  const privateKey = S.randombytes_buf(X25519_KEY_BYTES);
  const publicKey = S.crypto_scalarmult_base(privateKey);
  return { publicKey, privateKey };
}

/** X25519 keypair from a 32-byte private scalar. */
export async function x25519KeyPairFromPrivate(privateKey: Uint8Array): Promise<X25519KeyPair> {
  const S = await initSodium();
  assertLength(privateKey, X25519_KEY_BYTES, 'X25519 private key');
  return { publicKey: S.crypto_scalarmult_base(privateKey), privateKey: privateKey.slice() };
}

/** Raw X25519 Diffie-Hellman. Throws on invalid/weak public keys. */
export async function x25519Dh(privateKey: Uint8Array, publicKey: Uint8Array): Promise<Uint8Array> {
  const S = await initSodium();
  assertLength(privateKey, X25519_KEY_BYTES, 'X25519 private key');
  assertLength(publicKey, X25519_KEY_BYTES, 'X25519 public key');
  try {
    return S.crypto_scalarmult(privateKey, publicKey);
  } catch {
    throw new Error('x25519: invalid key pair');
  }
}

/** Fresh random 16-byte DeviceID. */
export async function generateDeviceId(): Promise<Uint8Array> {
  const S = await initSodium();
  return S.randombytes_buf(DEVICE_ID_BYTES);
}

async function makeSignedPreKey(
  edPriv: Uint8Array,
  spk: X25519KeyPair,
): Promise<SignedPreKey> {
  const S = await initSodium();
  return {
    publicKey: spk.publicKey,
    privateKey: spk.privateKey,
    signature: S.crypto_sign_detached(spk.publicKey, edPriv),
  };
}

/** Verify a signed-prekey signature under an Ed25519 identity public key. */
export async function verifySignedPreKey(
  identityEd25519PublicKey: Uint8Array,
  signedPreKeyPublicKey: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const S = await initSodium();
  assertLength(identityEd25519PublicKey, ED25519_PUBLIC_KEY_BYTES, 'Ed25519 public key');
  assertLength(signedPreKeyPublicKey, X25519_KEY_BYTES, 'signed prekey public key');
  assertLength(signature, ED25519_SIGNATURE_BYTES, 'signed prekey signature');
  try {
    return S.crypto_sign_verify_detached(signature, signedPreKeyPublicKey, identityEd25519PublicKey);
  } catch {
    return false;
  }
}

/** Generate a complete fresh device identity (all material random). */
export async function generateIdentity(): Promise<DeviceIdentity> {
  const S = await initSodium();
  const ed = S.crypto_sign_keypair();
  const x = await generateX25519KeyPair();
  const spkPair = await generateX25519KeyPair();
  const signedPreKey = await makeSignedPreKey(ed.privateKey, spkPair);

  const oneTimePreKeys: OneTimePreKey[] = [];
  for (let i = 0; i < ONE_TIME_PREKEY_COUNT; i++) {
    const pair = await generateX25519KeyPair();
    oneTimePreKeys.push({
      keyId: S.randombytes_buf(ONE_TIME_PREKEY_ID_BYTES),
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
    });
  }
  return {
    deviceId: S.randombytes_buf(DEVICE_ID_BYTES),
    ed25519: { publicKey: ed.publicKey, privateKey: ed.privateKey },
    x25519: x,
    signedPreKey,
    oneTimePreKeys,
  };
}

/**
 * Deterministically reconstruct an identity from a 32-byte master seed
 * and the device's existing DeviceID. Sub-seeds are HKDF-derived with
 * per-purpose domains. Intended for backup restore (Prompt 08+) and
 * reproducible tests; normal first-run setup uses {@link generateIdentity}.
 */
export async function identityFromSeed(masterSeed: Uint8Array, deviceId: Uint8Array): Promise<DeviceIdentity> {
  const S = await initSodium();
  assertLength(masterSeed, 32, 'identity master seed');
  assertLength(deviceId, DEVICE_ID_BYTES, 'deviceId');

  const edSeed = await deriveKey(masterSeed, DOMAIN_IDENTITY_ED_SEED, 32);
  const ed = S.crypto_sign_seed_keypair(edSeed);
  memzero(edSeed);

  const xSeed = await deriveKey(masterSeed, DOMAIN_IDENTITY_X_SEED, 32);
  const x: X25519KeyPair = { publicKey: S.crypto_scalarmult_base(xSeed), privateKey: xSeed };

  const spkSeed = await deriveKey(masterSeed, DOMAIN_SIGNED_PREKEY_SEED, 32);
  const spkPair: X25519KeyPair = { publicKey: S.crypto_scalarmult_base(spkSeed), privateKey: spkSeed };
  const signedPreKey = await makeSignedPreKey(ed.privateKey, spkPair);

  const oneTimePreKeys: OneTimePreKey[] = [];
  for (let i = 0; i < ONE_TIME_PREKEY_COUNT; i++) {
    const opkSeed = await deriveKey(masterSeed, `${DOMAIN_ONE_TIME_PREKEY_SEED_PREFIX}${i}`, 32);
    const keyId = await deriveKey(masterSeed, `${DOMAIN_ONE_TIME_PREKEY_ID_PREFIX}${i}`, ONE_TIME_PREKEY_ID_BYTES);
    oneTimePreKeys.push({
      keyId,
      publicKey: S.crypto_scalarmult_base(opkSeed),
      privateKey: opkSeed,
    });
  }
  return {
    deviceId: deviceId.slice(),
    ed25519: { publicKey: ed.publicKey, privateKey: ed.privateKey },
    x25519: x,
    signedPreKey,
    oneTimePreKeys,
  };
}

// --- safety numbers ---------------------------------------------------------

export interface SafetyNumber {
  /** 60 decimal digits, no separators. */
  digits: string;
  /** The 60 digits as 12 groups of 5 separated by single spaces. */
  formatted: string;
  /** Scannable QR payload (single line, sorted-pair order). */
  qrPayload: string;
}

const SAFETY_ROUNDS = 5; // iterated BLAKE2b-512 applications (AGENTS.md §5)

/**
 * Deterministic safety number for a pair of Ed25519 identity public keys
 * (AGENTS.md §5). Algorithm:
 *
 *  1. Sort the two public keys lexicographically (hence symmetry).
 *  2. `state = BLAKE2b-512(sortedA ‖ sortedB)`, then iterate
 *     `state = BLAKE2b-512(state)` for a total of 5 applications.
 *  3. For each of 12 groups, interpret the next 5 bytes of `state` as a
 *     big-endian integer, reduce mod 100000, and zero-pad to 5 digits.
 *
 * `qrPayload` is `nullwire://safety/v1/<hexA>/<hexB>/<digits>` with the
 * keys in sorted order. The function is pure and deterministic: equal
 * key pairs always yield equal safety numbers on every client.
 */
export async function safetyNumber(
  pubA: Uint8Array,
  pubB: Uint8Array,
): Promise<SafetyNumber> {
  const S = await initSodium();
  assertLength(pubA, ED25519_PUBLIC_KEY_BYTES, 'identity public key A');
  assertLength(pubB, ED25519_PUBLIC_KEY_BYTES, 'identity public key B');
  const [first, second] = compareBytes(pubA, pubB) <= 0 ? [pubA, pubB] : [pubB, pubA];

  let state = S.crypto_generichash(64, concatBytes(first, second), null);
  for (let round = 1; round < SAFETY_ROUNDS; round++) {
    state = S.crypto_generichash(64, state, null);
  }

  const groups: string[] = [];
  for (let g = 0; g < 12; g++) {
    let value = 0;
    for (let i = 0; i < 5; i++) {
      value = value * 256 + (state[g * 5 + i] ?? 0);
    }
    groups.push(String(value % 100000).padStart(5, '0'));
  }
  const digits = groups.join('');
  return {
    digits,
    formatted: groups.join(' '),
    qrPayload: `nullwire://safety/v1/${bytesToHex(first)}/${bytesToHex(second)}/${digits}`,
  };
}
