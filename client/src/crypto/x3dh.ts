/**
 * X3DH key agreement (Signal X3DH, specialised to NullWire bundles):
 *
 *  - Initiator (Alice) fetches Bob's bundle (identity keys, signed prekey,
 *    optionally one one-time prekey), verifies the signed-prekey signature
 *    under Bob's identity Ed25519 key, generates an ephemeral X25519 key,
 *    and computes DH1..DH4 (DH4 only with a one-time prekey).
 *  - Responder (Bob) recomputes the same DH values from the initiator's
 *    ephemeral public key (carried as the first Double-Ratchet header DH
 *    key), the initiator's identity X25519 public key (obtained from the
 *    verified contact record), his signed-prekey keypair, and — when the
 *    bundle fetch consumed one — the matching one-time prekey private key
 *    located by keyId.
 *
 * Shared secret: HKDF-SHA256 over `F ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4]` where
 * `F` is 32 bytes of 0xFF (the X3DH `F` prefix), zero salt, info
 * `NullWire-v1-X3DH`, output 32 bytes. Both sides feed periodic DH
 * outputs only — ephemeral private keys are zeroed after use here.
 */

import { assertLength, concatBytes, equalBytes } from './bytes';
import { generateX25519KeyPair, verifySignedPreKey, x25519Dh, type DeviceIdentity, type X25519KeyPair } from './identity';
import { deriveKey, DOMAIN_X3DH, memzero } from './kdf';

const F_PREFIX = new Uint8Array(32).fill(0xff);

/** Public parts of a peer prekey bundle, as returned by PREKEY_FETCH. */
export interface PreKeyBundlePublic {
  identityEd25519PublicKey: Uint8Array;
  identityX25519PublicKey: Uint8Array;
  signedPreKeyPublicKey: Uint8Array;
  signedPreKeySignature: Uint8Array;
  oneTimePreKey: { keyId: Uint8Array; publicKey: Uint8Array } | null;
}

export interface InitiatorResult {
  sharedSecret: Uint8Array;
  ephemeralKeyPair: X25519KeyPair;
  /** keyId of the consumed one-time prekey, or null (signed-prekey fallback). */
  usedOneTimePreKeyId: Uint8Array | null;
}

async function sharedSecretFromDhs(dhs: Uint8Array[]): Promise<Uint8Array> {
  const ikm = concatBytes(F_PREFIX, ...dhs);
  try {
    return await deriveKey(ikm, DOMAIN_X3DH, 32);
  } finally {
    memzero(ikm);
    for (const dh of dhs) {
      memzero(dh);
    }
  }
}

/** Run X3DH as the initiator against `theirBundle`. */
export async function x3dhInitiator(
  ours: DeviceIdentity,
  theirBundle: PreKeyBundlePublic,
): Promise<InitiatorResult> {
  assertLength(theirBundle.identityEd25519PublicKey, 32, 'identityEd25519PublicKey');
  assertLength(theirBundle.identityX25519PublicKey, 32, 'identityX25519PublicKey');
  assertLength(theirBundle.signedPreKeyPublicKey, 32, 'signedPreKeyPublicKey');
  assertLength(theirBundle.signedPreKeySignature, 64, 'signedPreKeySignature');

  const valid = await verifySignedPreKey(
    theirBundle.identityEd25519PublicKey,
    theirBundle.signedPreKeyPublicKey,
    theirBundle.signedPreKeySignature,
  );
  if (!valid) {
    throw new Error('x3dh: invalid signed prekey signature');
  }

  const ephemeralKeyPair = await generateX25519KeyPair();
  const dh1 = await x25519Dh(ephemeralKeyPair.privateKey, theirBundle.signedPreKeyPublicKey);
  const dh2 = await x25519Dh(ours.x25519.privateKey, theirBundle.signedPreKeyPublicKey);
  const dh3 = await x25519Dh(ours.x25519.privateKey, theirBundle.identityX25519PublicKey);
  const dhs = [dh1, dh2, dh3];

  let usedOneTimePreKeyId: Uint8Array | null = null;
  if (theirBundle.oneTimePreKey !== null) {
    assertLength(theirBundle.oneTimePreKey.keyId, 16, 'oneTimePreKey.keyId');
    assertLength(theirBundle.oneTimePreKey.publicKey, 32, 'oneTimePreKey.publicKey');
    dhs.push(await x25519Dh(ephemeralKeyPair.privateKey, theirBundle.oneTimePreKey.publicKey));
    usedOneTimePreKeyId = theirBundle.oneTimePreKey.keyId.slice();
  }

  const sharedSecret = await sharedSecretFromDhs(dhs);
  return { sharedSecret, ephemeralKeyPair, usedOneTimePreKeyId };
}

export interface ResponderParams {
  /** Initiator ephemeral public key (first ratchet header DH key). */
  ephemeralPublicKey: Uint8Array;
  /** Initiator identity X25519 public key, from the verified contact. */
  initiatorIdentityX25519PublicKey: Uint8Array;
  /** One-time prekey keyId consumed by the fetch, or null for fallback. */
  oneTimePreKeyId: Uint8Array | null;
}

/** Run X3DH as the responder (bundle owner). */
export async function x3dhResponder(
  ours: DeviceIdentity,
  params: ResponderParams,
): Promise<{ sharedSecret: Uint8Array }> {
  assertLength(params.ephemeralPublicKey, 32, 'ephemeralPublicKey');
  assertLength(params.initiatorIdentityX25519PublicKey, 32, 'initiatorIdentityX25519PublicKey');

  const dh1 = await x25519Dh(ours.signedPreKey.privateKey, params.ephemeralPublicKey);
  const dh2 = await x25519Dh(ours.signedPreKey.privateKey, params.initiatorIdentityX25519PublicKey);
  const dh3 = await x25519Dh(ours.x25519.privateKey, params.initiatorIdentityX25519PublicKey);
  const dhs = [dh1, dh2, dh3];

  if (params.oneTimePreKeyId !== null) {
    assertLength(params.oneTimePreKeyId, 16, 'oneTimePreKeyId');
    const opk = ours.oneTimePreKeys.find((candidate) => equalBytes(candidate.keyId, params.oneTimePreKeyId as Uint8Array));
    if (opk === undefined) {
      throw new Error('x3dh: unknown one-time prekey');
    }
    dhs.push(await x25519Dh(opk.privateKey, params.ephemeralPublicKey));
  }

  const sharedSecret = await sharedSecretFromDhs(dhs);
  return { sharedSecret };
}
