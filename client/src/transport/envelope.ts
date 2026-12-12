/**
 * Outer E2EE envelope wrapping a Double Ratchet ciphertext (Prompt 05).
 *
 * The ratchet envelope itself (header‖nonce‖ciphertext, Prompt 03) does not
 * carry the X3DH bootstrap data a responder needs for the *first* message
 * from a peer: the initiator ephemeral public key, the initiator identity
 * X25519/Ed25519 public keys, and the consumed one-time-prekey keyId. This
 * outer wrapper carries that bootstrap header in cleartext on the first
 * message only (flags bit 0); later messages are 2-byte header + ratchet
 * envelope. The bootstrap fields are authenticated indirectly: a tampered
 * ephemeral/X25519 key makes the responder derive a different shared
 * secret and AEAD decryption fails (DoS only, never impersonation — the
 * sender's identity keys are trust-rooted via the QR contact exchange and
 * the fetched bundle's signed-prekey signature).
 *
 * Layout: version(1B = 0x01) ‖ flags(1B) ‖ [x3dh…] ‖ ratchetEnvelope
 * flags: bit0 = X3DH bootstrap present, bit1 = one-time prekey present,
 * bit2 (Prompt 06) = payload is a media wire (mediaEnvelope.ts), not a
 * bare ratchet envelope.
 * x3dh block: ephemeralPub(32) ‖ initiatorX25519Pub(32) ‖
 *             initiatorEd25519Pub(32) ‖ [oneTimePreKeyId(16)]
 */

import { assertLength, concatBytes } from '../crypto/bytes';

export const ENVELOPE_VERSION = 0x01;
const FLAG_X3DH = 0x01;
const FLAG_OPK = 0x02;
const FLAG_MEDIA = 0x04;
const X3DH_BLOCK_BYTES = 96;
const OPK_ID_BYTES = 16;

export interface X3dhBootstrap {
  ephemeralPublicKey: Uint8Array;
  initiatorX25519PublicKey: Uint8Array;
  initiatorEd25519PublicKey: Uint8Array;
  /** Consumed one-time prekey keyId, or null for signed-prekey fallback. */
  oneTimePreKeyId: Uint8Array | null;
}

export interface ParsedEnvelope {
  x3dh: X3dhBootstrap | null;
  ratchetEnvelope: Uint8Array;
  /** True when the payload is a media wire rather than a bare ratchet envelope. */
  media: boolean;
}

/** Wrap a ratchet envelope, optionally carrying the X3DH bootstrap block. */
export function buildEnvelope(
  x3dh: X3dhBootstrap | null,
  ratchetEnvelope: Uint8Array,
  options: { media?: boolean } = {},
): Uint8Array {
  if (ratchetEnvelope.length === 0) {
    throw new Error('envelope: empty ratchet envelope');
  }
  const mediaFlag = options.media === true ? FLAG_MEDIA : 0;
  if (x3dh === null) {
    return concatBytes(new Uint8Array([ENVELOPE_VERSION, mediaFlag]), ratchetEnvelope);
  }
  assertLength(x3dh.ephemeralPublicKey, 32, 'ephemeralPublicKey');
  assertLength(x3dh.initiatorX25519PublicKey, 32, 'initiatorX25519PublicKey');
  assertLength(x3dh.initiatorEd25519PublicKey, 32, 'initiatorEd25519PublicKey');
  const flags = FLAG_X3DH | (x3dh.oneTimePreKeyId !== null ? FLAG_OPK : 0) | mediaFlag;
  const head = new Uint8Array([ENVELOPE_VERSION, flags]);
  const parts: Uint8Array[] = [
    head,
    x3dh.ephemeralPublicKey,
    x3dh.initiatorX25519PublicKey,
    x3dh.initiatorEd25519PublicKey,
  ];
  if (x3dh.oneTimePreKeyId !== null) {
    assertLength(x3dh.oneTimePreKeyId, OPK_ID_BYTES, 'oneTimePreKeyId');
    parts.push(x3dh.oneTimePreKeyId);
  }
  parts.push(ratchetEnvelope);
  return concatBytes(...parts);
}

/** Parse an outer envelope. Throws on any structural malformation. */
export function parseEnvelope(bytes: Uint8Array): ParsedEnvelope {
  if (bytes.length < 2) {
    throw new Error('envelope: truncated envelope');
  }
  if ((bytes[0] ?? 0) !== ENVELOPE_VERSION) {
    throw new Error('envelope: unsupported envelope version');
  }
  const flags = bytes[1] ?? 0;
  if ((flags & ~(FLAG_X3DH | FLAG_OPK | FLAG_MEDIA)) !== 0) {
    throw new Error('envelope: unknown envelope flags');
  }
  const hasX3dh = (flags & FLAG_X3DH) !== 0;
  const hasOpk = (flags & FLAG_OPK) !== 0;
  const media = (flags & FLAG_MEDIA) !== 0;
  if (hasOpk && !hasX3dh) {
    throw new Error('envelope: one-time prekey flag without X3DH block');
  }
  let offset = 2;
  let x3dh: X3dhBootstrap | null = null;
  if (hasX3dh) {
    const blockLen = X3DH_BLOCK_BYTES + (hasOpk ? OPK_ID_BYTES : 0);
    if (bytes.length - offset <= blockLen) {
      throw new Error('envelope: truncated X3DH block');
    }
    x3dh = {
      ephemeralPublicKey: bytes.slice(offset, offset + 32),
      initiatorX25519PublicKey: bytes.slice(offset + 32, offset + 64),
      initiatorEd25519PublicKey: bytes.slice(offset + 64, offset + 96),
      oneTimePreKeyId: hasOpk ? bytes.slice(offset + 96, offset + 112) : null,
    };
    offset += blockLen;
  }
  const ratchetEnvelope = bytes.slice(offset);
  if (ratchetEnvelope.length === 0) {
    throw new Error('envelope: missing ratchet envelope');
  }
  return { x3dh, ratchetEnvelope, media };
}
