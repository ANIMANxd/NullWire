/**
 * Authentication primitives for the Cloudflare relay — byte-compatible
 * with the Go relay (server/internal/auth):
 *
 *  - Ed25519 challenge-response verified with native WebCrypto
 *    (`crypto.subtle.verify("Ed25519", …)`), signature over nonce‖DeviceID.
 *  - Single-use invite tokens with the EXACT Go 32-byte layout:
 *      expiry u64BE (8B) ‖ jti random (8B) ‖ tag (16B)
 *    tag = HMAC-SHA256(secret, "NullWire-invite-v1" ‖ expiry ‖ jti)[:16]
 *    (the domain prefix is part of Go's mintTag and is included here so
 *    tokens are interchangeable between the Go CLI and this relay).
 *  - Allowlist admission from comma/space-separated 64-char hex keys.
 */

const INVITE_DOMAIN = new TextEncoder().encode('NullWire-invite-v1');
export const INVITE_TOKEN_LEN = 32;

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || /[^0-9a-fA-F]/.test(clean)) {
    throw new Error('invalid hex');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Parse a comma/space-separated allowlist env value into a lowercase hex set. */
export function parseAllowlist(value: string | undefined): Set<string> {
  const out = new Set<string>();
  if (value === undefined) return out;
  for (const entry of value.split(/[\s,]+/)) {
    const trimmed = entry.trim().toLowerCase();
    if (/^[0-9a-f]{64}$/.test(trimmed)) out.add(trimmed);
  }
  return out;
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', data as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

async function hmacTag(secret: Uint8Array, expiryBytes: Uint8Array, jti: Uint8Array): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey('raw', secret as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, concatBytes(INVITE_DOMAIN, expiryBytes, jti) as BufferSource);
  return new Uint8Array(mac).slice(0, 16);
}

function u64be(value: number): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value), false);
  return out;
}

function readU64be(bytes: Uint8Array): number {
  return Number(new DataView(bytes.buffer, bytes.byteOffset, 8).getBigUint64(0, false));
}

/** Deterministic invite mint (fixed expiry+jti) — the shape the Go CLI produces. */
export async function mintInviteToken(
  secret: string | Uint8Array,
  expiryUnixSec: number,
  jti: Uint8Array,
): Promise<Uint8Array> {
  const secretBytes = typeof secret === 'string' ? new TextEncoder().encode(secret) : secret;
  if (secretBytes.length === 0) throw new Error('invite secret is empty');
  if (jti.length !== 8) throw new Error('invite jti must be 8 bytes');
  const expiryBytes = u64be(Math.trunc(expiryUnixSec));
  const tag = await hmacTag(secretBytes, expiryBytes, jti);
  return concatBytes(expiryBytes, jti, tag);
}

/** Mint a fresh invite token (random jti) expiring ttlSec from nowSec. */
export async function mintInvite(
  secret: string | Uint8Array,
  ttlSec: number,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<Uint8Array> {
  if (!Number.isFinite(ttlSec) || ttlSec <= 0) throw new Error('invite ttl must be positive');
  const jti = crypto.getRandomValues(new Uint8Array(8));
  return mintInviteToken(secret, nowSec + Math.trunc(ttlSec), jti);
}

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  const webcrypto = crypto as Crypto & { timingSafeEqual?: (x: Uint8Array, y: Uint8Array) => boolean };
  if (typeof webcrypto.timingSafeEqual === 'function') {
    try {
      return webcrypto.timingSafeEqual(a, b);
    } catch {
      return false;
    }
  }
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

export interface InviteVerifyResult {
  ok: boolean;
  /** Unix expiry seconds when the token shape parsed, else 0. */
  expiresAt: number;
}

/**
 * Stateless invite verification (tag + expiry), mirroring Go's
 * InviteRedeemer.Redeem minus the single-use set (the DO checks and
 * records redemption atomically in SQLite). Token is valid strictly
 * before its expiry second.
 */
export async function verifyInviteToken(
  secret: string | Uint8Array | undefined,
  token: Uint8Array,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<InviteVerifyResult> {
  const secretBytes = secret === undefined ? new Uint8Array(0) : typeof secret === 'string' ? new TextEncoder().encode(secret) : secret;
  if (secretBytes.length === 0 || token.length !== INVITE_TOKEN_LEN) return { ok: false, expiresAt: 0 };
  const expiryBytes = token.subarray(0, 8);
  const expiresAt = readU64be(expiryBytes);
  if (expiresAt === 0 || nowSec >= expiresAt) return { ok: false, expiresAt };
  const jti = token.subarray(8, 16);
  const expected = await hmacTag(secretBytes, expiryBytes, jti);
  const ok = timingSafeEqual(expected, token.subarray(16, 32));
  return { ok, expiresAt };
}

/** Verify an Ed25519 signature with native WebCrypto. */
export async function verifyEd25519(
  publicKeyBytes: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
): Promise<boolean> {
  try {
    const key = await crypto.subtle.importKey(
      'raw',
      publicKeyBytes as BufferSource,
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    return await crypto.subtle.verify('Ed25519', key, signature as BufferSource, message as BufferSource);
  } catch {
    return false;
  }
}
