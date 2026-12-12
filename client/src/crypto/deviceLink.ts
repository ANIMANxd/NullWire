/**
 * Multi-device identity & linking cryptography (Prompt 09).
 *
 * Model: a long-term **UserIdentity** (Ed25519 master keypair, held only
 * by the primary device) authorizes per-device keys with signed
 * **DeviceCertificates**. The UserID is derived from the user public key
 * (BLAKE2b-128 of a domain prefix ‖ pubkey), so any device can check that
 * a certificate really belongs to the claimed user without trusting the
 * certificate's own `userId` field. Revocations are separately signed
 * statements from the same master key.
 *
 * Device linking: a new device generates its device identity (Prompt 03)
 * plus an ephemeral X25519 keypair and shows a **link request** (QR/paste:
 * device id + device pubkeys + ephemeral pubkey). The existing device
 * issues a certificate for those keys and seals the transfer bundle
 * (certificate, contact directory, groups, recent text history) to the
 * ephemeral pubkey (X25519 → HKDF → XChaCha20-Poly1305, AD binds both
 * ephemeral keys). Only the new device holds the ephemeral private key,
 * so the bundle is unreadable to the relay (which never sees it in this
 * implementation — the channels are QR/paste; a WebRTC DataChannel can
 * carry the same sealed envelope later, see PROGRESS.md).
 *
 * Canonical signed bytes (all integers big-endian):
 *   DeviceCertificate: "NullWire-v1-DeviceCert\0" ‖ userId(16)
 *     ‖ deviceId(16) ‖ deviceEdPub(32) ‖ deviceXPub(32)
 *     ‖ issuedAtMs u64 ‖ expiresAtMs u64 ‖ labelLen u16 ‖ label
 *   DeviceRevocation:  "NullWire-v1-DeviceRevoke\0" ‖ userId(16)
 *     ‖ deviceId(16) ‖ revokedAtMs u64 ‖ reasonLen u16 ‖ reason
 *
 * Pure crypto only (libsodium via the shared helpers); nothing logs keys.
 */

import { seal, open } from './aead';
import { assertLength, bytesToHex, concatBytes, hexToBytes, utf8Encode } from './bytes';
import { x25519Dh, generateX25519KeyPair, type DeviceIdentity, type Ed25519KeyPair } from './identity';
import { deriveKey, DOMAIN_LINK_TRANSFER, DOMAIN_USER_SEED, memzero } from './kdf';
import { initSodium } from './sodium';

export const USER_ID_BYTES = 16;
export const DEFAULT_CERT_TTL_MS = 5 * 365 * 24 * 60 * 60 * 1000; // 5 years

const USER_ID_DOMAIN = 'NullWire-v1-UserID';
const CERT_DOMAIN = 'NullWire-v1-DeviceCert';
const REVOKE_DOMAIN = 'NullWire-v1-DeviceRevoke';
const MAX_LABEL_CHARS = 64;

function u16be(v: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v, false);
  return b;
}

function u64be(v: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(Math.trunc(v)), false);
  return b;
}

function hexBytes(value: string, bytes: number, field: string): Uint8Array {
  let out: Uint8Array;
  try {
    out = hexToBytes(value);
  } catch {
    throw new Error(`deviceLink: invalid ${field}`);
  }
  assertLength(out, bytes, field);
  return out;
}

function isHexOf(value: unknown, hexChars: number): value is string {
  return typeof value === 'string' && new RegExp(`^[0-9a-fA-F]{${hexChars}}$`).test(value);
}

// --- UserIdentity ------------------------------------------------------------

export interface UserIdentity {
  /** Derived 16-byte UserID. */
  userId: Uint8Array;
  ed25519: Ed25519KeyPair;
}

/** Derive the 16-byte UserID from a user Ed25519 public key. */
export async function deriveUserId(userEd25519PublicKey: Uint8Array): Promise<Uint8Array> {
  const S = await initSodium();
  assertLength(userEd25519PublicKey, 32, 'user Ed25519 public key');
  return S.crypto_generichash(16, concatBytes(utf8Encode(USER_ID_DOMAIN), userEd25519PublicKey), null);
}

/** Fresh random UserIdentity (primary-device master keypair). */
export async function generateUserIdentity(): Promise<UserIdentity> {
  const S = await initSodium();
  const ed = S.crypto_sign_keypair();
  return {
    userId: await deriveUserId(ed.publicKey),
    ed25519: { publicKey: ed.publicKey, privateKey: ed.privateKey },
  };
}

/** Deterministically reconstruct a UserIdentity from a 32-byte seed (tests/backup). */
export async function userIdentityFromSeed(seed: Uint8Array): Promise<UserIdentity> {
  const S = await initSodium();
  assertLength(seed, 32, 'user identity seed');
  const edSeed = await deriveKey(seed, DOMAIN_USER_SEED, 32);
  const ed = S.crypto_sign_seed_keypair(edSeed);
  memzero(edSeed);
  return {
    userId: await deriveUserId(ed.publicKey),
    ed25519: { publicKey: ed.publicKey, privateKey: ed.privateKey },
  };
}

// --- DeviceCertificate ---------------------------------------------------------

export interface DeviceCertificate {
  version: 1;
  userIdHex: string;
  deviceIdHex: string;
  deviceEd25519PublicKeyHex: string;
  deviceX25519PublicKeyHex: string;
  label: string;
  issuedAtMs: number;
  expiresAtMs: number;
  signatureHex: string;
}

export interface IssueCertificateInput {
  userPrivateKey: Uint8Array;
  userPublicKey: Uint8Array;
  deviceId: Uint8Array;
  deviceEd25519PublicKey: Uint8Array;
  deviceX25519PublicKey: Uint8Array;
  label: string;
  issuedAtMs: number;
  expiresAtMs?: number;
}

function certSigningBytes(fields: {
  userIdHex: string;
  deviceIdHex: string;
  deviceEd25519PublicKeyHex: string;
  deviceX25519PublicKeyHex: string;
  label: string;
  issuedAtMs: number;
  expiresAtMs: number;
}): Uint8Array {
  const label = utf8Encode(fields.label.slice(0, MAX_LABEL_CHARS));
  return concatBytes(
    utf8Encode(`${CERT_DOMAIN}\0`),
    hexBytes(fields.userIdHex, USER_ID_BYTES, 'userId'),
    hexBytes(fields.deviceIdHex, 16, 'deviceId'),
    hexBytes(fields.deviceEd25519PublicKeyHex, 32, 'device Ed25519 public key'),
    hexBytes(fields.deviceX25519PublicKeyHex, 32, 'device X25519 public key'),
    u64be(fields.issuedAtMs),
    u64be(fields.expiresAtMs),
    u16be(label.length),
    label,
  );
}

/** Issue a DeviceCertificate signed by the User master key. */
export async function issueDeviceCertificate(input: IssueCertificateInput): Promise<DeviceCertificate> {
  const S = await initSodium();
  assertLength(input.userPrivateKey, 64, 'user Ed25519 private key');
  assertLength(input.userPublicKey, 32, 'user Ed25519 public key');
  assertLength(input.deviceId, 16, 'deviceId');
  const userId = await deriveUserId(input.userPublicKey);
  const fields = {
    userIdHex: bytesToHex(userId),
    deviceIdHex: bytesToHex(input.deviceId),
    deviceEd25519PublicKeyHex: bytesToHex(input.deviceEd25519PublicKey),
    deviceX25519PublicKeyHex: bytesToHex(input.deviceX25519PublicKey),
    label: input.label.trim().slice(0, MAX_LABEL_CHARS) || 'New device',
    issuedAtMs: Math.trunc(input.issuedAtMs),
    expiresAtMs: Math.trunc(input.expiresAtMs ?? input.issuedAtMs + DEFAULT_CERT_TTL_MS),
  };
  const signature = S.crypto_sign_detached(certSigningBytes(fields), input.userPrivateKey);
  return { version: 1, ...fields, signatureHex: bytesToHex(signature) };
}

/**
 * Verify a certificate against the expected user public key: signature,
 * UserID derivation, field shapes, and the [issued, expires] window
 * (5 minutes of future-issued skew tolerated). Never throws.
 */
export async function verifyDeviceCertificate(
  cert: DeviceCertificate,
  userEd25519PublicKeyHex: string,
  nowMs: number,
): Promise<boolean> {
  try {
    if (cert.version !== 1) return false;
    const userPub = hexBytes(userEd25519PublicKeyHex, 32, 'user pubkey');
    const derived = await deriveUserId(userPub);
    if (bytesToHex(derived) !== cert.userIdHex.toLowerCase()) return false;
    hexBytes(cert.deviceIdHex, 16, 'deviceId');
    if (cert.deviceIdHex.toLowerCase() === '0'.repeat(32)) return false;
    if (!Number.isFinite(cert.issuedAtMs) || !Number.isFinite(cert.expiresAtMs)) return false;
    if (nowMs > cert.expiresAtMs) return false;
    if (cert.issuedAtMs > nowMs + 300_000) return false;
    const S = await initSodium();
    const signature = hexBytes(cert.signatureHex, 64, 'certificate signature');
    const message = certSigningBytes({
      userIdHex: cert.userIdHex,
      deviceIdHex: cert.deviceIdHex,
      deviceEd25519PublicKeyHex: cert.deviceEd25519PublicKeyHex,
      deviceX25519PublicKeyHex: cert.deviceX25519PublicKeyHex,
      label: cert.label,
      issuedAtMs: cert.issuedAtMs,
      expiresAtMs: cert.expiresAtMs,
    });
    return S.crypto_sign_verify_detached(signature, message, userPub);
  } catch {
    return false;
  }
}

// --- DeviceRevocation ------------------------------------------------------------

export interface DeviceRevocation {
  version: 1;
  userIdHex: string;
  deviceIdHex: string;
  revokedAtMs: number;
  reason: string;
  signatureHex: string;
}

export async function createDeviceRevocation(input: {
  userPrivateKey: Uint8Array;
  userPublicKey: Uint8Array;
  deviceId: Uint8Array;
  revokedAtMs: number;
  reason?: string;
}): Promise<DeviceRevocation> {
  const S = await initSodium();
  const userId = await deriveUserId(input.userPublicKey);
  const reason = (input.reason ?? '').slice(0, 128);
  const reasonBytes = utf8Encode(reason);
  const message = concatBytes(
    utf8Encode(`${REVOKE_DOMAIN}\0`),
    userId,
    input.deviceId,
    u64be(input.revokedAtMs),
    u16be(reasonBytes.length),
    reasonBytes,
  );
  const signature = S.crypto_sign_detached(message, input.userPrivateKey);
  return {
    version: 1,
    userIdHex: bytesToHex(userId),
    deviceIdHex: bytesToHex(input.deviceId),
    revokedAtMs: Math.trunc(input.revokedAtMs),
    reason,
    signatureHex: bytesToHex(signature),
  };
}

export async function verifyDeviceRevocation(
  rev: DeviceRevocation,
  userEd25519PublicKeyHex: string,
): Promise<boolean> {
  try {
    if (rev.version !== 1) return false;
    const userPub = hexBytes(userEd25519PublicKeyHex, 32, 'user pubkey');
    const derived = await deriveUserId(userPub);
    if (bytesToHex(derived) !== rev.userIdHex.toLowerCase()) return false;
    const reasonBytes = utf8Encode(rev.reason.slice(0, 128));
    const message = concatBytes(
      utf8Encode(`${REVOKE_DOMAIN}\0`),
      hexBytes(rev.userIdHex, USER_ID_BYTES, 'userId'),
      hexBytes(rev.deviceIdHex, 16, 'deviceId'),
      u64be(rev.revokedAtMs),
      u16be(reasonBytes.length),
      reasonBytes,
    );
    const S = await initSodium();
    const signature = hexBytes(rev.signatureHex, 64, 'revocation signature');
    return S.crypto_sign_verify_detached(signature, message, userPub);
  } catch {
    return false;
  }
}

/**
 * A device is authorized iff its certificate verifies under the user key,
 * is inside its validity window, and has no valid revocation.
 */
export async function isDeviceAuthorized(
  cert: DeviceCertificate,
  revocations: readonly DeviceRevocation[],
  userEd25519PublicKeyHex: string,
  nowMs: number,
): Promise<boolean> {
  if (!(await verifyDeviceCertificate(cert, userEd25519PublicKeyHex, nowMs))) return false;
  for (const rev of revocations) {
    if (
      rev.userIdHex.toLowerCase() === cert.userIdHex.toLowerCase() &&
      rev.deviceIdHex.toLowerCase() === cert.deviceIdHex.toLowerCase() &&
      (await verifyDeviceRevocation(rev, userEd25519PublicKeyHex))
    ) {
      return false;
    }
  }
  return true;
}

// --- strict JSON shape validation (vault import boundaries) ----------------------

function reqHexString(obj: Record<string, unknown>, key: string, hexChars: number): string {
  const v = obj[key];
  if (!isHexOf(v, hexChars)) throw new Error(`deviceLink: invalid ${key}`);
  return v.toLowerCase();
}

function reqNumberField(obj: Record<string, unknown>, key: string): number {
  const v = obj[key];
  if (typeof v !== 'number' || !Number.isFinite(v)) throw new Error(`deviceLink: invalid ${key}`);
  return Math.trunc(v);
}

function reqStringField(obj: Record<string, unknown>, key: string, maxChars: number): string {
  const v = obj[key];
  if (typeof v !== 'string' || v.length > maxChars) throw new Error(`deviceLink: invalid ${key}`);
  return v;
}

/** Validate an untrusted certificate JSON object into a DeviceCertificate. */
export function parseDeviceCertificate(raw: unknown): DeviceCertificate {
  if (typeof raw !== 'object' || raw === null) throw new Error('deviceLink: invalid certificate');
  const o = raw as Record<string, unknown>;
  if (o['version'] !== 1) throw new Error('deviceLink: unsupported certificate version');
  return {
    version: 1,
    userIdHex: reqHexString(o, 'userIdHex', 32),
    deviceIdHex: reqHexString(o, 'deviceIdHex', 32),
    deviceEd25519PublicKeyHex: reqHexString(o, 'deviceEd25519PublicKeyHex', 64),
    deviceX25519PublicKeyHex: reqHexString(o, 'deviceX25519PublicKeyHex', 64),
    label: reqStringField(o, 'label', MAX_LABEL_CHARS),
    issuedAtMs: reqNumberField(o, 'issuedAtMs'),
    expiresAtMs: reqNumberField(o, 'expiresAtMs'),
    signatureHex: reqHexString(o, 'signatureHex', 128),
  };
}

/** Validate an untrusted revocation JSON object into a DeviceRevocation. */
export function parseDeviceRevocation(raw: unknown): DeviceRevocation {
  if (typeof raw !== 'object' || raw === null) throw new Error('deviceLink: invalid revocation');
  const o = raw as Record<string, unknown>;
  if (o['version'] !== 1) throw new Error('deviceLink: unsupported revocation version');
  return {
    version: 1,
    userIdHex: reqHexString(o, 'userIdHex', 32),
    deviceIdHex: reqHexString(o, 'deviceIdHex', 32),
    revokedAtMs: reqNumberField(o, 'revokedAtMs'),
    reason: reqStringField(o, 'reason', 128),
    signatureHex: reqHexString(o, 'signatureHex', 128),
  };
}

// --- link request (new device → existing device) --------------------------------

export interface LinkRequest {
  version: 1;
  deviceIdHex: string;
  deviceEd25519PublicKeyHex: string;
  deviceX25519PublicKeyHex: string;
  ephemeralPublicKeyHex: string;
  label: string;
}

function utf8ToBase64Url(text: string): string {
  const bytes = utf8Encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function base64UrlToUtf8(text: string): string {
  const padded = text.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

/** Generate a link request for `identity` plus its ephemeral private key (keep secret). */
export async function generateLinkRequest(
  identity: DeviceIdentity,
  label = 'New device',
): Promise<{ request: LinkRequest; ephemeralPrivateKey: Uint8Array; requestText: string }> {
  const ephemeral = await generateX25519KeyPair();
  const request: LinkRequest = {
    version: 1,
    deviceIdHex: bytesToHex(identity.deviceId),
    deviceEd25519PublicKeyHex: bytesToHex(identity.ed25519.publicKey),
    deviceX25519PublicKeyHex: bytesToHex(identity.x25519.publicKey),
    ephemeralPublicKeyHex: bytesToHex(ephemeral.publicKey),
    label: label.trim().slice(0, MAX_LABEL_CHARS) || 'New device',
  };
  return { request, ephemeralPrivateKey: ephemeral.privateKey, requestText: encodeLinkRequest(request) };
}

/** `nullwire://link/v1/<device>/<edPub>/<xPub>/<ephPub>[/<labelB64url>]` */
export function encodeLinkRequest(request: LinkRequest): string {
  const base =
    `nullwire://link/v1/${request.deviceIdHex.toLowerCase()}` +
    `/${request.deviceEd25519PublicKeyHex.toLowerCase()}` +
    `/${request.deviceX25519PublicKeyHex.toLowerCase()}` +
    `/${request.ephemeralPublicKeyHex.toLowerCase()}`;
  const label = request.label.trim();
  return label ? `${base}/${utf8ToBase64Url(label)}` : base;
}

export function parseLinkRequest(text: string): LinkRequest {
  const trimmed = text.trim();
  const prefix = 'nullwire://link/v1/';
  if (!trimmed.startsWith(prefix)) throw new Error('deviceLink: not a link request');
  const parts = trimmed.slice(prefix.length).split('/');
  if (parts.length !== 4 && parts.length !== 5) throw new Error('deviceLink: malformed link request');
  const [deviceIdHex, edHex, xHex, ephHex, labelRaw] = parts as [string, string, string, string, string?];
  const checked = [deviceIdHex, edHex, xHex, ephHex].map((s) => s.toLowerCase());
  if (!isHexOf(checked[0], 32) || !isHexOf(checked[1], 64) || !isHexOf(checked[2], 64) || !isHexOf(checked[3], 64)) {
    throw new Error('deviceLink: malformed link request keys');
  }
  if (checked[0] === '0'.repeat(32)) throw new Error('deviceLink: device id must not be all zero');
  let label = 'New device';
  if (labelRaw !== undefined && labelRaw.length > 0) {
    try {
      label = base64UrlToUtf8(labelRaw).trim().slice(0, MAX_LABEL_CHARS) || label;
    } catch {
      throw new Error('deviceLink: malformed link request label');
    }
  }
  return {
    version: 1,
    deviceIdHex: checked[0] as string,
    deviceEd25519PublicKeyHex: checked[1] as string,
    deviceX25519PublicKeyHex: checked[2] as string,
    ephemeralPublicKeyHex: checked[3] as string,
    label,
  };
}

// --- link transfer (existing device → new device, sealed to ephemeral) -----------

export interface LinkTransferEnvelope {
  version: 1;
  ephemeralPublicKeyHex: string;
  nonceHex: string;
  ciphertextHex: string;
}

function transferAd(requesterEphemeralPub: Uint8Array, senderEphemeralPub: Uint8Array): Uint8Array {
  return concatBytes(utf8Encode(`${DOMAIN_LINK_TRANSFER}\0`), senderEphemeralPub, requesterEphemeralPub);
}

export async function encryptLinkTransfer(
  payload: unknown,
  requesterEphemeralPublicKeyHex: string,
): Promise<LinkTransferEnvelope> {
  const requesterPub = hexBytes(requesterEphemeralPublicKeyHex, 32, 'ephemeral public key');
  const ephemeral = await generateX25519KeyPair();
  const shared = await x25519Dh(ephemeral.privateKey, requesterPub);
  const key = await deriveKey(shared, DOMAIN_LINK_TRANSFER, 32);
  memzero(shared);
  try {
    const sealed = await seal(
      utf8Encode(JSON.stringify(payload)),
      key,
      transferAd(requesterPub, ephemeral.publicKey),
    );
    return {
      version: 1,
      ephemeralPublicKeyHex: bytesToHex(ephemeral.publicKey),
      nonceHex: bytesToHex(sealed.nonce),
      ciphertextHex: bytesToHex(sealed.ciphertext),
    };
  } finally {
    memzero(key);
    memzero(ephemeral.privateKey);
  }
}

export function parseLinkTransferEnvelope(raw: unknown): LinkTransferEnvelope {
  if (typeof raw !== 'object' || raw === null) throw new Error('deviceLink: invalid link transfer');
  const o = raw as Record<string, unknown>;
  if (o['version'] !== 1) throw new Error('deviceLink: unsupported link transfer version');
  return {
    version: 1,
    ephemeralPublicKeyHex: reqHexString(o, 'ephemeralPublicKeyHex', 64),
    nonceHex: reqHexString(o, 'nonceHex', 48),
    ciphertextHex: (() => {
      const v = o['ciphertextHex'];
      if (typeof v !== 'string' || v.length === 0 || v.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(v)) {
        throw new Error('deviceLink: invalid link transfer ciphertext');
      }
      return v.toLowerCase();
    })(),
  };
}

/** Open a sealed transfer with the new device's ephemeral private key. Returns the parsed JSON payload. */
export async function decryptLinkTransfer(
  envelope: LinkTransferEnvelope,
  ephemeralPrivateKey: Uint8Array,
): Promise<Record<string, unknown>> {
  assertLength(ephemeralPrivateKey, 32, 'ephemeral private key');
  const senderPub = hexBytes(envelope.ephemeralPublicKeyHex, 32, 'transfer ephemeral public key');
  const shared = await x25519Dh(ephemeralPrivateKey, senderPub);
  const key = await deriveKey(shared, DOMAIN_LINK_TRANSFER, 32);
  memzero(shared);
  try {
    const requesterPubBytes = await (async (): Promise<Uint8Array> => {
      const S = await initSodium();
      return S.crypto_scalarmult_base(ephemeralPrivateKey);
    })();
    const plaintext = await open(
      hexToBytes(envelope.ciphertextHex),
      hexBytes(envelope.nonceHex, 24, 'transfer nonce'),
      key,
      transferAd(requesterPubBytes, senderPub),
    );
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext));
    } catch {
      throw new Error('deviceLink: invalid link transfer payload');
    }
    memzero(plaintext);
    if (typeof parsed !== 'object' || parsed === null) {
      throw new Error('deviceLink: invalid link transfer payload');
    }
    return parsed as Record<string, unknown>;
  } finally {
    memzero(key);
  }
}

export function encodeLinkTransferText(envelope: LinkTransferEnvelope): string {
  return `nullwire://link-transfer/v1/${utf8ToBase64Url(JSON.stringify(envelope))}`;
}

export function decodeLinkTransferText(text: string): LinkTransferEnvelope {
  const trimmed = text.trim();
  const prefix = 'nullwire://link-transfer/v1/';
  if (trimmed.startsWith(prefix)) {
    let json: string;
    try {
      json = base64UrlToUtf8(trimmed.slice(prefix.length));
    } catch {
      throw new Error('deviceLink: malformed link transfer');
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(json);
    } catch {
      throw new Error('deviceLink: malformed link transfer');
    }
    return parseLinkTransferEnvelope(parsed);
  }
  // Raw JSON envelope paste form.
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error('deviceLink: malformed link transfer');
  }
  return parseLinkTransferEnvelope(parsed);
}
