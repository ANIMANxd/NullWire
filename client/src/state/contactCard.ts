/**
 * Contact Card exchange format (Prompt 05).
 *
 * A card carries the public identity material needed to start an E2EE
 * conversation out-of-band (QR scan or copied link): UserID, DeviceID,
 * Ed25519 pubkey, X25519 pubkey, plus an optional display name. For
 * single-device users UserID == DeviceID hex (stable per device); the
 * separate field keeps room for multi-device users later.
 *
 * Canonical deep-link form (QR-friendly, single line):
 *   nullwire://contact/v1/<deviceIdHex>/<ed25519Hex>/<x25519Hex>[/<nameB64url>]
 *
 * The paste box also accepts a JSON object with the same field names, or
 * three whitespace/colon-separated hex tokens (device, ed, x). All parsing
 * is strict: hex fields must be exactly 32/64/64 chars and the device id
 * must not be all-zero.
 */

import { bytesToHex, hexToBytes } from '../crypto/bytes';
import type { DeviceCertificate } from '../crypto/deviceLink';

export interface ContactCard {
  version: 1 | 2;
  userId: string;
  deviceIdHex: string;
  ed25519PublicKeyHex: string;
  x25519PublicKeyHex: string;
  displayName?: string;
  /** v2 (Prompt 09): user master public key + certified device list. */
  userEd25519PublicKeyHex?: string;
  devices?: DeviceCertificate[];
}

const HEX32 = /^[0-9a-fA-F]{32}$/;
const HEX64 = /^[0-9a-fA-F]{64}$/;
const MAX_NAME_BYTES = 256;

function utf8ToBase64Url(text: string): string {
  return bytesToBase64Url(new TextEncoder().encode(text));
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function base64UrlToUtf8(text: string, maxBytes: number = MAX_NAME_BYTES): string {
  return new TextDecoder('utf-8', { fatal: true }).decode(base64UrlToBytes(text, maxBytes));
}

function base64UrlToBytes(text: string, maxBytes: number): Uint8Array {
  const b64 = text.replaceAll('-', '+').replaceAll('_', '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  if (bytes.length > maxBytes) {
    throw new Error('contact card: display name too long');
  }
  return bytes;
}

function validateHexFields(deviceIdHex: string, edHex: string, xHex: string): void {
  if (!HEX32.test(deviceIdHex)) {
    throw new Error('contact card: invalid device id');
  }
  if (!HEX64.test(edHex)) {
    throw new Error('contact card: invalid Ed25519 public key');
  }
  if (!HEX64.test(xHex)) {
    throw new Error('contact card: invalid X25519 public key');
  }
  if (hexToBytes(deviceIdHex).every((b) => b === 0)) {
    throw new Error('contact card: device id must not be all zero');
  }
}

function parseV2Devices(raw: unknown): DeviceCertificate[] {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 30) {
    throw new Error('contact card: invalid device list');
  }
  return raw.map((entry) => {
    if (typeof entry !== 'object' || entry === null) throw new Error('contact card: invalid device certificate');
    const c = entry as Record<string, unknown>;
    const str = (key: string): string => {
      const v = c[key];
      if (typeof v !== 'string') throw new Error(`contact card: invalid certificate ${key}`);
      return v;
    };
    const num = (key: string): number => {
      const v = c[key];
      if (typeof v !== 'number' || !Number.isFinite(v)) throw new Error(`contact card: invalid certificate ${key}`);
      return Math.trunc(v);
    };
    const deviceIdHex = str('deviceIdHex').toLowerCase();
    const ed = str('deviceEd25519PublicKeyHex').toLowerCase();
    const x = str('deviceX25519PublicKeyHex').toLowerCase();
    validateHexFields(deviceIdHex, ed, x);
    const userIdHex = str('userIdHex').toLowerCase();
    const signatureHex = str('signatureHex').toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(userIdHex) || !/^[0-9a-f]{128}$/.test(signatureHex)) {
      throw new Error('contact card: invalid certificate keys');
    }
    return {
      version: 1,
      userIdHex,
      deviceIdHex,
      deviceEd25519PublicKeyHex: ed,
      deviceX25519PublicKeyHex: x,
      label: str('label').slice(0, 64),
      issuedAtMs: num('issuedAtMs'),
      expiresAtMs: num('expiresAtMs'),
      signatureHex,
    };
  });
}

function parseV2Object(obj: Record<string, unknown>): ContactCard {
  const str = (key: string): string => {
    const v = obj[key];
    if (typeof v !== 'string') throw new Error(`contact card: missing ${key}`);
    return v;
  };
  const userId = str('userId').toLowerCase();
  const userEd = str('userEd25519PublicKeyHex').toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(userId) || !/^[0-9a-f]{64}$/.test(userEd)) {
    throw new Error('contact card: invalid user keys');
  }
  const devices = parseV2Devices(obj['devices']);
  const primary = devices.find((d) => d.deviceIdHex === str('deviceIdHex').toLowerCase());
  if (primary === undefined) throw new Error('contact card: primary device not in certificate list');
  const name = obj['displayName'];
  return {
    version: 2,
    userId,
    userEd25519PublicKeyHex: userEd,
    deviceIdHex: primary.deviceIdHex,
    ed25519PublicKeyHex: primary.deviceEd25519PublicKeyHex,
    x25519PublicKeyHex: primary.deviceX25519PublicKeyHex,
    devices,
    ...(typeof name === 'string' && name.trim().length > 0 ? { displayName: name.trim() } : {}),
  };
}

/** Encode a card as the canonical `nullwire://contact/v1/…` (or v2) link string. */
export function encodeContactCard(card: ContactCard): string {
  const device = card.deviceIdHex.toLowerCase();
  const ed = card.ed25519PublicKeyHex.toLowerCase();
  const x = card.x25519PublicKeyHex.toLowerCase();
  validateHexFields(device, ed, x);
  if (card.version === 2) {
    if (card.userEd25519PublicKeyHex === undefined || card.devices === undefined) {
      throw new Error('contact card: v2 card missing user key/devices');
    }
    const payload = {
      version: 2,
      userId: card.userId.toLowerCase(),
      userEd25519PublicKeyHex: card.userEd25519PublicKeyHex.toLowerCase(),
      deviceIdHex: device,
      devices: card.devices,
      ...(card.displayName?.trim() ? { displayName: card.displayName.trim() } : {}),
    };
    return `nullwire://contact/v2/${utf8ToBase64Url(JSON.stringify(payload))}`;
  }
  const base = `nullwire://contact/v1/${device}/${ed}/${x}`;
  const name = card.displayName?.trim();
  return name ? `${base}/${utf8ToBase64Url(name)}` : base;
}

// A URL fragment stays on the client. Keep the canonical card unchanged
// for QR readers and never include the relay URL, invite token or query.
const CARD_PREFIX = 'nullwire://contact/';
export const CONTACT_FRAGMENT = '#contact/';

export function contactLink(card: string, origin: string): string {
  const url = new URL('/', origin);
  if (!card.startsWith(CARD_PREFIX) || !isWebOrigin(url)) throw new Error('Cannot create a contact link here.');
  url.hash = CONTACT_FRAGMENT + card.slice(CARD_PREFIX.length);
  return url.href;
}

function isWebOrigin(url: URL): boolean {
  return !url.username && !url.password && (url.protocol === 'https:' ||
    (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)));
}

export function cardFromLink(link: string): string {
  if (link.length > 24000) throw new Error('Contact link is too long.');
  const url = new URL(link);
  if (!isWebOrigin(url) || url.pathname !== '/' || !url.hash.startsWith(CONTACT_FRAGMENT)) {
    throw new Error('Invalid NullWire contact link.');
  }
  const value = url.hash.slice(CONTACT_FRAGMENT.length);
  if (!/^v[12]\/[A-Za-z0-9_/-]+$/.test(value)) throw new Error('Invalid NullWire contact link.');
  return CARD_PREFIX + value;
}

// QR only. Keep the signed certificates intact, sharing the user fields once.
// Dots separate base64url fields, so Unicode names and labels are unambiguous.
export function compactContactQr(text: string): string {
  if (!text.startsWith('nullwire://contact/v2/')) return text;
  const card = parseContactCard(text);
  if (!card.devices || !card.userEd25519PublicKeyHex) return text;
  const primary = card.devices.findIndex((d) => d.deviceIdHex === card.deviceIdHex);
  const fields = ['NW2', bytesToBase64Url(hexToBytes(card.userId + card.userEd25519PublicKeyHex)),
    String(primary), utf8ToBase64Url(card.displayName ?? '')];
  for (const d of card.devices) {
    fields.push(bytesToBase64Url(hexToBytes(d.deviceIdHex + d.deviceEd25519PublicKeyHex +
      d.deviceX25519PublicKeyHex + d.signatureHex)), String(d.issuedAtMs), String(d.expiresAtMs),
      utf8ToBase64Url(d.label));
  }
  return fields.join('.');
}

function parseCompactQr(text: string): ContactCard {
  const invalid = new Error('Invalid NullWire QR card. Try scanning again.');
  const fields = text.split('.');
  if (fields.length < 8 || fields.length > 124 || fields.length % 4 || !/^[\w.-]+$/.test(text)) throw invalid;
  const hex = (field: string, size: number) => {
    const bytes = base64UrlToBytes(field, size);
    if (bytes.length !== size) throw invalid;
    return bytesToHex(bytes);
  };
  const number = (field: string) => {
    if (!/^\d+$/.test(field) || !Number.isSafeInteger(Number(field))) throw invalid;
    return Number(field);
  };
  const user = hex(fields[1]!, 48);
  const userId = user.slice(0, 32);
  const devices: DeviceCertificate[] = [];
  for (let i = 4; i < fields.length; i += 4) {
    const keys = hex(fields[i]!, 144);
    devices.push({
      version: 1, userIdHex: userId, deviceIdHex: keys.slice(0, 32),
      deviceEd25519PublicKeyHex: keys.slice(32, 96),
      deviceX25519PublicKeyHex: keys.slice(96, 160), signatureHex: keys.slice(160),
      issuedAtMs: number(fields[i + 1]!), expiresAtMs: number(fields[i + 2]!),
      label: base64UrlToUtf8(fields[i + 3]!),
    });
  }
  const primary = devices[number(fields[2]!)];
  if (!primary || new Set(devices.map((d) => d.deviceIdHex)).size !== devices.length) throw invalid;
  return parseV2Object({ userId, userEd25519PublicKeyHex: user.slice(32), devices,
    deviceIdHex: primary.deviceIdHex, displayName: base64UrlToUtf8(fields[3]!) });
}

/** Parse a web link, QR, deep link, JSON object, or separator-joined hex triple. */
export function parseContactCard(text: string): ContactCard {
  const input = text.trim();
  const trimmed = /^https?:\/\//i.test(input) ? cardFromLink(input) : input;
  if (trimmed.length === 0 || trimmed.length > 22000) {
    throw new Error('contact card: empty or oversized input');
  }

  if (trimmed.startsWith('NW2.')) return parseCompactQr(trimmed);

  // JSON paste form.
  if (trimmed.startsWith('{')) {
    let obj: Record<string, unknown>;
    try {
      obj = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      throw new Error('contact card: invalid JSON');
    }
    const str = (key: string): string => {
      const v = obj[key];
      if (typeof v !== 'string') {
        throw new Error(`contact card: missing ${key}`);
      }
      return v;
    };
    if (obj['version'] === 2) {
      return parseV2Object(obj);
    }
    const deviceIdHex = str('deviceIdHex').toLowerCase();
    const ed = str('ed25519PublicKeyHex').toLowerCase();
    const x = str('x25519PublicKeyHex').toLowerCase();
    validateHexFields(deviceIdHex, ed, x);
    const name = obj['displayName'];
    return {
      version: 1,
      userId: typeof obj['userId'] === 'string' && obj['userId'].length > 0 ? obj['userId'] : deviceIdHex,
      deviceIdHex,
      ed25519PublicKeyHex: ed,
      x25519PublicKeyHex: x,
      ...(typeof name === 'string' && name.trim().length > 0 ? { displayName: name.trim() } : {}),
    };
  }

  // v2 deep link: base64url(JSON) payload.
  const linkPrefixV2 = 'nullwire://contact/v2/';
  if (trimmed.startsWith(linkPrefixV2)) {
    let json: string;
    try {
      json = base64UrlToUtf8(trimmed.slice(linkPrefixV2.length), 16384);
    } catch {
      throw new Error('contact card: malformed v2 link');
    }
    let obj: Record<string, unknown>;
    try {
      obj = JSON.parse(json) as Record<string, unknown>;
    } catch {
      throw new Error('contact card: malformed v2 link');
    }
    if (!obj || obj['version'] !== 2) throw new Error('contact card: malformed v2 link');
    return parseV2Object(obj);
  }

  // Canonical deep link.
  const linkPrefix = 'nullwire://contact/v1/';
  if (trimmed.startsWith(linkPrefix)) {
    const parts = trimmed.slice(linkPrefix.length).split('/');
    if (parts.length !== 3 && parts.length !== 4) {
      throw new Error('contact card: malformed link');
    }
    const [deviceRaw, edRaw, xRaw, nameRaw] = parts as [string, string, string, string?];
    const deviceIdHex = deviceRaw.toLowerCase();
    const ed = edRaw.toLowerCase();
    const x = xRaw.toLowerCase();
    validateHexFields(deviceIdHex, ed, x);
    let displayName: string | undefined;
    if (nameRaw !== undefined && nameRaw.length > 0) {
      try {
        displayName = base64UrlToUtf8(nameRaw).trim();
      } catch {
        throw new Error('contact card: invalid display name encoding');
      }
      if (displayName.length === 0) displayName = undefined;
    }
    return {
      version: 1,
      userId: deviceIdHex,
      deviceIdHex,
      ed25519PublicKeyHex: ed,
      x25519PublicKeyHex: x,
      ...(displayName !== undefined ? { displayName } : {}),
    };
  }

  // Separator-joined hex triple: device:ed:x (whitespace, ':', ',' or '|').
  const tokens = trimmed.split(/[\s:,|]+/).filter((t) => t.length > 0);
  if (tokens.length === 3) {
    const [d, e, x] = tokens as [string, string, string];
    const deviceIdHex = d.toLowerCase();
    const ed = e.toLowerCase();
    const xHex = x.toLowerCase();
    validateHexFields(deviceIdHex, ed, xHex);
    return { version: 1, userId: deviceIdHex, deviceIdHex, ed25519PublicKeyHex: ed, x25519PublicKeyHex: xHex };
  }

  throw new Error('contact card: unrecognised format');
}

/** Re-exported for display helpers (short `dev_ab12…cd34` badges). */
export function shortDeviceId(deviceIdHex: string): string {
  const lower = deviceIdHex.toLowerCase();
  if (lower.length < 12) return lower;
  return `dev_${lower.slice(0, 4)}…${lower.slice(-4)}`;
}
