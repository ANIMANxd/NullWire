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

import { hexToBytes } from '../crypto/bytes';

export interface ContactCard {
  version: 1;
  userId: string;
  deviceIdHex: string;
  ed25519PublicKeyHex: string;
  x25519PublicKeyHex: string;
  displayName?: string;
}

const HEX32 = /^[0-9a-fA-F]{32}$/;
const HEX64 = /^[0-9a-fA-F]{64}$/;
const MAX_NAME_BYTES = 256;

function utf8ToBase64Url(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function base64UrlToUtf8(text: string): string {
  const b64 = text.replaceAll('-', '+').replaceAll('_', '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  if (bytes.length > MAX_NAME_BYTES) {
    throw new Error('contact card: display name too long');
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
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

/** Encode a card as the canonical `nullwire://contact/v1/…` link string. */
export function encodeContactCard(card: ContactCard): string {
  const device = card.deviceIdHex.toLowerCase();
  const ed = card.ed25519PublicKeyHex.toLowerCase();
  const x = card.x25519PublicKeyHex.toLowerCase();
  validateHexFields(device, ed, x);
  const base = `nullwire://contact/v1/${device}/${ed}/${x}`;
  const name = card.displayName?.trim();
  return name ? `${base}/${utf8ToBase64Url(name)}` : base;
}

/** Parse a deep link, JSON object, or separator-joined hex triple. */
export function parseContactCard(text: string): ContactCard {
  const trimmed = text.trim();
  if (trimmed.length === 0 || trimmed.length > 4096) {
    throw new Error('contact card: empty or oversized input');
  }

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
