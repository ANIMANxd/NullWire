import { describe, expect, it } from 'vitest';

import { compactContactQr, contactLink, encodeContactCard, parseContactCard, shortDeviceId, type ContactCard } from '../contactCard';

const card: ContactCard = {
  version: 1,
  userId: 'ab'.repeat(16),
  deviceIdHex: 'ab'.repeat(16),
  ed25519PublicKeyHex: 'cd'.repeat(32),
  x25519PublicKeyHex: 'ef'.repeat(32),
  displayName: 'Ålice 🔒',
};

describe('contact card encode/parse', () => {
  it('preserves all devices, primary selection and Unicode in a compact QR', () => {
    const devices = ['01'.repeat(16), card.deviceIdHex].map((deviceIdHex) => ({
      version: 1 as const, deviceIdHex, userIdHex: card.userId,
      deviceEd25519PublicKeyHex: card.ed25519PublicKeyHex,
      deviceX25519PublicKeyHex: card.x25519PublicKeyHex, signatureHex: 'ab'.repeat(64),
      label: 'Phone. 📱', issuedAtMs: 1700000000000, expiresAtMs: 1900000000000,
    }));
    const original = encodeContactCard({ ...card, version: 2, userEd25519PublicKeyHex: 'aa'.repeat(32), devices });
    const qr = compactContactQr(original);
    expect(parseContactCard(qr)).toEqual(parseContactCard(original));
    expect(() => parseContactCard(qr.split('.').slice(0, -1).join('.'))).toThrow();
    expect(() => parseContactCard(qr.replace('.1.', '.9.'))).toThrow();
    expect(compactContactQr(encodeContactCard(card))).toBe(encodeContactCard(card));
  });

  it('round-trips the canonical link incl. unicode display name', () => {
    const link = encodeContactCard(card);
    expect(link.startsWith('nullwire://contact/v1/')).toBe(true);
    const parsed = parseContactCard(link);
    expect(parsed.deviceIdHex).toBe(card.deviceIdHex);
    expect(parsed.ed25519PublicKeyHex).toBe(card.ed25519PublicKeyHex);
    expect(parsed.x25519PublicKeyHex).toBe(card.x25519PublicKeyHex);
    expect(parsed.userId).toBe(card.userId);
    expect(parsed.displayName).toBe('Ålice 🔒');
  });

  it('shares HTTPS fragments without including the current page query or route', () => {
    const url = new URL(contactLink(encodeContactCard(card), 'https://example.test/path?other=value#old'));
    expect(url.pathname).toBe('/');
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#contact/v1/')).toBe(true);
    expect(parseContactCard(url.href)).toEqual(card);
    expect(() => parseContactCard('https://example.test/?contact=abc')).toThrow();
    expect(() => parseContactCard('https://example.test/#contact/v2/broken')).toThrow();
    expect(() => parseContactCard('http://example.test/' + url.hash)).toThrow();
  });

  it('parses a link without a display name', () => {
    const noName: ContactCard = { ...card, displayName: undefined };
    const parsed = parseContactCard(encodeContactCard(noName));
    expect(parsed.displayName).toBeUndefined();
    expect(parsed.deviceIdHex).toBe(card.deviceIdHex);
  });

  it('parses JSON paste form', () => {
    const parsed = parseContactCard(JSON.stringify({
      userId: 'user-7',
      deviceIdHex: card.deviceIdHex.toUpperCase(),
      ed25519PublicKeyHex: card.ed25519PublicKeyHex,
      x25519PublicKeyHex: card.x25519PublicKeyHex,
      displayName: 'Seven',
    }));
    expect(parsed.userId).toBe('user-7');
    expect(parsed.deviceIdHex).toBe(card.deviceIdHex);
    expect(parsed.displayName).toBe('Seven');
  });

  it('parses a separator-joined hex triple', () => {
    const parsed = parseContactCard(`${card.deviceIdHex}:${card.ed25519PublicKeyHex} ${card.x25519PublicKeyHex}`);
    expect(parsed.userId).toBe(card.deviceIdHex);
    expect(parsed.x25519PublicKeyHex).toBe(card.x25519PublicKeyHex);
  });

  it('rejects bad lengths, zero device id, and garbage', () => {
    expect(() => parseContactCard('nullwire://contact/v1/ab/cd/ef')).toThrowError('invalid device id');
    expect(() => parseContactCard(
      `nullwire://contact/v1/${'00'.repeat(16)}/${card.ed25519PublicKeyHex}/${card.x25519PublicKeyHex}`,
    )).toThrowError('all zero');
    expect(() => parseContactCard('hello world')).toThrowError('unrecognised');
    expect(() => parseContactCard('')).toThrowError('empty');
    expect(() => parseContactCard(
      `nullwire://contact/v1/${card.deviceIdHex}/${'zz'.repeat(32)}/${card.x25519PublicKeyHex}`,
    )).toThrowError('Ed25519');
  });

  it('round-trips a v2 multi-device card (Prompt 09)', () => {
    const cert = (deviceIdHex: string, label: string) => ({
      version: 1 as const,
      userIdHex: '99'.repeat(16),
      deviceIdHex,
      deviceEd25519PublicKeyHex: 'cd'.repeat(32),
      deviceX25519PublicKeyHex: 'ef'.repeat(32),
      label,
      issuedAtMs: 1000,
      expiresAtMs: 2000,
      signatureHex: 'ab'.repeat(64),
    });
    const v2: ContactCard = {
      version: 2,
      userId: '99'.repeat(16),
      userEd25519PublicKeyHex: '11'.repeat(32),
      deviceIdHex: 'ab'.repeat(16),
      ed25519PublicKeyHex: 'cd'.repeat(32),
      x25519PublicKeyHex: 'ef'.repeat(32),
      devices: [cert('ab'.repeat(16), 'Phone'), cert('ac'.repeat(16), 'Laptop')],
      displayName: 'Multi Alice',
    };
    const link = encodeContactCard(v2);
    expect(link.startsWith('nullwire://contact/v2/')).toBe(true);
    const parsed = parseContactCard(link);
    expect(parsed.version).toBe(2);
    expect(parsed.userId).toBe('99'.repeat(16));
    expect(parsed.userEd25519PublicKeyHex).toBe('11'.repeat(32));
    expect(parsed.devices).toHaveLength(2);
    expect(parseContactCard(contactLink(link, 'https://example.test'))).toEqual(parsed);
    expect(parsed.devices?.[1]?.label).toBe('Laptop');
    expect(parsed.displayName).toBe('Multi Alice');
  });

  it('shortDeviceId renders the dev_ badge form', () => {
    expect(shortDeviceId(card.deviceIdHex)).toBe('dev_abab…abab');
  });
});
