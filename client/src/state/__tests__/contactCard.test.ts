import { describe, expect, it } from 'vitest';

import { encodeContactCard, parseContactCard, shortDeviceId, type ContactCard } from '../contactCard';

const card: ContactCard = {
  version: 1,
  userId: 'ab'.repeat(16),
  deviceIdHex: 'ab'.repeat(16),
  ed25519PublicKeyHex: 'cd'.repeat(32),
  x25519PublicKeyHex: 'ef'.repeat(32),
  displayName: 'Ålice 🔒',
};

describe('contact card encode/parse', () => {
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

  it('shortDeviceId renders the dev_ badge form', () => {
    expect(shortDeviceId(card.deviceIdHex)).toBe('dev_abab…abab');
  });
});
