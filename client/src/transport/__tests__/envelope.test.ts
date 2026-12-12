import { describe, expect, it } from 'vitest';

import { hexToBytes } from '../../crypto/bytes';
import { buildEnvelope, parseEnvelope } from '../envelope';

const ratchet = hexToBytes('aa'.repeat(40));
const bootstrap = {
  ephemeralPublicKey: hexToBytes('11'.repeat(32)),
  initiatorX25519PublicKey: hexToBytes('22'.repeat(32)),
  initiatorEd25519PublicKey: hexToBytes('33'.repeat(32)),
  oneTimePreKeyId: hexToBytes('44'.repeat(16)),
};

describe('outer envelope', () => {
  it('round-trips a bootstrap (first-message) envelope', () => {
    const built = buildEnvelope(bootstrap, ratchet);
    const parsed = parseEnvelope(built);
    expect(parsed.x3dh?.ephemeralPublicKey).toEqual(bootstrap.ephemeralPublicKey);
    expect(parsed.x3dh?.initiatorX25519PublicKey).toEqual(bootstrap.initiatorX25519PublicKey);
    expect(parsed.x3dh?.initiatorEd25519PublicKey).toEqual(bootstrap.initiatorEd25519PublicKey);
    expect(parsed.x3dh?.oneTimePreKeyId).toEqual(bootstrap.oneTimePreKeyId);
    expect(parsed.ratchetEnvelope).toEqual(ratchet);
  });

  it('round-trips a steady-state envelope without bootstrap', () => {
    const parsed = parseEnvelope(buildEnvelope(null, ratchet));
    expect(parsed.x3dh).toBeNull();
    expect(parsed.ratchetEnvelope).toEqual(ratchet);
  });

  it('round-trips bootstrap without a one-time prekey', () => {
    const parsed = parseEnvelope(buildEnvelope({ ...bootstrap, oneTimePreKeyId: null }, ratchet));
    expect(parsed.x3dh?.oneTimePreKeyId).toBeNull();
    expect(parsed.ratchetEnvelope).toEqual(ratchet);
  });

  it('rejects truncated, bad-version, and bad-flag inputs', () => {
    expect(() => parseEnvelope(new Uint8Array([1]))).toThrowError('truncated');
    expect(() => parseEnvelope(new Uint8Array([9, 0, 1]))).toThrowError('version');
    expect(() => parseEnvelope(new Uint8Array([1, 0xf0, 1]))).toThrowError('flags');
    expect(() => parseEnvelope(new Uint8Array([1, 0x02, 1, 2, 3]))).toThrowError('without X3DH');
    const full = buildEnvelope(bootstrap, ratchet);
    expect(() => parseEnvelope(full.subarray(0, 50))).toThrowError('truncated X3DH');
  });
});
