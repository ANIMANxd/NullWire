import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes } from '../bytes';
import {
  generateIdentity,
  identityFromSeed,
  safetyNumber,
  verifySignedPreKey,
  ONE_TIME_PREKEY_COUNT,
} from '../identity';
import { initSodium } from '../sodium';

beforeAll(async () => {
  await initSodium();
});

describe('generateIdentity', () => {
  it('produces correctly sized material with a verifiable signed prekey', async () => {
    const id = await generateIdentity();
    expect(id.deviceId).toHaveLength(16);
    expect(id.ed25519.publicKey).toHaveLength(32);
    expect(id.ed25519.privateKey).toHaveLength(64);
    expect(id.x25519.publicKey).toHaveLength(32);
    expect(id.x25519.privateKey).toHaveLength(32);
    expect(id.signedPreKey.publicKey).toHaveLength(32);
    expect(id.signedPreKey.signature).toHaveLength(64);
    expect(id.oneTimePreKeys).toHaveLength(ONE_TIME_PREKEY_COUNT);

    await expect(
      verifySignedPreKey(id.ed25519.publicKey, id.signedPreKey.publicKey, id.signedPreKey.signature),
    ).resolves.toBe(true);
    // A signature over different bytes must not verify.
    const tampered = id.signedPreKey.signature.slice();
    (tampered[0] as number) = (tampered[0] as number) ^ 0xff;
    await expect(
      verifySignedPreKey(id.ed25519.publicKey, id.signedPreKey.publicKey, tampered),
    ).resolves.toBe(false);
  });

  it('one-time prekeys have distinct keyIds and public keys', async () => {
    const id = await generateIdentity();
    const keyIds = new Set(id.oneTimePreKeys.map((opk) => bytesToHex(opk.keyId)));
    const pubs = new Set(id.oneTimePreKeys.map((opk) => bytesToHex(opk.publicKey)));
    expect(keyIds.size).toBe(ONE_TIME_PREKEY_COUNT);
    expect(pubs.size).toBe(ONE_TIME_PREKEY_COUNT);
    for (const opk of id.oneTimePreKeys) {
      expect(opk.keyId).toHaveLength(16);
      expect(opk.publicKey).toHaveLength(32);
      expect(opk.privateKey).toHaveLength(32);
    }
  });

  it('two generated identities differ', async () => {
    const a = await generateIdentity();
    const b = await generateIdentity();
    expect(bytesToHex(a.deviceId)).not.toBe(bytesToHex(b.deviceId));
    expect(bytesToHex(a.ed25519.publicKey)).not.toBe(bytesToHex(b.ed25519.publicKey));
    expect(bytesToHex(a.x25519.publicKey)).not.toBe(bytesToHex(b.x25519.publicKey));
  });

  it('identityFromSeed is deterministic and seed-sensitive', async () => {
    const seed = hexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
    const deviceId = hexToBytes('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf');
    const first = await identityFromSeed(seed, deviceId);
    const second = await identityFromSeed(seed, deviceId);
    expect(bytesToHex(first.ed25519.publicKey)).toBe(bytesToHex(second.ed25519.publicKey));
    expect(bytesToHex(first.x25519.publicKey)).toBe(bytesToHex(second.x25519.publicKey));
    expect(bytesToHex(first.signedPreKey.publicKey)).toBe(bytesToHex(second.signedPreKey.publicKey));
    expect(bytesToHex(first.oneTimePreKeys[0]!.publicKey)).toBe(
      bytesToHex(second.oneTimePreKeys[0]!.publicKey),
    );
    await expect(
      verifySignedPreKey(
        first.ed25519.publicKey,
        first.signedPreKey.publicKey,
        first.signedPreKey.signature,
      ),
    ).resolves.toBe(true);

    const otherSeed = hexToBytes('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff');
    const other = await identityFromSeed(otherSeed, deviceId);
    expect(bytesToHex(other.ed25519.publicKey)).not.toBe(bytesToHex(first.ed25519.publicKey));
  });
});

describe('safetyNumber', () => {
  it('is symmetric in argument order (mandatory symmetry property)', async () => {
    const a = await generateIdentity();
    const b = await generateIdentity();
    const ab = await safetyNumber(a.ed25519.publicKey, b.ed25519.publicKey);
    const ba = await safetyNumber(b.ed25519.publicKey, a.ed25519.publicKey);
    expect(ab.digits).toBe(ba.digits);
    expect(ab.formatted).toBe(ba.formatted);
    expect(ab.qrPayload).toBe(ba.qrPayload);
  });

  it('formats as 60 digits in 12 groups of 5', async () => {
    const a = await generateIdentity();
    const b = await generateIdentity();
    const sn = await safetyNumber(a.ed25519.publicKey, b.ed25519.publicKey);
    expect(sn.digits).toMatch(/^\d{60}$/);
    expect(sn.formatted).toMatch(/^(\d{5} ){11}\d{5}$/);
    expect(sn.formatted.replaceAll(' ', '')).toBe(sn.digits);
    expect(sn.formatted.split(' ')).toHaveLength(12);
  });

  it('qrPayload carries sorted keys then digits, and self-pair is stable', async () => {
    const a = await generateIdentity();
    const b = await generateIdentity();
    const sn = await safetyNumber(a.ed25519.publicKey, b.ed25519.publicKey);
    const sorted = [bytesToHex(a.ed25519.publicKey), bytesToHex(b.ed25519.publicKey)].sort();
    expect(sn.qrPayload).toBe(`nullwire://safety/v1/${sorted[0] as string}/${sorted[1] as string}/${sn.digits}`);

    const self1 = await safetyNumber(a.ed25519.publicKey, a.ed25519.publicKey);
    const self2 = await safetyNumber(a.ed25519.publicKey, a.ed25519.publicKey);
    expect(self1.digits).toBe(self2.digits);
    expect(self1.digits).not.toBe(sn.digits);
  });

  it('rejects wrong-length keys', async () => {
    const a = await generateIdentity();
    await expect(safetyNumber(new Uint8Array(31), a.ed25519.publicKey)).rejects.toThrowError(
      'invalid identity public key A length',
    );
  });
});
