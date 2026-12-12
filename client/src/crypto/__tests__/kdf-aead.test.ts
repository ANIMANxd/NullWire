import { beforeAll, describe, expect, it } from 'vitest';

import { open, seal, sealWithNonce } from '../aead';
import { bytesToHex, hexToBytes, utf8Encode } from '../bytes';
import {
  deriveBackupKey,
  deriveKey,
  deriveVaultKey,
  hkdfSha256,
  memzero,
} from '../kdf';
import { initSodium } from '../sodium';

beforeAll(async () => {
  await initSodium();
});

describe('hkdfSha256 (RFC 5869)', () => {
  it('matches RFC 5869 Test Case 1 (SHA-256)', async () => {
    const ikm = new Uint8Array(22).fill(0x0b);
    const salt = hexToBytes('000102030405060708090a0b0c');
    const info = hexToBytes('f0f1f2f3f4f5f6f7f8f9');
    const okm = await hkdfSha256(ikm, salt, info, 42);
    // Expected value cross-checked with an independent Python
    // implementation (hashlib/hmac) of RFC 5869.
    expect(bytesToHex(okm)).toBe(
      '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865',
    );
  });

  it('domain separation: same IKM, different domains → different keys', async () => {
    const ikm = hexToBytes('11'.repeat(32));
    const a = await deriveKey(ikm, 'NullWire-v1-X3DH', 32);
    const b = await deriveKey(ikm, 'NullWire-v1-RootRatchet', 32);
    expect(bytesToHex(a)).not.toBe(bytesToHex(b));
    const a2 = await deriveKey(ikm, 'NullWire-v1-X3DH', 32);
    expect(bytesToHex(a)).toBe(bytesToHex(a2));
  });

  it('non-32-byte salts match independent HKDF (33-64B manual path, >64B hashed path)', async () => {
    // Expected values computed with Python hmac/hashlib HKDF (salt =
    // bytes(range(n)), IKM = 0x11*32, info = "NullWire-v1-X3DH", L=32).
    const ikm = hexToBytes('11'.repeat(32));
    const salt40 = Uint8Array.from({ length: 40 }, (_v, i) => i);
    const salt100 = Uint8Array.from({ length: 100 }, (_v, i) => i);
    expect(bytesToHex(await deriveKey(ikm, 'NullWire-v1-X3DH', 32, salt40))).toBe(
      '11202000292b58324091a44635d701b4058bbb35a3d94c17e34de58698420a94',
    );
    expect(bytesToHex(await deriveKey(ikm, 'NullWire-v1-X3DH', 32, salt100))).toBe(
      'a1ca48ddd176eb586b1cc5b1a69bdbfce25d8f947993949035757ece619326a9',
    );
  });

  it('rejects invalid output lengths', async () => {
    await expect(hkdfSha256(new Uint8Array([1]), null, new Uint8Array(0), 0)).rejects.toThrowError(
      'invalid HKDF output length',
    );
    await expect(
      hkdfSha256(new Uint8Array([1]), null, new Uint8Array(0), 255 * 32 + 1),
    ).rejects.toThrowError('invalid HKDF output length');
  });
});

describe('aead seal/open (XChaCha20-Poly1305)', () => {
  const key = hexToBytes('22'.repeat(32));
  const ad = utf8Encode('NullWire-v1-test-ad');

  it('round-trips and uses fresh random nonces', async () => {
    const message = utf8Encode('hello sealed world');
    const one = await seal(message, key, ad);
    const two = await seal(message, key, ad);
    expect(one.nonce).toHaveLength(24);
    expect(bytesToHex(one.nonce)).not.toBe(bytesToHex(two.nonce));
    expect(bytesToHex(one.ciphertext)).not.toBe(bytesToHex(two.ciphertext));
    await expect(open(one.ciphertext, one.nonce, key, ad)).resolves.toEqual(message);
  });

  it('sealWithNonce is deterministic for a fixed nonce', async () => {
    const nonce = new Uint8Array(24).fill(0x07);
    const message = utf8Encode('deterministic');
    const c1 = await sealWithNonce(message, key, nonce, ad);
    const c2 = await sealWithNonce(message, key, nonce, ad);
    expect(bytesToHex(c1)).toBe(bytesToHex(c2));
    await expect(open(c1, nonce, key, ad)).resolves.toEqual(message);
  });

  it('fails on wrong AD, tampered ciphertext, wrong key, tampered nonce', async () => {
    const { nonce, ciphertext } = await seal(utf8Encode('bound'), key, ad);
    await expect(open(ciphertext, nonce, key, utf8Encode('other-ad'))).rejects.toThrowError(
      'aead: decryption failed',
    );
    const tampered = ciphertext.slice();
    (tampered[0] as number) ^= 0x01;
    await expect(open(tampered, nonce, key, ad)).rejects.toThrowError('aead: decryption failed');
    const wrongKey = hexToBytes('33'.repeat(32));
    await expect(open(ciphertext, nonce, wrongKey, ad)).rejects.toThrowError(
      'aead: decryption failed',
    );
    const badNonce = nonce.slice();
    (badNonce[23] as number) ^= 0x80;
    await expect(open(ciphertext, badNonce, key, ad)).rejects.toThrowError(
      'aead: decryption failed',
    );
  });

  it('validates key/nonce lengths', async () => {
    await expect(seal(utf8Encode('x'), new Uint8Array(31), ad)).rejects.toThrowError(
      'invalid AEAD key length',
    );
    await expect(open(new Uint8Array(16), new Uint8Array(23), key, ad)).rejects.toThrowError(
      'invalid AEAD nonce length',
    );
  });
});

describe('passphrase derivation (Argon2id) and memzero', () => {
  const salt = hexToBytes('a1'.repeat(16));

  it('backup and vault keys are deterministic, domain-separated, passphrase-bound', async () => {
    const backup1 = await deriveBackupKey('correct horse battery staple', salt);
    const backup2 = await deriveBackupKey('correct horse battery staple', salt);
    const vault = await deriveVaultKey('correct horse battery staple', salt);
    const wrong = await deriveBackupKey('wrong passphrase', salt);
    expect(backup1).toHaveLength(32);
    expect(bytesToHex(backup1)).toBe(bytesToHex(backup2));
    expect(bytesToHex(backup1)).not.toBe(bytesToHex(vault));
    expect(bytesToHex(backup1)).not.toBe(bytesToHex(wrong));
  });

  it('rejects bad salt length and memzero zeroes buffers', async () => {
    await expect(deriveBackupKey('pw', new Uint8Array(15))).rejects.toThrowError(
      'invalid passphrase salt length',
    );
    const buf = new Uint8Array([1, 2, 3, 4]);
    expect(memzero(buf)).toBe(buf);
    expect(Array.from(buf)).toEqual([0, 0, 0, 0]);
  });
});
