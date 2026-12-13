import { describe, expect, it } from 'vitest';

import {
  bytesToHex,
  hexToBytes,
  mintInvite,
  mintInviteToken,
  parseAllowlist,
  sha256Hex,
  verifyEd25519,
  verifyInviteToken,
} from '../src/auth';

// Computed independently with Python hmac/hashlib following the Go spec
// (server/internal/auth/invite.go): secret b'cf-relay-test-secret',
// expiry 2524608000 (2050-01-01), jti 0102030405060708,
// tag = HMAC-SHA256(secret, "NullWire-invite-v1" ‖ expiryBE ‖ jti)[:16].
const GO_SPEC_TOKEN_HEX =
  '00000000967a7600' + '0102030405060708' + '4ed34b4b99b3d4e7ee2233eaea79e7a2';
const GO_SPEC_SECRET = 'cf-relay-test-secret';

describe('invite tokens (Go byte-compatibility)', () => {
  it('mintInviteToken reproduces the independently computed Go-spec token', async () => {
    const token = await mintInviteToken(
      new TextEncoder().encode(GO_SPEC_SECRET),
      2524608000,
      hexToBytes('0102030405060708'),
    );
    expect(bytesToHex(token)).toBe(GO_SPEC_TOKEN_HEX);
  });

  it('verifyInviteToken accepts the Go-spec token and rejects tamper/expiry', async () => {
    const token = hexToBytes(GO_SPEC_TOKEN_HEX);
    await expect(verifyInviteToken(GO_SPEC_SECRET, token, 1700000000)).resolves.toEqual({
      ok: true,
      expiresAt: 2524608000,
    });
    const tampered = token.slice();
    (tampered[31] as number) ^= 0x01;
    await expect(verifyInviteToken(GO_SPEC_SECRET, tampered, 1700000000)).resolves.toMatchObject({ ok: false });
    await expect(verifyInviteToken(GO_SPEC_SECRET, token, 2524608000)).resolves.toMatchObject({ ok: false });
    await expect(verifyInviteToken('wrong-secret', token, 1700000000)).resolves.toMatchObject({ ok: false });
    await expect(verifyInviteToken(undefined, token, 1700000000)).resolves.toMatchObject({ ok: false });
    await expect(verifyInviteToken(GO_SPEC_SECRET, token.slice(0, 16), 1700000000)).resolves.toMatchObject({ ok: false });
  });

  it('mintInvite round-trips and sha256Hex is stable', async () => {
    const token = await mintInvite('s3cret', 3600, 1700000000);
    expect(token.length).toBe(32);
    await expect(verifyInviteToken('s3cret', token, 1700000100)).resolves.toMatchObject({ ok: true, expiresAt: 1700003600 });
    expect(await sha256Hex(new TextEncoder().encode('abc'))).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    );
  });
});

describe('allowlist parsing', () => {
  it('parses comma/space separated 64-char hex, ignoring junk', () => {
    const a = 'aa'.repeat(32);
    const b = 'BB'.repeat(32);
    const parsed = parseAllowlist(`${a}, ${b}  junk ${'zz'.repeat(32)}`);
    expect(parsed.has(a)).toBe(true);
    expect(parsed.has(b.toLowerCase())).toBe(true);
    expect(parsed.size).toBe(2);
    expect(parseAllowlist(undefined).size).toBe(0);
    expect(parseAllowlist('').size).toBe(0);
  });
});

describe('Ed25519 verification (WebCrypto)', () => {
  it('verifies a real signature and rejects tampering', async () => {
    const pair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    const message = new TextEncoder().encode('challenge-bytes');
    const sig = new Uint8Array(await crypto.subtle.sign('Ed25519', pair.privateKey, message as BufferSource));
    await expect(verifyEd25519(pub, sig, message)).resolves.toBe(true);
    const bad = sig.slice();
    (bad[0] as number) ^= 0x01;
    await expect(verifyEd25519(pub, bad, message)).resolves.toBe(false);
    await expect(verifyEd25519(pub, sig, new TextEncoder().encode('other'))).resolves.toBe(false);
  });
});
