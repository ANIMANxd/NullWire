import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes } from '../bytes';
import {
  createDeviceRevocation,
  decryptLinkTransfer,
  deriveUserId,
  encodeLinkRequest,
  encodeLinkTransferText,
  encryptLinkTransfer,
  generateLinkRequest,
  generateUserIdentity,
  isDeviceAuthorized,
  issueDeviceCertificate,
  parseDeviceCertificate,
  parseDeviceRevocation,
  parseLinkRequest,
  userIdentityFromSeed,
  verifyDeviceCertificate,
  verifyDeviceRevocation,
  type DeviceCertificate,
} from '../deviceLink';
import { generateIdentity } from '../identity';
import { initSodium } from '../sodium';

const NOW = 1_767_225_600_000; // 2026-01-01

beforeAll(async () => {
  await initSodium();
});

async function setup() {
  const user = await generateUserIdentity();
  const device = await generateIdentity();
  const cert = await issueDeviceCertificate({
    userPrivateKey: user.ed25519.privateKey,
    userPublicKey: user.ed25519.publicKey,
    deviceId: device.deviceId,
    deviceEd25519PublicKey: device.ed25519.publicKey,
    deviceX25519PublicKey: device.x25519.publicKey,
    label: 'Test Phone',
    issuedAtMs: NOW - 1000,
    expiresAtMs: NOW + 86_400_000,
  });
  return { user, device, cert };
}

describe('UserIdentity + DeviceCertificate', () => {
  it('derives a stable 16-byte UserID and round-trips a seed', async () => {
    const user = await generateUserIdentity();
    expect(user.userId).toHaveLength(16);
    expect(await deriveUserId(user.ed25519.publicKey)).toEqual(user.userId);

    const seed = hexToBytes('42'.repeat(32));
    const a = await userIdentityFromSeed(seed);
    const b = await userIdentityFromSeed(seed);
    expect(bytesToHex(a.ed25519.publicKey)).toBe(bytesToHex(b.ed25519.publicKey));
    expect(bytesToHex(a.userId)).toBe(bytesToHex(b.userId));
  });

  it('accepts a valid certificate under the user key', async () => {
    const { user, cert } = await setup();
    expect(cert.userIdHex).toBe(bytesToHex(user.userId));
    await expect(verifyDeviceCertificate(cert, bytesToHex(user.ed25519.publicKey), NOW)).resolves.toBe(true);
    await expect(isDeviceAuthorized(cert, [], bytesToHex(user.ed25519.publicKey), NOW)).resolves.toBe(true);
  });

  it('rejects forged certificates (wrong signer, tampered fields, wrong user)', async () => {
    const { user, cert } = await setup();
    const attacker = await generateUserIdentity();

    // Signed by an attacker's user key but claiming our userId.
    const forged = await issueDeviceCertificate({
      userPrivateKey: attacker.ed25519.privateKey,
      userPublicKey: attacker.ed25519.publicKey,
      deviceId: hexToBytes(cert.deviceIdHex),
      deviceEd25519PublicKey: hexToBytes(cert.deviceEd25519PublicKeyHex),
      deviceX25519PublicKey: hexToBytes(cert.deviceX25519PublicKeyHex),
      label: 'Test Phone',
      issuedAtMs: cert.issuedAtMs,
      expiresAtMs: cert.expiresAtMs,
    });
    await expect(verifyDeviceCertificate(forged, bytesToHex(user.ed25519.publicKey), NOW)).resolves.toBe(false);

    // Our signature with a swapped device key.
    const tampered: DeviceCertificate = { ...cert, deviceX25519PublicKeyHex: 'cd'.repeat(32) };
    await expect(verifyDeviceCertificate(tampered, bytesToHex(user.ed25519.publicKey), NOW)).resolves.toBe(false);

    // Valid cert verified against the wrong user's key.
    await expect(verifyDeviceCertificate(cert, bytesToHex(attacker.ed25519.publicKey), NOW)).resolves.toBe(false);

    // Label tamper also breaks the signature.
    const relabelled: DeviceCertificate = { ...cert, label: 'Attacker Laptop' };
    await expect(verifyDeviceCertificate(relabelled, bytesToHex(user.ed25519.publicKey), NOW)).resolves.toBe(false);
  });

  it('rejects expired and not-yet-valid certificates', async () => {
    const { user, cert } = await setup();
    const pub = bytesToHex(user.ed25519.publicKey);
    await expect(verifyDeviceCertificate(cert, pub, cert.expiresAtMs + 1)).resolves.toBe(false);
    await expect(verifyDeviceCertificate(cert, pub, cert.issuedAtMs - 3_600_000)).resolves.toBe(false);
  });

  it('revocation: valid revocation rejects the device, forged revocation does not', async () => {
    const { user, device, cert } = await setup();
    const pub = bytesToHex(user.ed25519.publicKey);
    const rev = await createDeviceRevocation({
      userPrivateKey: user.ed25519.privateKey,
      userPublicKey: user.ed25519.publicKey,
      deviceId: device.deviceId,
      revokedAtMs: NOW,
      reason: 'lost phone',
    });
    await expect(verifyDeviceRevocation(rev, pub)).resolves.toBe(true);
    await expect(isDeviceAuthorized(cert, [rev], pub, NOW)).resolves.toBe(false);

    const attacker = await generateUserIdentity();
    const forgedRev = await createDeviceRevocation({
      userPrivateKey: attacker.ed25519.privateKey,
      userPublicKey: attacker.ed25519.publicKey,
      deviceId: device.deviceId,
      revokedAtMs: NOW,
    });
    // Attacker revocation claims the attacker's userId: verification under
    // our user pub fails, so it must not authorize a rejection either.
    await expect(verifyDeviceRevocation(forgedRev, pub)).resolves.toBe(false);
    await expect(isDeviceAuthorized(cert, [forgedRev], pub, NOW)).resolves.toBe(true);

    // Revoking a DIFFERENT device does not affect this cert.
    const otherDevice = await generateIdentity();
    const otherRev = await createDeviceRevocation({
      userPrivateKey: user.ed25519.privateKey,
      userPublicKey: user.ed25519.publicKey,
      deviceId: otherDevice.deviceId,
      revokedAtMs: NOW,
    });
    await expect(isDeviceAuthorized(cert, [otherRev], pub, NOW)).resolves.toBe(true);
  });

  it('strict JSON parsers accept round-trips and reject malformed shapes', async () => {
    const { user, device, cert } = await setup();
    expect(parseDeviceCertificate(JSON.parse(JSON.stringify(cert)))).toEqual(cert);
    expect(() => parseDeviceCertificate({ ...cert, signatureHex: 'zz' })).toThrowError('invalid');
    expect(() => parseDeviceCertificate({ ...cert, version: 2 })).toThrowError('unsupported');
    const rev = await createDeviceRevocation({
      userPrivateKey: user.ed25519.privateKey,
      userPublicKey: user.ed25519.publicKey,
      deviceId: device.deviceId,
      revokedAtMs: NOW,
    });
    expect(parseDeviceRevocation(JSON.parse(JSON.stringify(rev)))).toEqual(rev);
    expect(() => parseDeviceRevocation({ ...rev, userIdHex: 'abc' })).toThrowError('invalid');
  });
});

describe('link request + transfer', () => {
  it('encode/parse link request round-trips and rejects garbage', async () => {
    const device = await generateIdentity();
    const { request, requestText } = await generateLinkRequest(device, 'My Laptop');
    expect(parseLinkRequest(requestText)).toEqual(request);
    expect(encodeLinkRequest(request)).toBe(requestText);
    expect(() => parseLinkRequest('not a link')).toThrowError();
    expect(() => parseLinkRequest(requestText.replace('nullwire://link/v1/', 'nullwire://link/vx/'))).toThrowError();
    expect(() => parseLinkRequest('nullwire://link/v1/zz/zz/zz/zz')).toThrowError();
  });

  it('sealed transfer decrypts only with the requester ephemeral key', async () => {
    const device = await generateIdentity();
    const { ephemeralPrivateKey, request } = await generateLinkRequest(device);
    const payload = { hello: 'world', count: 3, nested: { ok: true } };
    const envelope = await encryptLinkTransfer(payload, request.ephemeralPublicKeyHex);
    const text = encodeLinkTransferText(envelope);
    const { decodeLinkTransferText } = await import('../deviceLink');
    const parsed = decodeLinkTransferText(text);
    await expect(decryptLinkTransfer(parsed, ephemeralPrivateKey)).resolves.toEqual(payload);

    // Wrong ephemeral key fails authentication.
    const other = await generateLinkRequest(await generateIdentity());
    await expect(decryptLinkTransfer(parsed, other.ephemeralPrivateKey)).rejects.toThrowError();

    // Tampered ciphertext fails.
    const tampered = { ...parsed, ciphertextHex: parsed.ciphertextHex.slice(0, -2) + '00' };
    await expect(decryptLinkTransfer(tampered, ephemeralPrivateKey)).rejects.toThrowError();
  });
});
