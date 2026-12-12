import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex } from '../bytes';
import { generateIdentity } from '../identity';
import { initSodium } from '../sodium';
import { x3dhInitiator, x3dhResponder, type PreKeyBundlePublic } from '../x3dh';

beforeAll(async () => {
  await initSodium();
});

/** Build Bob's fetchable bundle from his identity (first OPK optional). */
function bundleFor(
  bob: Awaited<ReturnType<typeof generateIdentity>>,
  withOpk: boolean,
): PreKeyBundlePublic {
  const opk = bob.oneTimePreKeys[0];
  return {
    identityEd25519PublicKey: bob.ed25519.publicKey,
    identityX25519PublicKey: bob.x25519.publicKey,
    signedPreKeyPublicKey: bob.signedPreKey.publicKey,
    signedPreKeySignature: bob.signedPreKey.signature,
    oneTimePreKey:
      withOpk && opk !== undefined
        ? { keyId: opk.keyId, publicKey: opk.publicKey }
        : null,
  };
}

describe('X3DH shared-secret agreement', () => {
  it('with one-time prekey: initiator and responder derive identical secrets', async () => {
    const alice = await generateIdentity();
    const bob = await generateIdentity();
    const bundle = bundleFor(bob, true);

    const init = await x3dhInitiator(alice, bundle);
    expect(init.sharedSecret).toHaveLength(32);
    expect(init.usedOneTimePreKeyId).not.toBeNull();

    const resp = await x3dhResponder(bob, {
      ephemeralPublicKey: init.ephemeralKeyPair.publicKey,
      initiatorIdentityX25519PublicKey: alice.x25519.publicKey,
      oneTimePreKeyId: init.usedOneTimePreKeyId,
    });
    expect(bytesToHex(resp.sharedSecret)).toBe(bytesToHex(init.sharedSecret));
  });

  it('without one-time prekey (fallback): secrets still agree', async () => {
    const alice = await generateIdentity();
    const bob = await generateIdentity();
    const bundle = bundleFor(bob, false);

    const init = await x3dhInitiator(alice, bundle);
    expect(init.usedOneTimePreKeyId).toBeNull();

    const resp = await x3dhResponder(bob, {
      ephemeralPublicKey: init.ephemeralKeyPair.publicKey,
      initiatorIdentityX25519PublicKey: alice.x25519.publicKey,
      oneTimePreKeyId: null,
    });
    expect(bytesToHex(resp.sharedSecret)).toBe(bytesToHex(init.sharedSecret));
  });

  it('with-OPK and without-OPK secrets differ for the same parties', async () => {
    const alice = await generateIdentity();
    const bob = await generateIdentity();
    const withOpk = await x3dhInitiator(alice, bundleFor(bob, true));
    const withoutOpk = await x3dhInitiator(alice, bundleFor(bob, false));
    expect(bytesToHex(withOpk.sharedSecret)).not.toBe(bytesToHex(withoutOpk.sharedSecret));
  });

  it('initiator rejects a bundle with a forged signed-prekey signature', async () => {
    const alice = await generateIdentity();
    const bob = await generateIdentity();
    const bundle = bundleFor(bob, false);
    const forged = bundle.signedPreKeySignature.slice();
    (forged[10] as number) ^= 0x01;
    await expect(
      x3dhInitiator(alice, { ...bundle, signedPreKeySignature: forged }),
    ).rejects.toThrowError('x3dh: invalid signed prekey signature');
  });

  it('responder rejects an unknown one-time prekey id', async () => {
    const alice = await generateIdentity();
    const bob = await generateIdentity();
    const init = await x3dhInitiator(alice, bundleFor(bob, true));
    await expect(
      x3dhResponder(bob, {
        ephemeralPublicKey: init.ephemeralKeyPair.publicKey,
        initiatorIdentityX25519PublicKey: alice.x25519.publicKey,
        oneTimePreKeyId: new Uint8Array(16).fill(0xee),
      }),
    ).rejects.toThrowError('x3dh: unknown one-time prekey');
  });
});
