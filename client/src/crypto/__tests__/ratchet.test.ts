import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex, equalBytes, utf8Encode } from '../bytes';
import { generateIdentity, type DeviceIdentity } from '../identity';
import {
  decryptMessage,
  deserializeSession,
  deserializeSessionEncrypted,
  encryptMessage,
  initInitiatorSession,
  initResponderSession,
  serializeSession,
  serializeSessionEncrypted,
  type RatchetSession,
} from '../ratchet';
import { initSodium } from '../sodium';
import { x3dhInitiator, x3dhResponder, type PreKeyBundlePublic } from '../x3dh';

beforeAll(async () => {
  await initSodium();
});

function bundleFor(bob: DeviceIdentity, withOpk: boolean): PreKeyBundlePublic {
  const opk = bob.oneTimePreKeys[0];
  return {
    identityEd25519PublicKey: bob.ed25519.publicKey,
    identityX25519PublicKey: bob.x25519.publicKey,
    signedPreKeyPublicKey: bob.signedPreKey.publicKey,
    signedPreKeySignature: bob.signedPreKey.signature,
    oneTimePreKey:
      withOpk && opk !== undefined ? { keyId: opk.keyId, publicKey: opk.publicKey } : null,
  };
}

interface SessionPair {
  alice: DeviceIdentity;
  bob: DeviceIdentity;
  aliceSession: RatchetSession;
  bobSession: RatchetSession;
}

/** Establish an initiator/responder pair (Alice sends first, as in Signal). */
async function establish(withOpk = true): Promise<SessionPair> {
  const alice = await generateIdentity();
  const bob = await generateIdentity();
  const init = await x3dhInitiator(alice, bundleFor(bob, withOpk));
  const resp = await x3dhResponder(bob, {
    ephemeralPublicKey: init.ephemeralKeyPair.publicKey,
    initiatorIdentityX25519PublicKey: alice.x25519.publicKey,
    oneTimePreKeyId: init.usedOneTimePreKeyId,
  });
  const aliceSession = await initInitiatorSession({
    sharedSecret: init.sharedSecret,
    ephemeralKeyPair: init.ephemeralKeyPair,
    peerSignedPreKeyPublicKey: bob.signedPreKey.publicKey,
    ownDeviceId: alice.deviceId,
    peerDeviceId: bob.deviceId,
  });
  const bobSession = await initResponderSession({
    sharedSecret: resp.sharedSecret,
    ownSignedPreKeyKeyPair: {
      publicKey: bob.signedPreKey.publicKey,
      privateKey: bob.signedPreKey.privateKey,
    },
    initiatorEphemeralPublicKey: init.ephemeralKeyPair.publicKey,
    ownDeviceId: bob.deviceId,
    peerDeviceId: alice.deviceId,
  });
  return { alice, bob, aliceSession, bobSession };
}

const text = (s: string): Uint8Array => utf8Encode(s);

describe('Double Ratchet session establishment', () => {
  it('works with and without a one-time prekey', async () => {
    for (const withOpk of [true, false]) {
      const { aliceSession, bobSession } = await establish(withOpk);
      const envelope = await encryptMessage(aliceSession, text(`opk-${String(withOpk)}`));
      await expect(decryptMessage(bobSession, envelope)).resolves.toEqual(
        text(`opk-${String(withOpk)}`),
      );
    }
  });

  it('responder cannot send before the first message', async () => {
    const { bobSession } = await establish();
    await expect(encryptMessage(bobSession, text('too soon'))).rejects.toThrowError(
      'sending chain not established',
    );
  });
});

describe('Double Ratchet messaging', () => {
  it('bidirectional conversation of 120 alternating messages', async () => {
    const { aliceSession, bobSession } = await establish();
    for (let i = 0; i < 60; i++) {
      const fromAlice = text(`alice-${i}`);
      const envA = await encryptMessage(aliceSession, fromAlice);
      await expect(decryptMessage(bobSession, envA)).resolves.toEqual(fromAlice);

      const fromBob = text(`bob-${i}`);
      const envB = await encryptMessage(bobSession, fromBob);
      await expect(decryptMessage(aliceSession, envB)).resolves.toEqual(fromBob);
    }
  });

  it('out-of-order delivery #5,#2,#0,#4,#1,#3 all decrypt', async () => {
    const { aliceSession, bobSession } = await establish();
    const envelopes: Uint8Array[] = [];
    for (let i = 0; i < 6; i++) {
      envelopes.push(await encryptMessage(aliceSession, text(`msg-${i}`)));
    }
    for (const index of [5, 2, 0, 4, 1, 3]) {
      await expect(decryptMessage(bobSession, envelopes[index] as Uint8Array)).resolves.toEqual(
        text(`msg-${index}`),
      );
    }
  });

  it('out-of-order delivery across a DH turn change still decrypts', async () => {
    const { aliceSession, bobSession } = await establish();
    // Alice -> Bob (chain 1), Bob replies twice (chain: Bob's new sending),
    // while two earlier Alice messages arrive late at Bob.
    const early1 = await encryptMessage(aliceSession, text('early-1'));
    const early2 = await encryptMessage(aliceSession, text('early-2'));
    const first = await encryptMessage(aliceSession, text('first'));
    await expect(decryptMessage(bobSession, first)).resolves.toEqual(text('first'));
    const reply = await encryptMessage(bobSession, text('reply'));
    await expect(decryptMessage(aliceSession, reply)).resolves.toEqual(text('reply'));
    // Late arrivals from Alice's first chain use skipped keys.
    await expect(decryptMessage(bobSession, early2)).resolves.toEqual(text('early-2'));
    await expect(decryptMessage(bobSession, early1)).resolves.toEqual(text('early-1'));
  });

  it('replay of message #2 is rejected cleanly', async () => {
    const { aliceSession, bobSession } = await establish();
    const envelopes: Uint8Array[] = [];
    for (let i = 0; i < 4; i++) {
      envelopes.push(await encryptMessage(aliceSession, text(`m-${i}`)));
    }
    for (const env of envelopes) {
      await decryptMessage(bobSession, env);
    }
    await expect(decryptMessage(bobSession, envelopes[2] as Uint8Array)).rejects.toThrowError();
    // Immediate replay (skipped-key path) also fails after first use.
    const pair = await establish();
    const many: Uint8Array[] = [];
    for (let i = 0; i < 6; i++) {
      many.push(await encryptMessage(pair.aliceSession, text(`r-${i}`)));
    }
    await decryptMessage(pair.bobSession, many[5] as Uint8Array); // skips 0..4 into store
    await decryptMessage(pair.bobSession, many[2] as Uint8Array); // skipped hit, consumed
    await expect(decryptMessage(pair.bobSession, many[2] as Uint8Array)).rejects.toThrowError();
  });

  it('bounded skip: a gap larger than the skipped-key bound is rejected', async () => {
    const { aliceSession, bobSession } = await establish();
    let lastEnvelope: Uint8Array = new Uint8Array(0);
    for (let i = 0; i < 300; i++) {
      lastEnvelope = await encryptMessage(aliceSession, text(`bulk-${i}`));
    }
    await expect(decryptMessage(bobSession, lastEnvelope)).rejects.toThrowError(
      'skipped message count exceeds limit',
    );
  });
});

describe('tamper detection', () => {
  it('ciphertext bit flip fails, and the next valid message still decrypts', async () => {
    const { aliceSession, bobSession } = await establish();
    const good1 = await encryptMessage(aliceSession, text('good-1'));
    const tampered = good1.slice();
    (tampered[tampered.length - 1] as number) ^= 0x01;
    await expect(decryptMessage(bobSession, tampered)).rejects.toThrowError(
      'aead: decryption failed',
    );
    const good2 = await encryptMessage(aliceSession, text('good-2'));
    await expect(decryptMessage(bobSession, good2)).resolves.toEqual(text('good-2'));
  });

  it('header bit flip fails authentication', async () => {
    const { aliceSession, bobSession } = await establish();
    const envelope = await encryptMessage(aliceSession, text('header-bound'));
    // Flip a bit in the header DH key region.
    const tamperedDh = envelope.slice();
    (tamperedDh[0] as number) ^= 0x01;
    await expect(decryptMessage(bobSession, tamperedDh)).rejects.toThrowError();
    // Flip a bit in the header counter region (fresh pair: header tamper
    // can desynchronise a session, which is expected ratchet behaviour).
    const pair = await establish();
    const env2 = await encryptMessage(pair.aliceSession, text('second'));
    const tamperedCount = env2.slice();
    const lastHeaderByte = 39;
    (tamperedCount[lastHeaderByte] as number) ^= 0x01;
    await expect(decryptMessage(pair.bobSession, tamperedCount)).rejects.toThrowError();
  });

  it('nonce bit flip and AD (device id) mismatch fail authentication', async () => {
    const { aliceSession, bobSession } = await establish();
    const envelope = await encryptMessage(aliceSession, text('ad-bound'));
    const tamperedNonce = envelope.slice();
    (tamperedNonce[40] as number) ^= 0x01; // first nonce byte
    await expect(decryptMessage(bobSession, tamperedNonce)).rejects.toThrowError(
      'aead: decryption failed',
    );

    // Wrong peer device id in the receiving session changes AD.
    const pair = await establish();
    const env = await encryptMessage(pair.aliceSession, text('for-bob'));
    const wrongPeer = { ...pair.bobSession, peerDeviceId: new Uint8Array(16).fill(0xee) };
    await expect(decryptMessage(wrongPeer, env)).rejects.toThrowError('aead: decryption failed');
  });
});

describe('session serialization', () => {
  it('plain serialize/deserialize round-trips state and continues ratcheting', async () => {
    const { aliceSession, bobSession } = await establish();
    await decryptMessage(bobSession, await encryptMessage(aliceSession, text('one')));
    await decryptMessage(aliceSession, await encryptMessage(bobSession, text('two')));

    const restoredBob = deserializeSession(serializeSession(bobSession));
    expect(bytesToHex(restoredBob.rootKey)).toBe(bytesToHex(bobSession.rootKey));
    expect(restoredBob.sendCount).toBe(bobSession.sendCount);
    expect(restoredBob.recvCount).toBe(bobSession.recvCount);
    expect(equalBytes(restoredBob.ownRatchetKeyPair.privateKey, bobSession.ownRatchetKeyPair.privateKey)).toBe(true);

    const fromAlice = text('after-restore-a');
    await expect(
      decryptMessage(restoredBob, await encryptMessage(aliceSession, fromAlice)),
    ).resolves.toEqual(fromAlice);
    const bobReply = await encryptMessage(restoredBob, text('after-restore-b'));
    await expect(decryptMessage(aliceSession, bobReply)).resolves.toEqual(text('after-restore-b'));
  });

  it('encrypted serialization round-trips and rejects a wrong storage key', async () => {
    const { aliceSession, bobSession } = await establish();
    await decryptMessage(bobSession, await encryptMessage(aliceSession, text('seed-msg')));

    const storageKey = new Uint8Array(32).fill(0x42);
    const sealed = await serializeSessionEncrypted(bobSession, storageKey);
    const restored = await deserializeSessionEncrypted(sealed.nonce, sealed.ciphertext, storageKey);
    expect(bytesToHex(restored.rootKey)).toBe(bytesToHex(bobSession.rootKey));

    const followUp = text('post-restore');
    await expect(
      decryptMessage(restored, await encryptMessage(aliceSession, followUp)),
    ).resolves.toEqual(followUp);

    const wrongKey = new Uint8Array(32).fill(0x43);
    await expect(
      deserializeSessionEncrypted(sealed.nonce, sealed.ciphertext, wrongKey),
    ).rejects.toThrowError('aead: decryption failed');
  });

  it('skipped keys survive serialization (late out-of-order delivery)', async () => {
    const { aliceSession, bobSession } = await establish();
    const envelopes: Uint8Array[] = [];
    for (let i = 0; i < 5; i++) {
      envelopes.push(await encryptMessage(aliceSession, text(`s-${i}`)));
    }
    await decryptMessage(bobSession, envelopes[4] as Uint8Array); // stores 0..3
    const restored = deserializeSession(serializeSession(bobSession));
    await expect(decryptMessage(restored, envelopes[1] as Uint8Array)).resolves.toEqual(text('s-1'));
    await expect(decryptMessage(restored, envelopes[0] as Uint8Array)).resolves.toEqual(text('s-0'));
  });

  it('deserialize rejects truncated/trailing bytes', async () => {
    const { aliceSession } = await establish();
    const bytes = serializeSession(aliceSession);
    expect(() => deserializeSession(bytes.slice(0, bytes.length - 3))).toThrowError();
    expect(() => deserializeSession(new Uint8Array([...bytes, 0]))).toThrowError();
  });
});
