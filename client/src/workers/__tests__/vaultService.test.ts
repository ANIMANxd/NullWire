import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes, utf8Encode } from '../../crypto/bytes';
import { initSodium } from '../../crypto/sodium';
import { MemoryBackend } from '../../storage/backend';
import { MemoryKeyVaultStore } from '../../storage/keyVault';
import { MemoryMediaBackend } from '../../storage/mediaStore';
import { VaultClient, type VaultPort } from '../vaultClient';
import { VaultHost, VaultService } from '../vaultService';

const ALICE_KEY = hexToBytes('a1'.repeat(32));
const BOB_KEY = hexToBytes('b2'.repeat(32));

beforeAll(async () => {
  await initSodium();
});

async function makeService(masterKey: Uint8Array, backend = new MemoryBackend(), mediaBackend = new MemoryMediaBackend()): Promise<VaultService> {
  // Two simulated devices share one JS process (and thus one Web Locks
  // namespace); each device's worker would own its profile's lock in a
  // real deployment, so tests opt out per-instance.
  return VaultService.openFromMasterKey(masterKey, { backend, mediaBackend, lockManager: null });
}

describe('VaultService identity + sessions (worker-owned keys)', () => {
  it('generateIdentity returns only public material and persists the identity', async () => {
    const svc = await makeService(ALICE_KEY);
    const bundle = (await svc.handle('generateIdentity', {})) as {
      deviceIdHex: string;
      ed25519PublicKeyHex: string;
      oneTimePreKeys: unknown[];
    };
    expect(bundle.deviceIdHex).toHaveLength(32);
    expect(bundle.oneTimePreKeys).toHaveLength(32);
    const loaded = await svc.db.loadIdentity();
    const serialized = JSON.stringify(bundle);
    expect(serialized).not.toContain('privateKey');
    expect(serialized).not.toContain(bytesToHex(loaded?.ed25519.privateKey as Uint8Array));
    expect(serialized).not.toContain(bytesToHex(loaded?.x25519.privateKey as Uint8Array));

    const reloaded = (await svc.handle('loadIdentityPublic', {})) as typeof bundle;
    expect(reloaded.deviceIdHex).toBe(bundle.deviceIdHex);
    await svc.close();
  });

  it('X3DH + Double Ratchet across two services, incl. session reload from encrypted storage', async () => {
    const aliceBackend = new MemoryBackend();
    const aliceMedia = new MemoryMediaBackend();
    const bobBackend = new MemoryBackend();
    const bobMedia = new MemoryMediaBackend();
    const alice = await makeService(ALICE_KEY, aliceBackend, aliceMedia);
    const bob = await makeService(BOB_KEY, bobBackend, bobMedia);

    const aliceBundle = (await alice.handle('generateIdentity', {})) as never as {
      deviceIdHex: string;
      ed25519PublicKeyHex: string;
      x25519PublicKeyHex: string;
    };
    const bobBundle = (await bob.handle('generateIdentity', {})) as never as {
      deviceIdHex: string;
      ed25519PublicKeyHex: string;
      x25519PublicKeyHex: string;
      signedPreKeyPublicKeyHex: string;
      signedPreKeySignatureHex: string;
      oneTimePreKeys: Array<{ keyIdHex: string; publicKeyHex: string }>;
    };

    const initiated = (await alice.handle('initiateSession', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      peerUserId: 'user-bob',
      peerBundle: {
        identityEd25519PublicKeyHex: bobBundle.ed25519PublicKeyHex,
        identityX25519PublicKeyHex: bobBundle.x25519PublicKeyHex,
        signedPreKeyPublicKeyHex: bobBundle.signedPreKeyPublicKeyHex,
        signedPreKeySignatureHex: bobBundle.signedPreKeySignatureHex,
        oneTimePreKey: bobBundle.oneTimePreKeys[0] ?? null,
      },
    })) as { ephemeralPublicKeyHex: string; usedOneTimePreKeyIdHex: string | null };
    expect(initiated.usedOneTimePreKeyIdHex).not.toBeNull();

    await bob.handle('respondSession', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      ephemeralPublicKeyHex: initiated.ephemeralPublicKeyHex,
      initiatorIdentityX25519PublicKeyHex: aliceBundle.x25519PublicKeyHex,
      initiatorEd25519PublicKeyHex: aliceBundle.ed25519PublicKeyHex,
      oneTimePreKeyIdHex: initiated.usedOneTimePreKeyIdHex,
    });

    const enc1 = (await alice.handle('encryptMessage', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      plaintextHex: bytesToHex(utf8Encode('hello bob')),
    })) as { envelopeHex: string };
    const dec1 = (await bob.handle('decryptMessage', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      envelopeHex: enc1.envelopeHex,
    })) as { plaintextHex: string };
    expect(new TextDecoder().decode(hexToBytes(dec1.plaintextHex))).toBe('hello bob');

    const enc2 = (await bob.handle('encryptMessage', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      plaintextHex: bytesToHex(utf8Encode('hi alice')),
    })) as { envelopeHex: string };
    const dec2 = (await alice.handle('decryptMessage', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      envelopeHex: enc2.envelopeHex,
    })) as { plaintextHex: string };
    expect(new TextDecoder().decode(hexToBytes(dec2.plaintextHex))).toBe('hi alice');

    // Restart Alice's service over the same backends: the session must
    // reload from encrypted peer_devices state and keep working.
    const aliceRestarted = await makeService(ALICE_KEY, aliceBackend, aliceMedia);
    const enc3 = (await aliceRestarted.handle('encryptMessage', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      plaintextHex: bytesToHex(utf8Encode('after restart')),
    })) as { envelopeHex: string };
    const dec3 = (await bob.handle('decryptMessage', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      envelopeHex: enc3.envelopeHex,
    })) as { plaintextHex: string };
    expect(new TextDecoder().decode(hexToBytes(dec3.plaintextHex))).toBe('after restart');

    await alice.close();
    await bob.close();
    await aliceRestarted.close();
  });

  it('concurrent encryptMessage calls are serialized per peer (no duplicate header counts)', async () => {
    const alice = await makeService(ALICE_KEY, new MemoryBackend(), new MemoryMediaBackend());
    const bob = await makeService(BOB_KEY, new MemoryBackend(), new MemoryMediaBackend());
    const aliceBundle = (await alice.handle('generateIdentity', {})) as {
      deviceIdHex: string; x25519PublicKeyHex: string;
    };
    const bobBundle = (await bob.handle('generateIdentity', {})) as {
      deviceIdHex: string; ed25519PublicKeyHex: string; x25519PublicKeyHex: string;
      signedPreKeyPublicKeyHex: string; signedPreKeySignatureHex: string;
      oneTimePreKeys: Array<{ keyIdHex: string; publicKeyHex: string }>;
    };
    const initiated = (await alice.handle('initiateSession', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      peerBundle: {
        identityEd25519PublicKeyHex: bobBundle.ed25519PublicKeyHex,
        identityX25519PublicKeyHex: bobBundle.x25519PublicKeyHex,
        signedPreKeyPublicKeyHex: bobBundle.signedPreKeyPublicKeyHex,
        signedPreKeySignatureHex: bobBundle.signedPreKeySignatureHex,
        oneTimePreKey: bobBundle.oneTimePreKeys[0] ?? null,
      },
    })) as { ephemeralPublicKeyHex: string; usedOneTimePreKeyIdHex: string | null };
    await bob.handle('respondSession', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      ephemeralPublicKeyHex: initiated.ephemeralPublicKeyHex,
      initiatorIdentityX25519PublicKeyHex: aliceBundle.x25519PublicKeyHex,
      oneTimePreKeyIdHex: initiated.usedOneTimePreKeyIdHex,
    });

    // Fire both encrypts without awaiting between them: without per-peer
    // serialization both could derive from the same chain key/header count
    // and the second would be rejected as a replay by the receiver.
    const enc = async (text: string) =>
      (await alice.handle('encryptMessage', {
        peerDeviceIdHex: bobBundle.deviceIdHex,
        plaintextHex: bytesToHex(utf8Encode(text)),
      })) as { envelopeHex: string };
    const [e1, e2] = await Promise.all([enc('first concurrent'), enc('second concurrent')]);
    expect(e1.envelopeHex).not.toBe(e2.envelopeHex);

    const dec = async (envelopeHex: string) =>
      new TextDecoder().decode(hexToBytes(((await bob.handle('decryptMessage', {
        peerDeviceIdHex: aliceBundle.deviceIdHex,
        envelopeHex,
      })) as { plaintextHex: string }).plaintextHex));
    const texts = [await dec(e1.envelopeHex), await dec(e2.envelopeHex)].sort();
    expect(texts).toEqual(['first concurrent', 'second concurrent']);
    await alice.close();
    await bob.close();
  });

  it('signAuthChallenge verifies over nonce||DeviceID and leaks no private key', async () => {
    const svc = await makeService(ALICE_KEY);
    const bundle = (await svc.handle('generateIdentity', {})) as {
      deviceIdHex: string;
      ed25519PublicKeyHex: string;
    };
    const nonce = hexToBytes('c3'.repeat(32));
    const signed = (await svc.handle('signAuthChallenge', {
      nonceHex: bytesToHex(nonce),
    })) as { signatureHex: string; deviceIdHex: string; ed25519PublicKeyHex: string };
    expect(signed.deviceIdHex).toBe(bundle.deviceIdHex);
    expect(signed.ed25519PublicKeyHex).toBe(bundle.ed25519PublicKeyHex);
    const S = await initSodium();
    const message = new Uint8Array(48);
    message.set(nonce, 0);
    message.set(hexToBytes(bundle.deviceIdHex), 32);
    expect(S.crypto_sign_verify_detached(hexToBytes(signed.signatureHex), message, hexToBytes(bundle.ed25519PublicKeyHex))).toBe(true);
    expect(JSON.stringify(signed)).not.toContain('privateKey');
    await svc.close();
  });

  it('ensurePreKeys replenishes below the floor and respondSession consumes the OPK', async () => {
    const alice = await makeService(ALICE_KEY, new MemoryBackend(), new MemoryMediaBackend());
    const bob = await makeService(BOB_KEY, new MemoryBackend(), new MemoryMediaBackend());
    const aliceBundle = (await alice.handle('generateIdentity', {})) as {
      deviceIdHex: string;
      x25519PublicKeyHex: string;
      ed25519PublicKeyHex: string;
    };
    const bobBundle = (await bob.handle('generateIdentity', {})) as {
      deviceIdHex: string;
      ed25519PublicKeyHex: string;
      x25519PublicKeyHex: string;
      signedPreKeyPublicKeyHex: string;
      signedPreKeySignatureHex: string;
      oneTimePreKeys: Array<{ keyIdHex: string; publicKeyHex: string }>;
    };
    // Above the floor: no change.
    const noOp = (await alice.handle('ensurePreKeys', { minCount: 10 })) as { oneTimePreKeys: unknown[] };
    expect(noOp.oneTimePreKeys).toHaveLength(32);
    // Below a (test-raised) floor: batch appended.
    const topped = (await alice.handle('ensurePreKeys', { minCount: 33, batchSize: 4 })) as { oneTimePreKeys: unknown[] };
    expect(topped.oneTimePreKeys).toHaveLength(36);

    const usedOpk = bobBundle.oneTimePreKeys[1] as { keyIdHex: string; publicKeyHex: string };
    const initiated = (await alice.handle('initiateSession', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      peerBundle: {
        identityEd25519PublicKeyHex: bobBundle.ed25519PublicKeyHex,
        identityX25519PublicKeyHex: bobBundle.x25519PublicKeyHex,
        signedPreKeyPublicKeyHex: bobBundle.signedPreKeyPublicKeyHex,
        signedPreKeySignatureHex: bobBundle.signedPreKeySignatureHex,
        oneTimePreKey: usedOpk,
      },
    })) as { ephemeralPublicKeyHex: string };
    await bob.handle('respondSession', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      ephemeralPublicKeyHex: initiated.ephemeralPublicKeyHex,
      initiatorIdentityX25519PublicKeyHex: aliceBundle.x25519PublicKeyHex,
      oneTimePreKeyIdHex: usedOpk.keyIdHex,
    });
    const bobAfter = (await bob.handle('loadIdentityPublic', {})) as { oneTimePreKeys: Array<{ keyIdHex: string }> };
    expect(bobAfter.oneTimePreKeys).toHaveLength(31);
    expect(bobAfter.oneTimePreKeys.map((k) => k.keyIdHex)).not.toContain(usedOpk.keyIdHex);

    // Safety number computed in-worker is symmetric with the pure helper's shape.
    const safety = (await alice.handle('safetyNumber', {
      peerEd25519PublicKeyHex: bobBundle.ed25519PublicKeyHex,
    })) as { digits: string; formatted: string };
    expect(safety.digits).toMatch(/^\d{60}$/);
    expect(safety.formatted.split(' ')).toHaveLength(12);

    await alice.close();
    await bob.close();
  });

  it('encryptMediaMessage/decryptMediaMessage round-trip + chunk tamper fails', async () => {
    const alice = await makeService(ALICE_KEY, new MemoryBackend(), new MemoryMediaBackend());
    const bob = await makeService(BOB_KEY, new MemoryBackend(), new MemoryMediaBackend());
    const aliceBundle = (await alice.handle('generateIdentity', {})) as {
      deviceIdHex: string; x25519PublicKeyHex: string; ed25519PublicKeyHex: string;
    };
    const bobBundle = (await bob.handle('generateIdentity', {})) as {
      deviceIdHex: string; ed25519PublicKeyHex: string; x25519PublicKeyHex: string;
      signedPreKeyPublicKeyHex: string; signedPreKeySignatureHex: string;
      oneTimePreKeys: Array<{ keyIdHex: string; publicKeyHex: string }>;
    };
    const initiated = (await alice.handle('initiateSession', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      peerBundle: {
        identityEd25519PublicKeyHex: bobBundle.ed25519PublicKeyHex,
        identityX25519PublicKeyHex: bobBundle.x25519PublicKeyHex,
        signedPreKeyPublicKeyHex: bobBundle.signedPreKeyPublicKeyHex,
        signedPreKeySignatureHex: bobBundle.signedPreKeySignatureHex,
        oneTimePreKey: bobBundle.oneTimePreKeys[0] ?? null,
      },
    })) as { ephemeralPublicKeyHex: string; usedOneTimePreKeyIdHex: string | null };
    await bob.handle('respondSession', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      ephemeralPublicKeyHex: initiated.ephemeralPublicKeyHex,
      initiatorIdentityX25519PublicKeyHex: aliceBundle.x25519PublicKeyHex,
      oneTimePreKeyIdHex: initiated.usedOneTimePreKeyIdHex,
    });

    const plaintext = utf8Encode('encrypted photo bytes '.repeat(5000)); // >64KiB → multi-chunk
    const meta = {
      kind: 'image', filename: 'photo.webp', contentType: 'image/webp',
      width: 1600, height: 1200, durationMs: 0, peaks: [] as number[],
    };
    const enc = (await alice.handle('encryptMediaMessage', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      dataHex: bytesToHex(plaintext),
      meta,
      thumbnailHex: bytesToHex(new Uint8Array([1, 2, 3, 4])),
    })) as { headerEnvelopeHex: string; chunksHex: string[] };
    expect(enc.chunksHex.length).toBeGreaterThan(1);

    const dec = (await bob.handle('decryptMediaMessage', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      headerEnvelopeHex: enc.headerEnvelopeHex,
      chunksHex: enc.chunksHex,
    })) as {
      plaintextHex: string; totalSize: number; thumbnailHex: string | null;
      meta: { kind: string; filename: string; width: number };
    };
    expect(hexToBytes(dec.plaintextHex)).toEqual(plaintext);
    expect(dec.totalSize).toBe(plaintext.length);
    expect(dec.meta).toMatchObject({ kind: 'image', filename: 'photo.webp', width: 1600 });
    expect(dec.thumbnailHex).toBe('01020304');
    // Per-file key never crosses the RPC boundary.
    expect(JSON.stringify(enc)).not.toContain('keyHex');

    // Tampered chunk ciphertext fails authentication on a fresh header
    // (ratchet headers are single-use, so re-encrypt for the tamper case).
    const enc2 = (await alice.handle('encryptMediaMessage', {
      peerDeviceIdHex: bobBundle.deviceIdHex,
      dataHex: bytesToHex(plaintext),
      meta,
    })) as { headerEnvelopeHex: string; chunksHex: string[] };
    const tampered = enc2.chunksHex.map((c) => c.slice());
    const first = tampered[0] as string;
    tampered[0] = `${first.slice(0, -2)}ff`;
    await expect(bob.handle('decryptMediaMessage', {
      peerDeviceIdHex: aliceBundle.deviceIdHex,
      headerEnvelopeHex: enc2.headerEnvelopeHex,
      chunksHex: tampered,
    })).rejects.toThrowError();

    await alice.close();
    await bob.close();
  });

  it('fileTransfer chunk sessions: hashData/init/encrypt/decrypt + tamper', async () => {
    const alice = await makeService(ALICE_KEY, new MemoryBackend(), new MemoryMediaBackend());
    await alice.handle('generateIdentity', {});
    const data = utf8Encode('p2p file chunk payload '.repeat(4000));
    const chunkSize = 64 * 1024;
    const chunks: Uint8Array[] = [];
    for (let off = 0; off < data.length; off += chunkSize) {
      chunks.push(data.subarray(off, Math.min(data.length, off + chunkSize)));
    }
    const { hashHex } = (await alice.handle('hashData', { dataHex: bytesToHex(data) })) as { hashHex: string };
    const init = (await alice.handle('fileTransferInit', {
      contentHashHex: hashHex,
      chunkCount: chunks.length,
    })) as { fileIdHex: string; keyHex: string };
    expect(init.fileIdHex).toHaveLength(32);
    expect(init.keyHex).toHaveLength(64);

    const encrypted: string[] = [];
    for (let i = 0; i < chunks.length; i++) {
      const out = (await alice.handle('encryptFileChunk', {
        fileIdHex: init.fileIdHex,
        index: i,
        dataHex: bytesToHex(chunks[i] as Uint8Array),
      })) as { chunkHex: string };
      encrypted.push(out.chunkHex);
    }
    // Receiver side (same service instance stands in for Bob's worker here).
    await alice.handle('fileTransferReceiveInit', {
      fileIdHex: init.fileIdHex,
      keyHex: init.keyHex,
      contentHashHex: hashHex,
      chunkCount: chunks.length,
    });
    for (let i = 0; i < chunks.length; i++) {
      const out = (await alice.handle('decryptFileChunk', {
        fileIdHex: init.fileIdHex,
        index: i,
        chunkHex: encrypted[i] as string,
      })) as { plaintextHex: string };
      expect(hexToBytes(out.plaintextHex)).toEqual(chunks[i]);
    }
    // Wrong index binds AD → authentication failure.
    await expect(alice.handle('decryptFileChunk', {
      fileIdHex: init.fileIdHex,
      index: 1,
      chunkHex: encrypted[0] as string,
    })).rejects.toThrowError('aead: decryption failed');
    await alice.handle('fileTransferEnd', { fileIdHex: init.fileIdHex });
    await expect(alice.handle('decryptFileChunk', {
      fileIdHex: init.fileIdHex,
      index: 0,
      chunkHex: encrypted[0] as string,
    })).rejects.toThrowError('unknown file transfer');
    await alice.close();
  });

  it('CRUD + media through handle()', async () => {
    const svc = await makeService(ALICE_KEY);
    await svc.handle('putContact', { peerUserId: 'u9', displayName: 'Nine' });
    expect(((await svc.handle('getContact', { peerUserId: 'u9' })) as { displayName: string }).displayName).toBe('Nine');

    await svc.handle('putMessage', {
      id: 'm1',
      conversationId: 'c1',
      senderDeviceIdHex: 'dev-a',
      createdAt: 7,
      status: 'queued',
      kind: 'text',
      payload: { text: 'via service' },
    });
    const page = (await svc.handle('getMessagesPage', { conversationId: 'c1' })) as Array<{ payload: { text: string } }>;
    expect(page[0]?.payload.text).toBe('via service');

    const media = (await svc.handle('mediaPut', { data: new Uint8Array([5, 4, 3, 2, 1]) })) as { hashHex: string };
    const fetched = (await svc.handle('mediaGet', { hashHex: media.hashHex })) as { data: Uint8Array };
    expect(Array.from(fetched.data)).toEqual([5, 4, 3, 2, 1]);

    await expect(svc.handle('noSuchMethod', {})).rejects.toThrowError('unknown method');
    await svc.close();
  });
});

describe('VaultHost unlock flows', () => {
  it('init with master key, then passphrase-locked reopen over shared stores', async () => {
    const backend = new MemoryBackend();
    const mediaBackend = new MemoryMediaBackend();
    const keyStore = new MemoryKeyVaultStore();

    const host1 = new VaultHost({ backend, mediaBackend, keyVaultStore: keyStore, lockManager: null });
    await expect(host1.handle('generateIdentity', {})).rejects.toThrowError('not initialized');
    const init1 = (await host1.handle('init', { create: true, passphrase: 'hunter2-correct' })) as { backendKind: string };
    expect(init1.backendKind).toBe('memory');
    const bundle1 = (await host1.handle('generateIdentity', {})) as { deviceIdHex: string };
    await host1.close();

    // Reopen: passwordless wrap unlocks without the passphrase (by
    // design); passphrase verification itself is covered in
    // keyVault.test.ts.
    const host2 = new VaultHost({ backend, mediaBackend, keyVaultStore: keyStore, lockManager: null });
    await host2.handle('init', { passphrase: 'hunter2-correct' });
    const bundle2 = (await host2.handle('loadIdentityPublic', {})) as { deviceIdHex: string };
    expect(bundle2.deviceIdHex).toBe(bundle1.deviceIdHex);
    await host2.close();
  });
});

// --- VaultClient over a loopback port pair (simulates the worker) ----------------

class LoopbackEnd implements VaultPort {
  peer: LoopbackEnd | null = null;
  private listeners = new Set<(event: { data: unknown }) => void>();

  postMessage(message: unknown, _transfer?: Transferable[]): void {
    const peer = this.peer;
    if (peer === null) {
      throw new Error('loopback not connected');
    }
    queueMicrotask(() => peer.deliver(message));
  }

  addEventListener(_type: 'message', listener: (event: { data: unknown }) => void): void {
    this.listeners.add(listener);
  }

  removeEventListener(_type: 'message', listener: (event: { data: unknown }) => void): void {
    this.listeners.delete(listener);
  }

  deliver(data: unknown): void {
    for (const listener of this.listeners) {
      listener({ data });
    }
  }
}

describe('VaultClient RPC over a simulated worker port', () => {
  it('init/identity/messages/media round-trip through the client', async () => {
    const host = new VaultHost({ backend: new MemoryBackend(), mediaBackend: new MemoryMediaBackend(), lockManager: null });
    const clientEnd = new LoopbackEnd();
    const workerEnd = new LoopbackEnd();
    clientEnd.peer = workerEnd;
    workerEnd.peer = clientEnd;
    // Worker-side glue mirrors vault.worker.ts.
    workerEnd.addEventListener('message', (event) => {
      const request = event.data as { id: number; method: string; params: unknown };
      void (async () => {
        try {
          const result = await host.handle(request.method, request.params ?? {});
          let transfer: Transferable[] = [];
          if (typeof result === 'object' && result !== null && 'data' in result) {
            const data = (result as { data: unknown }).data;
            if (data instanceof Uint8Array) {
              const copy = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
              (result as { data: unknown }).data = new Uint8Array(copy);
              transfer = [copy];
            }
          }
          // Responses go out through THIS end's postMessage (to the peer).
          workerEnd.postMessage({ id: request.id, ok: true, result }, transfer);
        } catch (error) {
          workerEnd.postMessage({
            id: request.id,
            ok: false,
            error: error instanceof Error ? error.message : 'failed',
          });
        }
      })();
    });

    const client = new VaultClient(clientEnd);
    const init = await client.init({ masterKeyHex: bytesToHex(ALICE_KEY) });
    expect(init.backendKind).toBe('memory');

    const bundle = await client.generateIdentity();
    expect(bundle.deviceIdHex).toHaveLength(32);
    expect(JSON.stringify(bundle)).not.toContain('privateKey');

    await client.putContact({ peerUserId: 'u1', displayName: 'RPC User' });
    expect((await client.getContact('u1'))?.displayName).toBe('RPC User');

    await client.putMessage({
      id: 'mm1',
      conversationId: 'c1',
      senderDeviceIdHex: 'dev-x',
      createdAt: 99,
      status: 'queued',
      kind: 'text',
      payload: { text: 'over rpc' },
    });
    const page = await client.getMessagesPage('c1');
    expect((page[0]?.payload as { text: string }).text).toBe('over rpc');

    const mediaData = new Uint8Array([10, 20, 30, 40]);
    const put = await client.mediaPut(mediaData, true);
    const got = await client.mediaGet(put.hashHex);
    expect(Array.from(got)).toEqual([10, 20, 30, 40]);

    client.close();
    await expect(client.listContacts()).rejects.toThrowError('closed');
    await host.close();
  });
});

// Bug 1 regressions: init({create:true}) must NEVER overwrite an
// existing wrapped master key after a transient unlock failure (that
// permanently orphaned the DB sealed under the old key), and resetVault
// must wipe key material + stored data so a fresh vault can be created.
describe('VaultHost unlock safety + reset (Bug 1)', () => {
  function makeHost(store: MemoryKeyVaultStore, backend: MemoryBackend, mediaBackend: MemoryMediaBackend): VaultHost {
    return new VaultHost({ keyVaultStore: store, backend, mediaBackend, lockManager: null });
  }

  it('does not regenerate the master key when passwordless unlock fails on an existing setup', async () => {
    const store = new MemoryKeyVaultStore();
    const backend = new MemoryBackend();
    const mediaBackend = new MemoryMediaBackend();
    const host1 = makeHost(store, backend, mediaBackend);
    await host1.init({ create: true });
    const originalMeta = await store.getMetadata('wrapped-passwordless');
    expect(originalMeta).not.toBeNull();
    await host1.close();

    // Corrupt the wrapped ciphertext (simulates any transient/decrypt
    // failure): unlockPasswordless now fails, but the setup EXISTS.
    const meta = JSON.parse(originalMeta as string) as { ivHex: string; ctHex: string };
    const corrupted = { ...meta, ctHex: (meta.ctHex[0] === '0' ? '1' : '0') + meta.ctHex.slice(1) };
    const corruptedRaw = JSON.stringify(corrupted);
    await store.setMetadata('wrapped-passwordless', corruptedRaw);

    const host2 = makeHost(store, backend, mediaBackend);
    await expect(host2.init({ create: true })).rejects.toThrowError(/unable to unlock/);
    // The stored wrap was NOT overwritten with a fresh master key.
    expect(await store.getMetadata('wrapped-passwordless')).toBe(corruptedRaw);
  });

  it('resetVault wipes key material and data; a fresh vault can then be created', async () => {
    const store = new MemoryKeyVaultStore();
    const backend = new MemoryBackend();
    const mediaBackend = new MemoryMediaBackend();
    const host = makeHost(store, backend, mediaBackend);
    await host.init({ create: true });
    await host.handle('putContact', { peerUserId: 'u-reset', displayName: 'Before Reset' });
    expect((await host.handle('getContact', { peerUserId: 'u-reset' })) as { displayName: string }).toMatchObject({
      displayName: 'Before Reset',
    });

    await host.resetVault();
    expect(await store.getMetadata('wrapped-passwordless')).toBeNull();
    expect(await store.getCryptoKey()).toBeNull();

    await host.init({ create: true });
    expect(await host.handle('getContact', { peerUserId: 'u-reset' })).toBeNull();
    expect(await store.getMetadata('wrapped-passwordless')).not.toBeNull();
    await host.close();
  });

  it('VaultClient.close terminates the underlying worker port (lock/handle release)', () => {
    let terminated = false;
    const port: VaultPort = {
      postMessage: () => undefined,
      addEventListener: () => undefined,
      terminate: () => {
        terminated = true;
      },
    };
    const client = new VaultClient(port);
    client.close();
    expect(terminated).toBe(true);
  });

  it('putCallLog/listCallLogs round-trip through the host RPC surface', async () => {
    const host = makeHost(new MemoryKeyVaultStore(), new MemoryBackend(), new MemoryMediaBackend());
    await host.init({ create: true });
    await host.handle('putCallLog', {
      id: 'call-rpc-1',
      conversationId: 'conv-peer',
      peerUserId: 'peer-1',
      mediaType: 'voice',
      direction: 'incoming',
      outcome: 'missed',
      durationSec: 0,
      createdAt: 123_456,
    });
    const logs = (await host.handle('listCallLogs', { limit: 10 })) as Array<{ id: string; outcome: string }>;
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatchObject({ id: 'call-rpc-1', outcome: 'missed' });
    await host.close();
  });
});
