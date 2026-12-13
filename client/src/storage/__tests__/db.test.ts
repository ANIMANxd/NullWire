import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes, utf8Encode } from '../../crypto/bytes';
import { generateIdentity } from '../../crypto/identity';
import { initSodium } from '../../crypto/sodium';
import { MemoryBackend } from '../backend';
import {
  VaultDatabase,
  VaultLockError,
  VaultUnlockError,
  isTransientBackendError,
  type LockManagerLike,
} from '../db';

const MASTER_KEY = hexToBytes('11'.repeat(32));
const WRONG_KEY = hexToBytes('22'.repeat(32));
const CANARY = 'TOP_SECRET_CANARY_99182';

beforeAll(async () => {
  await initSodium();
});

async function openDb(backend: MemoryBackend, masterKey = MASTER_KEY): Promise<VaultDatabase> {
  return VaultDatabase.open({ masterKey, backend, lockManager: null });
}

class FakeLockManager implements LockManagerLike {
  private held = false;

  request(
    name: string,
    options: { mode: 'exclusive'; ifAvailable?: boolean },
    callback: (lock: { name: string } | null) => Promise<unknown>,
  ): Promise<unknown> {
    return (async () => {
      if (this.held && options.ifAvailable === true) {
        return callback(null);
      }
      this.held = true;
      try {
        return await callback({ name });
      } finally {
        this.held = false;
      }
    })();
  }
}

describe('VaultDatabase CRUD', () => {
  it('contacts, conversations, peer devices and sync watermarks round-trip', async () => {
    const db = await openDb(new MemoryBackend());
    const contact = await db.upsertContact({
      peerUserId: 'user-bob',
      displayName: 'Bob Example',
      verified: true,
      safetyNumber: '12345 67890',
    });
    expect(contact.displayName).toBe('Bob Example');
    await expect(db.getContact('user-bob')).resolves.toMatchObject({ verified: true, safetyNumber: '12345 67890' });
    expect(await db.getContact('missing')).toBeNull();
    expect(await db.listContacts()).toHaveLength(1);

    const conv = await db.upsertConversation({
      id: 'conv-1',
      kind: 'dm',
      title: 'Bob Example',
      lastMessagePreview: 'see you at noon',
      unreadCount: 2,
      lastMessageAt: 1000,
    });
    expect(conv.title).toBe('Bob Example');
    const conv2 = await db.upsertConversation({ id: 'conv-1', kind: 'dm', unreadCount: 0 });
    expect(conv2.title).toBe('Bob Example'); // untouched fields retained
    expect(conv2.unreadCount).toBe(0);
    expect((await db.getConversation('conv-1'))?.lastMessagePreview).toBe('see you at noon');

    const peer = await db.upsertPeerDevice({ deviceId: 'dev-bob', ed25519PubKeyHex: 'cd'.repeat(32) });
    expect(peer.ed25519PubKeyHex).toBe('cd'.repeat(32));
    expect((await db.getPeerDevice('dev-bob'))?.sessionStateEnc).toBeNull();

    await db.setSyncWatermark('drive:logs', 'chunk-00042');
    expect(await db.getSyncWatermark('drive:logs')).toBe('chunk-00042');
    await db.close();
  });

  it('identity save/load round-trips all key material', async () => {
    const db = await openDb(new MemoryBackend());
    const identity = await generateIdentity();
    await db.saveIdentity(identity);
    const loaded = await db.loadIdentity();
    expect(loaded).not.toBeNull();
    expect(bytesToHex(loaded?.deviceId as Uint8Array)).toBe(bytesToHex(identity.deviceId));
    expect(bytesToHex(loaded?.ed25519.privateKey as Uint8Array)).toBe(bytesToHex(identity.ed25519.privateKey));
    expect(bytesToHex(loaded?.x25519.privateKey as Uint8Array)).toBe(bytesToHex(identity.x25519.privateKey));
    expect(bytesToHex(loaded?.signedPreKey.signature as Uint8Array)).toBe(bytesToHex(identity.signedPreKey.signature));
    expect(loaded?.oneTimePreKeys).toHaveLength(identity.oneTimePreKeys.length);
    expect(bytesToHex(loaded?.oneTimePreKeys[1]?.privateKey as Uint8Array)).toBe(
      bytesToHex(identity.oneTimePreKeys[1]?.privateKey as Uint8Array),
    );
    await db.close();
  });

  it('migrations are applied once and idempotent across reopens', async () => {
    const backend = new MemoryBackend();
    const db1 = await openDb(backend);
    expect(await db1.appliedMigrations()).toEqual([1, 2]);
    await db1.close();
    const db2 = await openDb(backend);
    expect(await db2.appliedMigrations()).toEqual([1, 2]);
    await db2.close();
  });
});

describe('messages: pagination and status', () => {
  it('cursor pagination returns newest 30 then the remainder, newest-first', async () => {
    const db = await openDb(new MemoryBackend());
    for (let i = 0; i < 35; i++) {
      await db.putMessage({
        id: `msg-${String(i).padStart(3, '0')}`,
        conversationId: 'conv-page',
        senderDeviceId: 'dev-alice',
        createdAt: 1_700_000_000_000 + i * 1000,
        status: 'sent',
        kind: 'text',
        payload: { text: `message ${i}` },
      });
    }
    // Interloper in another conversation must not leak into the page.
    await db.putMessage({
      id: 'msg-other',
      conversationId: 'conv-other',
      senderDeviceId: 'dev-alice',
      createdAt: 1_700_000_999_000,
      status: 'sent',
      kind: 'text',
      payload: { text: 'elsewhere' },
    });

    const page1 = await db.getMessagesPage('conv-page');
    expect(page1).toHaveLength(30);
    expect(page1[0]?.id).toBe('msg-034');
    expect(page1[29]?.id).toBe('msg-005');
    expect((page1[0]?.payload as { text: string }).text).toBe('message 34');

    const page2 = await db.getMessagesPage('conv-page', page1[29]?.createdAt as number);
    expect(page2.map((m) => m.id)).toEqual(['msg-004', 'msg-003', 'msg-002', 'msg-001', 'msg-000']);

    const limited = await db.getMessagesPage('conv-page', null, 2);
    expect(limited.map((m) => m.id)).toEqual(['msg-034', 'msg-033']);

    expect(await db.updateMessageStatus('msg-010', 'delivered')).toBe(true);
    expect((await db.getMessage('msg-010'))?.status).toBe('delivered');
    expect(await db.deleteMessage('msg-010')).toBe(true);
    expect(await db.getMessage('msg-010')).toBeNull();
    await db.close();
  });
});

describe('outbox retry lifecycle', () => {
  it('enqueues FIFO, lists decrypted frames, tracks attempts, removes', async () => {
    const db = await openDb(new MemoryBackend());
    await db.enqueueOutbox({ id: 'out-1', conversationId: 'c1', frame: utf8Encode('frame-one') });
    await db.enqueueOutbox({ id: 'out-2', conversationId: 'c1', frame: utf8Encode('frame-two') });

    let rows = await db.listOutbox();
    expect(rows.map((r) => r.id)).toEqual(['out-1', 'out-2']);
    expect(new TextDecoder().decode(rows[0]?.frame)).toBe('frame-one');

    expect(await db.incrementOutboxAttempt('out-1', 123456)).toBe(true);
    rows = await db.listOutbox();
    expect(rows[0]?.attempts).toBe(1);
    expect(rows[0]?.nextAttemptAt).toBe(123456);

    expect(await db.removeOutbox('out-1')).toBe(true);
    expect(await db.removeOutbox('out-1')).toBe(false);
    expect((await db.listOutbox()).map((r) => r.id)).toEqual(['out-2']);
    await db.close();
  });
});

describe('plaintext leak audit', () => {
  it('canary strings appear zero times in raw persisted storage but decrypt via API', async () => {
    const db = await openDb(new MemoryBackend());
    await db.upsertContact({ peerUserId: 'user-canary', displayName: CANARY, safetyNumber: '11111' });
    await db.upsertConversation({
      id: 'conv-canary',
      kind: 'dm',
      title: CANARY,
      lastMessagePreview: `preview ${CANARY}`,
    });
    await db.putMessage({
      id: 'msg-canary',
      conversationId: 'conv-canary',
      senderDeviceId: 'dev-alice',
      createdAt: 1700000000000,
      status: 'queued',
      kind: 'media',
      payload: { text: CANARY, fileName: CANARY },
    });
    await db.enqueueOutbox({ id: 'out-canary', frame: utf8Encode(`frame:${CANARY}`) });
    await db.upsertPeerDevice({
      deviceId: 'dev-canary',
      sessionStateEnc: utf8Encode(`session:${CANARY}`),
    });
    const identity = await generateIdentity();
    await db.saveIdentity(identity);

    const dump = await db.rawDump();
    const occurrences = dump.split(CANARY).length - 1;
    expect(occurrences).toBe(0);
    // Also ensure the canary's hex encoding doesn't appear (sealed bytes
    // are hex text in the sqlite/memory representations).
    const canaryHex = bytesToHex(utf8Encode(CANARY));
    expect(dump.split(canaryHex).length - 1).toBe(0);

    // The API still returns the canary values (encryption, not omission).
    expect((await db.getContact('user-canary'))?.displayName).toBe(CANARY);
    expect((await db.getConversation('conv-canary'))?.title).toBe(CANARY);
    const message = await db.getMessage('msg-canary');
    expect((message?.payload as { text: string }).text).toBe(CANARY);
    const outbox = await db.listOutbox();
    expect(new TextDecoder().decode(outbox[0]?.frame)).toBe(`frame:${CANARY}`);
    const peer = await db.getPeerDevice('dev-canary');
    expect(new TextDecoder().decode(peer?.sessionStateEnc as Uint8Array)).toBe(`session:${CANARY}`);
    await db.close();
  });
});

describe('restart persistence', () => {
  it('reopen with same key decrypts everything; wrong key fails cleanly', async () => {
    const backend = new MemoryBackend();
    const db1 = await openDb(backend);
    await db1.upsertContact({ peerUserId: 'u1', displayName: 'Persisted Name' });
    await db1.putMessage({
      id: 'm1',
      conversationId: 'c1',
      senderDeviceId: 'dev-a',
      createdAt: 42,
      status: 'sent',
      kind: 'text',
      payload: { text: 'survive restart' },
    });
    await db1.close();

    const db2 = await openDb(backend);
    expect((await db2.getContact('u1'))?.displayName).toBe('Persisted Name');
    const message = await db2.getMessage('m1');
    expect((message?.payload as { text: string }).text).toBe('survive restart');
    await db2.close();

    await expect(openDb(backend, WRONG_KEY)).rejects.toThrowError(VaultUnlockError);
  });
});

describe('single-tab lock coordination', () => {
  // Regression (Prompt R audit): if the lock backend rejects request()
  // before invoking the callback, open() must reject with that error
  // instead of hanging forever on a never-settling promise.
  it('propagates lock-backend rejection instead of hanging', async () => {
    const exploding: LockManagerLike = {
      request: async () => {
        throw new Error('lock backend unavailable');
      },
    };
    await expect(
      VaultDatabase.open({ masterKey: MASTER_KEY, backend: new MemoryBackend(), lockManager: exploding }),
    ).rejects.toThrowError('lock backend unavailable');
  });

  it('second concurrent open fails cleanly; succeeds after first closes', async () => {
    const backend = new MemoryBackend();
    const locks = new FakeLockManager();
    const db1 = await VaultDatabase.open({ masterKey: MASTER_KEY, backend, lockManager: locks });
    await expect(
      VaultDatabase.open({ masterKey: MASTER_KEY, backend, lockManager: locks, retryDelayMs: 10 }),
    ).rejects.toThrowError(VaultLockError);
    await db1.close();
    // Give the fake lock's finally block a tick to release.
    await new Promise((resolve) => setTimeout(resolve, 10));
    const db2 = await VaultDatabase.open({ masterKey: MASTER_KEY, backend, lockManager: locks });
    await db2.close();
  });

  it('transient lock contention (previous page still dying) retries and then opens', async () => {
    const backend = new MemoryBackend();
    const inner = new FakeLockManager();
    let calls = 0;
    const flaky: LockManagerLike = {
      request(name, options, callback) {
        calls += 1;
        if (calls <= 2) {
          // Simulate the previous instance still holding the lock briefly.
          return callback(null);
        }
        return inner.request(name, options, callback);
      },
    };
    const db = await VaultDatabase.open({ masterKey: MASTER_KEY, backend, lockManager: flaky });
    expect(calls).toBeGreaterThan(2);
    await db.close();
  });

  // Bug 1 regressions: a failed open attempt must CLOSE its backend so
  // OPFS sync access handles are not leaked into the next attempt (the
  // leak poisoned retries and flipped the app to an empty IDB vault).
  it('closes the backend between lock-contention retries', async () => {
    class CountingBackend extends MemoryBackend {
      closeCalls = 0;
      override async close(): Promise<void> {
        this.closeCalls += 1;
        await super.close();
      }
    }
    const backend = new CountingBackend();
    const inner = new FakeLockManager();
    let calls = 0;
    const flaky: LockManagerLike = {
      request(name, options, callback) {
        calls += 1;
        if (calls <= 1) return callback(null);
        return inner.request(name, options, callback);
      },
    };
    const db = await VaultDatabase.open({ masterKey: MASTER_KEY, backend, lockManager: flaky, retryDelayMs: 1 });
    expect(calls).toBeGreaterThan(1);
    expect(backend.closeCalls).toBeGreaterThanOrEqual(1);
    await db.close();
  });

  // Bug 1 regressions: transient OPFS-busy init failures (previous
  // worker still holding sync access handles during reload) retry
  // instead of failing the unlock.
  it('retries transient NoModificationAllowedError backend init failures', async () => {
    class FlakyBackend extends MemoryBackend {
      initCalls = 0;
      override async init(tables: readonly string[]): Promise<void> {
        this.initCalls += 1;
        if (this.initCalls <= 2) {
          throw new DOMException('The operation is not allowed for objects of this type', 'NoModificationAllowedError');
        }
        await super.init(tables);
      }
    }
    const backend = new FlakyBackend();
    const db = await VaultDatabase.open({ masterKey: MASTER_KEY, backend, lockManager: null, retryDelayMs: 1 });
    expect(backend.initCalls).toBeGreaterThanOrEqual(3);
    await db.upsertContact({ peerUserId: 'u1', displayName: 'After Retry' });
    await db.close();

    const reopened = await openDb(backend);
    expect((await reopened.getContact('u1'))?.displayName).toBe('After Retry');
    await reopened.close();
  });

  it('isTransientBackendError covers OPFS-busy shapes but not permanent errors', () => {
    expect(isTransientBackendError(new Error('unable to open database file'))).toBe(true);
    expect(isTransientBackendError(new Error('SQLITE_CANTOPEN: cannot open file'))).toBe(true);
    expect(isTransientBackendError(new DOMException('nope', 'NoModificationAllowedError'))).toBe(true);
    expect(isTransientBackendError(new Error('database is locked'))).toBe(true);
    expect(isTransientBackendError(new Error('invalid prekey signature'))).toBe(false);
    expect(isTransientBackendError(new Error('vault: unable to unlock with the provided master key'))).toBe(false);
  });

  it('does not retry permanent unlock failures (wrong master key)', async () => {
    const backend = new MemoryBackend();
    const db = await openDb(backend);
    await db.close();
    await expect(
      VaultDatabase.open({ masterKey: WRONG_KEY, backend, lockManager: null, retryDelayMs: 1 }),
    ).rejects.toThrowError(VaultUnlockError);
  });
});

describe('call logs (Bug 4)', () => {
  it('round-trips encrypted call logs across reopen; migration v2 is idempotent', async () => {
    const backend = new MemoryBackend();
    const db = await openDb(backend);
    await db.putCallLog({
      id: 'call-1',
      conversationId: 'peer-conv',
      peerUserId: 'peer-user-canary',
      mediaType: 'video',
      direction: 'outgoing',
      outcome: 'completed',
      durationSec: 102,
      createdAt: 1_700_000_000_000,
    });
    await db.putCallLog({
      id: 'call-2',
      conversationId: 'peer-conv',
      peerUserId: 'peer-user-canary',
      mediaType: 'voice',
      direction: 'incoming',
      outcome: 'missed',
      durationSec: 0,
      createdAt: 1_700_000_100_000,
    });
    const dump = await backend.rawDump();
    expect(dump).not.toContain('peer-user-canary');
    expect(dump).not.toContain('completed');
    expect(dump).toContain('call-logs'); // migration v2 row (name is non-sensitive)
    await db.close();

    const reopened = await openDb(backend);
    const logs = await reopened.listCallLogs();
    expect(logs.map((l) => l.id)).toEqual(['call-2', 'call-1']); // newest first
    expect(logs[1]).toMatchObject({
      peerUserId: 'peer-user-canary',
      mediaType: 'video',
      direction: 'outgoing',
      outcome: 'completed',
      durationSec: 102,
    });
    // Reopen again: applying migrations a second time is a no-op.
    await reopened.close();
    const third = await openDb(backend);
    expect(await third.listCallLogs()).toHaveLength(2);
    await third.close();
  });
});
