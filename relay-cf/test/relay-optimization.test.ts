import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { bytesToHex } from '../src/auth';
import type { RelayEnv } from '../src/env';
import {
  FrameType,
  decodeAuthChallengePayload,
  decodeFrame,
  decodeMsgAckPayload,
  decodeMsgDeliverPayload,
  decodePreKeyBundlePayload,
  encodeAuthResponsePayload,
  encodeFrame,
  encodeMsgAckPayload,
  encodeMsgSendPayload,
  encodePreKeyFetchPayload,
  encodePreKeyUploadPayload,
  encodePushRegisterPayload,
  type Frame,
  type PreKeyPayload,
} from '../src/protocol';
import { NullWireRelay } from '../src/relay';
import { FakeCtx, FakeWebSocket } from './fakes';

const ZERO16 = new Uint8Array(16);

function randomId(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(16));
}

interface Identity {
  deviceId: Uint8Array;
  deviceIdHex: string;
  pubKeyHex: string;
  keyPair: CryptoKeyPair;
}

async function makeIdentity(deviceId?: Uint8Array): Promise<Identity> {
  const keyPair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', keyPair.publicKey));
  const id = deviceId ?? randomId();
  return { deviceId: id, deviceIdHex: bytesToHex(id), pubKeyHex: bytesToHex(pub), keyPair };
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

async function authDevice(
  relay: NullWireRelay,
  identity: Identity,
  opts: { inviteToken?: Uint8Array } = {},
): Promise<FakeWebSocket> {
  const { server } = relay.handleUpgradeNow();
  const ws = server as unknown as FakeWebSocket;
  const challenge = decodeFrame(ws.sent[0] as Uint8Array);
  expect(challenge.type).toBe(FrameType.AuthChallenge);
  const nonce = decodeAuthChallengePayload(challenge.payload).nonce;
  const signature = new Uint8Array(
    await crypto.subtle.sign('Ed25519', identity.keyPair.privateKey, concatBytes(nonce, identity.deviceId) as BufferSource),
  );
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', identity.keyPair.publicKey));
  const frame: Frame = {
    version: 1,
    type: FrameType.AuthResponse,
    msgId: randomId(),
    targetDeviceId: ZERO16.slice(),
    timestampMs: 1n,
    payload: encodeAuthResponsePayload({
      deviceId: identity.deviceId,
      ed25519PubKey: pub,
      signature,
      inviteToken: opts.inviteToken ?? null,
    }),
  };
  await relay.webSocketMessage(ws as unknown as WebSocket, encodeFrame(frame));
  return ws;
}

function decodedFrames(ws: FakeWebSocket): Frame[] {
  return ws.sent.map((b) => decodeFrame(b));
}

async function sendFrame(relay: NullWireRelay, ws: FakeWebSocket, frame: Frame): Promise<void> {
  await relay.webSocketMessage(ws as unknown as WebSocket, encodeFrame(frame));
}

function msgSendFrame(target: Uint8Array, msgId: Uint8Array, envelope: Uint8Array): Frame {
  return {
    version: 1,
    type: FrameType.MsgSend,
    msgId,
    targetDeviceId: target.slice(),
    timestampMs: 1n,
    payload: encodeMsgSendPayload({ senderDeviceId: ZERO16.slice(), envelope }),
  };
}

function msgAckFrame(ackedMsgId: Uint8Array, status: 0 | 1 = 0): Frame {
  return {
    version: 1,
    type: FrameType.MsgAck,
    msgId: randomId(),
    targetDeviceId: ZERO16.slice(),
    timestampMs: 1n,
    payload: encodeMsgAckPayload({ ackedMsgId, status }),
  };
}

function usageRow(ctx: FakeCtx, device = ''): { n: number; bytes: number } | undefined {
  const row = ctx.storage.sql.exec('SELECT n, bytes FROM mailbox_usage WHERE device = ?', device).toArray()[0];
  return row === undefined ? undefined : { n: Number(row.n), bytes: Number(row.bytes) };
}

function expectUsageMatchesMailbox(ctx: FakeCtx): void {
  const actual = ctx.storage.sql
    .exec('SELECT COUNT(*) AS n, COALESCE(SUM(byte_len),0) AS bytes FROM mailbox')
    .toArray()[0] as { n: number; bytes: number };
  expect(usageRow(ctx)).toEqual({ n: Number(actual.n), bytes: Number(actual.bytes) });
  const actualDevices = ctx.storage.sql
    .exec('SELECT device_id_hex AS device, COUNT(*) AS n, COALESCE(SUM(byte_len),0) AS bytes FROM mailbox GROUP BY device_id_hex ORDER BY device_id_hex')
    .toArray()
    .map((r) => ({ device: String(r.device), n: Number(r.n), bytes: Number(r.bytes) }));
  const trackedDevices = ctx.storage.sql
    .exec("SELECT device, n, bytes FROM mailbox_usage WHERE device <> '' ORDER BY device")
    .toArray()
    .map((r) => ({ device: String(r.device), n: Number(r.n), bytes: Number(r.bytes) }));
  expect(trackedDevices).toEqual(actualDevices);
}

function mailboxCount(ctx: FakeCtx, deviceIdHex?: string): number {
  const rows = deviceIdHex !== undefined
    ? ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM mailbox WHERE device_id_hex = ?', deviceIdHex).toArray()
    : ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM mailbox').toArray();
  return Number((rows[0] as { n: number }).n);
}

function routeCountCache(relay: NullWireRelay): number | undefined {
  return (relay as unknown as { routeCount?: number }).routeCount;
}

async function makePreKeyBase(): Promise<Omit<PreKeyPayload, 'oneTimePreKeys'>> {
  const spkPair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
  const spkPub = new Uint8Array(await crypto.subtle.exportKey('raw', spkPair.publicKey));
  const identityPair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
  const identityPub = new Uint8Array(await crypto.subtle.exportKey('raw', identityPair.publicKey));
  const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', identityPair.privateKey, spkPub as BufferSource));
  return {
    identityEd25519PubKey: identityPub,
    identityX25519PubKey: new Uint8Array(32).fill(3),
    signedPreKeyPubKey: spkPub,
    signedPreKeySignature: signature,
  };
}

function preKeyEntry(n: number): PreKeyPayload['oneTimePreKeys'][number] {
  return { keyId: new Uint8Array(16).fill(n), pubKey: new Uint8Array(32).fill(n + 10) };
}

async function sendPreKeyUpload(relay: NullWireRelay, ws: FakeWebSocket, payload: PreKeyPayload): Promise<void> {
  await sendFrame(relay, ws, {
    version: 1,
    type: FrameType.PreKeyUpload,
    msgId: randomId(),
    targetDeviceId: ZERO16.slice(),
    timestampMs: 1n,
    payload: encodePreKeyUploadPayload(payload),
  });
}

async function fetchBundle(relay: NullWireRelay, ws: FakeWebSocket, target: Uint8Array): Promise<Frame | undefined> {
  ws.clearSent();
  await sendFrame(relay, ws, {
    version: 1,
    type: FrameType.PreKeyFetch,
    msgId: randomId(),
    targetDeviceId: target.slice(),
    timestampMs: 1n,
    payload: encodePreKeyFetchPayload(),
  });
  return decodedFrames(ws).find((f) => f.type === FrameType.PreKeyBundle);
}

async function pushKeyPair(): Promise<Uint8Array> {
  const ecdh = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  return new Uint8Array(await crypto.subtle.exportKey('raw', ecdh.publicKey));
}

async function sendPushRegister(
  relay: NullWireRelay,
  ws: FakeWebSocket,
  endpoint: string,
  p256dh: Uint8Array,
  auth: Uint8Array,
): Promise<void> {
  await sendFrame(relay, ws, {
    version: 1,
    type: FrameType.PushRegister,
    msgId: randomId(),
    targetDeviceId: ZERO16.slice(),
    timestampMs: 1n,
    payload: encodePushRegisterPayload({ endpoint, p256dh, auth }),
  });
}

beforeEach(() => {
  vi.unstubAllGlobals();
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe('NullWireRelay storage optimizations', () => {
  it('migrates a populated legacy mailbox once and keeps rows across repeated cold initialization', () => {
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: '' } as RelayEnv;
    const now = Date.now();
    ctx.storage.sql.exec(
      'CREATE TABLE mailbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, device_id_hex TEXT NOT NULL, msg_id_hex TEXT NOT NULL, frame_blob BLOB NOT NULL, byte_len INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)',
    );
    ctx.storage.sql.exec('CREATE INDEX idx_mailbox_device_seq ON mailbox (device_id_hex, seq)');
    const insertLegacy = (device: string, msg: string, size: number): void => {
      ctx.storage.sql.exec(
        'INSERT INTO mailbox (device_id_hex, msg_id_hex, frame_blob, byte_len, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
        device,
        msg,
        new Uint8Array(size).fill(1),
        size,
        now,
        now + 60_000,
      );
    };
    insertLegacy('a', 'x', 100);
    insertLegacy('a', 'y', 50);
    insertLegacy('b', 'z', 70);

    const relay1 = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    expect(relay1).toBeDefined();
    expect(mailboxCount(ctx)).toBe(3);
    expect(usageRow(ctx)).toEqual({ n: 3, bytes: 220 });
    expect(usageRow(ctx, 'a')).toEqual({ n: 2, bytes: 150 });
    expect(usageRow(ctx, 'b')).toEqual({ n: 1, bytes: 70 });
    expectUsageMatchesMailbox(ctx);
    expect(
      ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE type='index' AND name IN ('idx_mailbox_expires','idx_mailbox_ack') ORDER BY name").toArray(),
    ).toEqual([{ name: 'idx_mailbox_ack' }, { name: 'idx_mailbox_expires' }]);
    expect(
      ctx.storage.sql.exec("SELECT name FROM sqlite_master WHERE type='trigger' ORDER BY name").toArray(),
    ).toEqual([{ name: 'mailbox_added' }, { name: 'mailbox_removed' }]);

    insertLegacy('a', 'w', 10);
    expectUsageMatchesMailbox(ctx);
    expect(usageRow(ctx)).toEqual({ n: 4, bytes: 230 });

    const relay2 = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    expect(relay2).toBeDefined();
    expect(mailboxCount(ctx)).toBe(4);
    expect(usageRow(ctx)).toEqual({ n: 4, bytes: 230 });
    expect(usageRow(ctx, 'a')).toEqual({ n: 3, bytes: 160 });
    expectUsageMatchesMailbox(ctx);
  });

  it('online delivery uses bounded ACK bookkeeping and no mailbox accounting', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, alice);
    const wsB = await authDevice(relay, bob);
    wsA.clearSent();
    wsB.clearSent();

    ctx.storage.sql.queries.length = 0;
    const msgId = randomId();
    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, msgId, new TextEncoder().encode('online-cipher')));

    const delivered = decodedFrames(wsB).find((f) => f.type === FrameType.MsgDeliver);
    expect(delivered).toBeDefined();
    expect(new TextDecoder().decode(decodeMsgDeliverPayload((delivered as Frame).payload).envelope)).toBe('online-cipher');
    expect(mailboxCount(ctx)).toBe(0);
    expectUsageMatchesMailbox(ctx);
    expect(usageRow(ctx)).toEqual({ n: 0, bytes: 0 });
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 1 });

    const sendLog = ctx.storage.sql.queries.join('\n');
    expect(sendLog).toContain('SELECT 1 FROM ack_routes WHERE msg_id_hex=?');
    expect(sendLog).not.toMatch(/ack_routes[^\n]*NOT IN/i);
    expect(sendLog).not.toContain('NOT IN (SELECT rowid FROM ack_routes');

    await sendFrame(relay, wsB, msgAckFrame(msgId));
    const ack = decodedFrames(wsA).find((f) => f.type === FrameType.MsgAck);
    expect(ack).toBeDefined();
    expect(bytesToHex(decodeMsgAckPayload((ack as Frame).payload).ackedMsgId)).toBe(bytesToHex(msgId));
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 0 });
  });

  it('queues offline frames, flushes on reconnect until ACK, and keeps usage exact', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const carol = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex},${carol.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, alice);
    wsA.clearSent();

    const msgB = randomId();
    const msgC1 = randomId();
    const msgC2 = randomId();
    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, msgB, new TextEncoder().encode('for-bob')));
    await sendFrame(relay, wsA, msgSendFrame(carol.deviceId, msgC1, new TextEncoder().encode('for-carol-1')));
    await sendFrame(relay, wsA, msgSendFrame(carol.deviceId, msgC2, new TextEncoder().encode('for-carol-2')));
    expect(mailboxCount(ctx)).toBe(3);
    expect(usageRow(ctx, bob.deviceIdHex)).toEqual({
      n: 1,
      bytes: ctx.storage.sql.exec('SELECT byte_len FROM mailbox WHERE device_id_hex=?', bob.deviceIdHex).toArray().map((r) => Number(r.byte_len)).reduce((a, b) => a + b, 0),
    });
    expect(usageRow(ctx, carol.deviceIdHex)?.n).toBe(2);
    expectUsageMatchesMailbox(ctx);
    expect(ctx.storage.alarmAt).not.toBeNull();

    const wsB = await authDevice(relay, bob);
    const bobDelivers = decodedFrames(wsB).filter((f) => f.type === FrameType.MsgDeliver);
    expect(bobDelivers).toHaveLength(1);
    expect(bytesToHex((bobDelivers[0] as Frame).msgId)).toBe(bytesToHex(msgB));
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBe(1); // survives until ACK

    await sendFrame(relay, wsB, msgAckFrame(msgB));
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBe(0);
    expect(mailboxCount(ctx, carol.deviceIdHex)).toBe(2);
    expect(usageRow(ctx, bob.deviceIdHex)).toBeUndefined();
    expectUsageMatchesMailbox(ctx);
    expect(decodedFrames(wsA).some((f) => f.type === FrameType.MsgAck && bytesToHex(decodeMsgAckPayload(f.payload).ackedMsgId) === bytesToHex(msgB))).toBe(true);

    const wsC = await authDevice(relay, carol);
    const carolDelivers = decodedFrames(wsC).filter((f) => f.type === FrameType.MsgDeliver);
    expect(carolDelivers.map((f) => bytesToHex(f.msgId))).toEqual([bytesToHex(msgC1), bytesToHex(msgC2)]);
    expect(mailboxCount(ctx, carol.deviceIdHex)).toBe(2);

    await sendFrame(relay, wsC, msgAckFrame(msgC1));
    expect(mailboxCount(ctx, carol.deviceIdHex)).toBe(1);
    expectUsageMatchesMailbox(ctx);
    await sendFrame(relay, wsC, msgAckFrame(msgC2));
    expect(mailboxCount(ctx, carol.deviceIdHex)).toBe(0);
    expect(usageRow(ctx)).toEqual({ n: 0, bytes: 0 });
    expectUsageMatchesMailbox(ctx);
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 0 });

    const acks = decodedFrames(wsA).filter((f) => f.type === FrameType.MsgAck).map((f) => bytesToHex(decodeMsgAckPayload(f.payload).ackedMsgId));
    expect(new Set(acks)).toEqual(new Set([bytesToHex(msgB), bytesToHex(msgC1), bytesToHex(msgC2)]));

    wsC.clearSent();
    const wsC2 = await authDevice(relay, carol);
    expect(wsC2).toBeDefined();
    expect(decodedFrames(wsC2).some((f) => f.type === FrameType.MsgDeliver)).toBe(false);
  });

  it('fans out group messages to offline devices and ACKs delete only the matching copy', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const carol = await makeIdentity();
    const dave = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex},${carol.pubKeyHex},${dave.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, alice);
    wsA.clearSent();

    const envelope = new TextEncoder().encode('same-group-ciphertext');
    const ids = [randomId(), randomId(), randomId()];
    const targets = [bob, carol, dave];
    for (let i = 0; i < targets.length; i++) {
      await sendFrame(relay, wsA, msgSendFrame(targets[i].deviceId, ids[i], envelope));
    }
    expect(mailboxCount(ctx)).toBe(3);
    expectUsageMatchesMailbox(ctx);
    const allBytes = ctx.storage.sql.exec('SELECT byte_len FROM mailbox').toArray().map((r) => Number(r.byte_len));
    expect(allBytes[0]).toBe(allBytes[1]);
    expect(allBytes[1]).toBe(allBytes[2]);
    expect(usageRow(ctx)).toEqual({ n: 3, bytes: allBytes[0] * 3 });

    const wsB = await authDevice(relay, bob);
    const wsC = await authDevice(relay, carol);
    expect(decodedFrames(wsB).filter((f) => f.type === FrameType.MsgDeliver).map((f) => bytesToHex(f.msgId))).toEqual([bytesToHex(ids[0])]);
    expect(decodedFrames(wsC).filter((f) => f.type === FrameType.MsgDeliver).map((f) => bytesToHex(f.msgId))).toEqual([bytesToHex(ids[1])]);
    expect(mailboxCount(ctx, dave.deviceIdHex)).toBe(1);

    await sendFrame(relay, wsB, msgAckFrame(ids[0]));
    await sendFrame(relay, wsC, msgAckFrame(ids[1]));
    expect(mailboxCount(ctx)).toBe(1);
    expect(mailboxCount(ctx, dave.deviceIdHex)).toBe(1);
    expect(usageRow(ctx)).toEqual({ n: 1, bytes: allBytes[0] });
    expectUsageMatchesMailbox(ctx);
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 1 });

    const wsD = await authDevice(relay, dave);
    expect(decodedFrames(wsD).filter((f) => f.type === FrameType.MsgDeliver).map((f) => bytesToHex(f.msgId))).toEqual([bytesToHex(ids[2])]);
    await sendFrame(relay, wsD, msgAckFrame(ids[2]));
    expect(mailboxCount(ctx)).toBe(0);
    expect(usageRow(ctx)).toEqual({ n: 0, bytes: 0 });
    expectUsageMatchesMailbox(ctx);
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 0 });
  });

  it('does not flush expired mailbox rows on reconnect and accounts for cleanup', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const carol = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex},${carol.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, alice);

    const expiredId = randomId();
    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, expiredId, new TextEncoder().encode('expired')));
    ctx.storage.sql.exec('UPDATE mailbox SET expires_at = ? WHERE device_id_hex = ?', Date.now() - 1000, bob.deviceIdHex);

    const wsB = await authDevice(relay, bob);
    expect(decodedFrames(wsB).some((f) => f.type === FrameType.MsgDeliver)).toBe(false);
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBe(1); // not deleted by flush
    expectUsageMatchesMailbox(ctx);

    await sendFrame(relay, wsA, msgSendFrame(carol.deviceId, randomId(), new TextEncoder().encode('fresh')));
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBe(0);
    expect(mailboxCount(ctx, carol.deviceIdHex)).toBe(1);
    expect(usageRow(ctx)).toEqual({ n: 1, bytes: Number(ctx.storage.sql.exec('SELECT byte_len FROM mailbox').toArray()[0].byte_len) });
    expectUsageMatchesMailbox(ctx);

    ctx.storage.sql.exec('UPDATE mailbox SET expires_at = ?', Date.now() - 1000);
    await relay.alarm();
    expect(mailboxCount(ctx)).toBe(0);
    expect(usageRow(ctx)).toEqual({ n: 0, bytes: 0 });
    expectUsageMatchesMailbox(ctx);
  });

  it('skips identical prekey uploads, applies changes and never restores consumed one-time prekeys', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, alice);
    const wsB = await authDevice(relay, bob);

    const base = await makePreKeyBase();
    const opk1 = preKeyEntry(1);
    const opk2 = preKeyEntry(2);
    const opk3 = preKeyEntry(3);
    const initial: PreKeyPayload = { ...base, oneTimePreKeys: [opk1, opk2] };
    await sendPreKeyUpload(relay, wsA, initial);
    const row = () => ctx.storage.sql.exec('SELECT bundle_blob, updated_at FROM prekeys WHERE device_id_hex = ?', alice.deviceIdHex).toArray()[0] as { bundle_blob: string; updated_at: number };
    expect(Number(row().updated_at)).toBeGreaterThan(0);
    ctx.storage.sql.exec('UPDATE prekeys SET updated_at = 111 WHERE device_id_hex = ?', alice.deviceIdHex);

    await sendPreKeyUpload(relay, wsA, initial);
    expect(Number(row().updated_at)).toBe(111); // identical upload skipped

    const first = await fetchBundle(relay, wsB, alice.deviceId);
    expect(first).toBeDefined();
    expect(decodePreKeyBundlePayload((first as Frame).payload).oneTimePreKeys.map((k) => bytesToHex(k.keyId))).toEqual([bytesToHex(opk1.keyId)]);
    const storedAfterPop = row().bundle_blob;
    ctx.storage.sql.exec('UPDATE prekeys SET updated_at = 222 WHERE device_id_hex = ?', alice.deviceIdHex);

    // Upload the server's current remaining bundle unchanged: no write, no restored key.
    const remaining: PreKeyPayload = { ...base, oneTimePreKeys: [opk2] };
    expect(storedAfterPop).toContain(bytesToHex(opk2.keyId));
    await sendPreKeyUpload(relay, wsA, remaining);
    expect(Number(row().updated_at)).toBe(222);
    expect(row().bundle_blob).toBe(storedAfterPop);

    const second = await fetchBundle(relay, wsB, alice.deviceId);
    expect(second).toBeDefined();
    expect(decodePreKeyBundlePayload((second as Frame).payload).oneTimePreKeys.map((k) => bytesToHex(k.keyId))).toEqual([bytesToHex(opk2.keyId)]);
    const third = await fetchBundle(relay, wsB, alice.deviceId);
    expect(third).toBeDefined();
    expect(decodePreKeyBundlePayload((third as Frame).payload).oneTimePreKeys).toHaveLength(0);

    ctx.storage.sql.exec('UPDATE prekeys SET updated_at = 333 WHERE device_id_hex = ?', alice.deviceIdHex);
    await sendPreKeyUpload(relay, wsA, { ...base, oneTimePreKeys: [opk3] });
    expect(Number(row().updated_at)).not.toBe(333);
    const fourth = await fetchBundle(relay, wsB, alice.deviceId);
    expect(fourth).toBeDefined();
    expect(decodePreKeyBundlePayload((fourth as Frame).payload).oneTimePreKeys.map((k) => bytesToHex(k.keyId))).toEqual([bytesToHex(opk3.keyId)]);
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM prekeys').toArray()[0]).toEqual({ n: 1 });
  });

  it('skips identical push registrations and applies changed subscription fields', async () => {
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: bob.pubKeyHex } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsB = await authDevice(relay, bob);
    const p1 = await pushKeyPair();
    const p2 = await pushKeyPair();
    const auth1 = new Uint8Array(16).fill(1);
    const auth2 = new Uint8Array(16).fill(2);
    const row = () => ctx.storage.sql
      .exec('SELECT endpoint, p256dh, auth, last_pushed_at FROM push_subs WHERE device_id_hex = ?', bob.deviceIdHex)
      .toArray()[0] as { endpoint: string; p256dh: string; auth: string; last_pushed_at: number };

    await sendPushRegister(relay, wsB, 'https://push.example.test/a', p1, auth1);
    expect(row()).toEqual({ endpoint: 'https://push.example.test/a', p256dh: bytesToHex(p1), auth: bytesToHex(auth1), last_pushed_at: 0 });
    ctx.storage.sql.exec('UPDATE push_subs SET last_pushed_at = 777 WHERE device_id_hex = ?', bob.deviceIdHex);
    await sendPushRegister(relay, wsB, 'https://push.example.test/a', p1, auth1);
    expect(row().last_pushed_at).toBe(777);

    await sendPushRegister(relay, wsB, 'https://push.example.test/a', p2, auth1);
    expect(row()).toEqual({ endpoint: 'https://push.example.test/a', p256dh: bytesToHex(p2), auth: bytesToHex(auth1), last_pushed_at: 0 });
    ctx.storage.sql.exec('UPDATE push_subs SET last_pushed_at = 778 WHERE device_id_hex = ?', bob.deviceIdHex);
    await sendPushRegister(relay, wsB, 'https://push.example.test/a', p2, auth1);
    expect(row().last_pushed_at).toBe(778);

    await sendPushRegister(relay, wsB, 'https://push.example.test/a', p2, auth2);
    expect(row()).toEqual({ endpoint: 'https://push.example.test/a', p256dh: bytesToHex(p2), auth: bytesToHex(auth2), last_pushed_at: 0 });
    ctx.storage.sql.exec('UPDATE push_subs SET last_pushed_at = 779 WHERE device_id_hex = ?', bob.deviceIdHex);
    await sendPushRegister(relay, wsB, 'https://push.example.test/a', p2, auth2);
    expect(row().last_pushed_at).toBe(779);

    await sendPushRegister(relay, wsB, 'https://push.example.test/b', p2, auth2);
    expect(row()).toEqual({ endpoint: 'https://push.example.test/b', p256dh: bytesToHex(p2), auth: bytesToHex(auth2), last_pushed_at: 0 });
    ctx.storage.sql.exec('UPDATE push_subs SET last_pushed_at = 780 WHERE device_id_hex = ?', bob.deviceIdHex);
    await sendPushRegister(relay, wsB, 'https://push.example.test/b', p2, auth2);
    expect(row().last_pushed_at).toBe(780);
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM push_subs').toArray()[0]).toEqual({ n: 1 });
  });

  it('rolls back route and mailbox counters on transaction failure and recovers the warm count', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const carol = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex},${carol.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, alice);
    const wsB = await authDevice(relay, bob);

    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, randomId(), new Uint8Array([1])));
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 1 });
    expect(routeCountCache(relay)).toBe(1);
    expectUsageMatchesMailbox(ctx);

    ctx.storage.sql.exec("CREATE TRIGGER fail_mailbox_insert AFTER INSERT ON mailbox BEGIN SELECT RAISE(ABORT, 'simulated failure'); END");
    const failedId = randomId();
    await sendFrame(relay, wsA, msgSendFrame(carol.deviceId, failedId, new Uint8Array([2])));
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 1 });
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes WHERE msg_id_hex = ?', bytesToHex(failedId)).toArray()[0]).toEqual({ n: 0 });
    expect(mailboxCount(ctx)).toBe(0);
    expect(routeCountCache(relay)).toBe(1);
    expectUsageMatchesMailbox(ctx);
    expect(usageRow(ctx)).toEqual({ n: 0, bytes: 0 });

    ctx.storage.sql.exec('DROP TRIGGER fail_mailbox_insert');
    const wsA2 = await authDevice(relay, alice);
    wsA2.clearSent();
    wsB.clearSent();
    await sendFrame(relay, wsA2, msgSendFrame(bob.deviceId, randomId(), new Uint8Array([3])));
    expect(decodedFrames(wsB).filter((f) => f.type === FrameType.MsgDeliver)).toHaveLength(1);
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 2 });
    expect(routeCountCache(relay)).toBe(2);

    await sendFrame(relay, wsA2, msgSendFrame(carol.deviceId, randomId(), new Uint8Array([4])));
    expect(mailboxCount(ctx, carol.deviceIdHex)).toBe(1);
    expect(usageRow(ctx, carol.deviceIdHex)?.n).toBe(1);
    expectUsageMatchesMailbox(ctx);
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 3 });
    expect(routeCountCache(relay)).toBe(3);
  });

  it('recovers durable ACK routes across hibernation and resets accounting after alarm cleanup', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}` } as RelayEnv;
    const relay1 = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay1, alice);
    const wsB = await authDevice(relay1, bob);

    const m1 = randomId();
    const m2 = randomId();
    await sendFrame(relay1, wsA, msgSendFrame(bob.deviceId, m1, new Uint8Array([1])));
    await sendFrame(relay1, wsA, msgSendFrame(bob.deviceId, m2, new Uint8Array([2])));
    expect(routeCountCache(relay1)).toBe(2);
    wsA.clearSent();
    wsB.clearSent();

    const relay2 = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    expect(routeCountCache(relay2)).toBeUndefined();
    await sendFrame(relay2, wsB, msgAckFrame(m1));
    const forwarded = decodedFrames(wsA).find((f) => f.type === FrameType.MsgAck);
    expect(forwarded).toBeDefined();
    expect(bytesToHex(decodeMsgAckPayload((forwarded as Frame).payload).ackedMsgId)).toBe(bytesToHex(m1));
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 1 });
    expect(routeCountCache(relay2)).toBeUndefined();

    await sendFrame(relay2, wsA, msgSendFrame(bob.deviceId, randomId(), new Uint8Array([3])));
    expect(decodedFrames(wsB).filter((f) => f.type === FrameType.MsgDeliver)).toHaveLength(1);
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 2 });
    expect(routeCountCache(relay2)).toBe(2);

    ctx.storage.sql.exec('UPDATE ack_routes SET created_at = ?', Date.now() - 73 * 3600 * 1000);
    await relay2.alarm();
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 0 });
    expect(routeCountCache(relay2)).toBeUndefined();

    wsB.clearSent();
    await sendFrame(relay2, wsA, msgSendFrame(bob.deviceId, randomId(), new Uint8Array([4])));
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM ack_routes').toArray()[0]).toEqual({ n: 1 });
    expect(routeCountCache(relay2)).toBe(1);
  });
});
