import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { bytesToHex, mintInvite } from '../src/auth';
import type { RelayEnv } from '../src/env';
import {
  FrameType,
  MAX_FRAME_BYTES,
  decodeAuthChallengePayload,
  decodeErrorPayload,
  decodeFrame,
  decodeMsgAckPayload,
  decodeMsgDeliverPayload,
  decodePreKeyBundlePayload,
  encodeAuthResponsePayload,
  encodeFrame,
  encodeMsgAckPayload,
  encodeMsgSendPayload,
  encodePingPayload,
  encodePreKeyFetchPayload,
  encodePreKeyUploadPayload,
  encodePushRegisterPayload,
  encodeRtcSignalPayload,
  type Frame,
  type PreKeyPayload,
} from '../src/protocol';
import { generateVapidKeys } from '../src/push';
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
  _ctx: FakeCtx,
  identity: Identity,
  opts: { inviteToken?: Uint8Array } = {},
): Promise<FakeWebSocket> {
  const { server } = relay.handleUpgradeNow();
  const ws = server as unknown as FakeWebSocket;
  // The challenge is the first frame on the socket.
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

function mailboxCount(ctx: FakeCtx, deviceIdHex?: string): number {
  const rows = deviceIdHex !== undefined
    ? ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM mailbox WHERE device_id_hex = ?', deviceIdHex).toArray()
    : ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM mailbox').toArray();
  return Number((rows[0] as { n: number }).n);
}

function expectUsageMatchesMailbox(ctx: FakeCtx): void {
  const actual = ctx.storage.sql
    .exec('SELECT COUNT(*) AS n, COALESCE(SUM(byte_len),0) AS bytes FROM mailbox')
    .toArray()[0] as { n: number; bytes: number };
  const global = ctx.storage.sql
    .exec("SELECT n, bytes FROM mailbox_usage WHERE device = ''")
    .toArray()[0] as { n: number; bytes: number };
  expect({ n: Number(global.n), bytes: Number(global.bytes) }).toEqual({ n: Number(actual.n), bytes: Number(actual.bytes) });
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

beforeEach(() => {
  vi.unstubAllGlobals();
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe('NullWireRelay DO', () => {
  it('authenticates via Ed25519 challenge-response (allowlist) and replaces prior socket', async () => {
    const alice = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: alice.pubKeyHex } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const ws = await authDevice(relay, ctx, alice);
    const frames = decodedFrames(ws);
    expect(frames.some((f) => f.type === FrameType.AuthOk)).toBe(true);

    // Second connection for same device replaces the first.
    const ws2 = await authDevice(relay, ctx, alice);
    expect(ws.closedWith).not.toBeNull();
    expect(decodedFrames(ws2).some((f) => f.type === FrameType.AuthOk)).toBe(true);
  });

  it('rejects bad signatures and pre-auth non-AUTH_RESPONSE frames', async () => {
    const alice = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: alice.pubKeyHex } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);

    // Raw PING before auth -> AUTH_REQUIRED error + close.
    const { server } = relay.handleUpgradeNow();
    const ws0 = server as unknown as FakeWebSocket;
    await sendFrame(relay, ws0, {
      version: 1, type: FrameType.Ping, msgId: randomId(), targetDeviceId: ZERO16.slice(), timestampMs: 1n, payload: encodePingPayload(),
    });
    const err0 = decodedFrames(ws0).find((f) => f.type === FrameType.Error);
    expect(err0 !== undefined && decodeErrorPayload(err0.payload).code).toBe(0x0002);
    expect(ws0.closedWith).not.toBeNull();

    // AUTH_RESPONSE with a garbage signature -> unauthorized + close.
    const { server: server2 } = relay.handleUpgradeNow();
    const ws1 = server2 as unknown as FakeWebSocket;
    const pub = new Uint8Array(await crypto.subtle.exportKey('raw', alice.keyPair.publicKey));
    await relay.webSocketMessage(ws1 as unknown as WebSocket, encodeFrame({
      version: 1,
      type: FrameType.AuthResponse,
      msgId: randomId(),
      targetDeviceId: ZERO16.slice(),
      timestampMs: 1n,
      payload: encodeAuthResponsePayload({
        deviceId: alice.deviceId, ed25519PubKey: pub, signature: new Uint8Array(64), inviteToken: null,
      }),
    }));
    const err1 = decodedFrames(ws1).find((f) => f.type === FrameType.Error);
    expect(err1 !== undefined && decodeErrorPayload(err1.payload).code).toBe(0x0001);
    expect(ws1.closedWith).not.toBeNull();
  });

  it('invite redemption admits once; replay by another device is rejected', async () => {
    const secret = 'relay-test-secret';
    const ctx = new FakeCtx();
    const env = { NULLWIRE_INVITE_SECRET: secret } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const token = await mintInvite(secret, 3600);
    const alice = await makeIdentity();
    const ws = await authDevice(relay, ctx, alice, { inviteToken: token });
    expect(decodedFrames(ws).some((f) => f.type === FrameType.AuthOk)).toBe(true);
    // Same token, different device/key -> unauthorized.
    const bob = await makeIdentity();
    const ws2 = await authDevice(relay, ctx, bob, { inviteToken: token });
    expect(decodedFrames(ws2).some((f) => f.type === FrameType.Error)).toBe(true);
    expect(ws2.closedWith).not.toBeNull();
  });

  it('online MSG_SEND overwrites sender and delivers; MSG_ACK forwards to sender', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, ctx, alice);
    const wsB = await authDevice(relay, ctx, bob);
    wsA.clearSent();
    wsB.clearSent();

    const msgId = randomId();
    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, msgId, new TextEncoder().encode('ciphertext-1')));
    const delivered = decodedFrames(wsB).find((f) => f.type === FrameType.MsgDeliver);
    expect(delivered).toBeDefined();
    const deliverPayload = decodeMsgDeliverPayload((delivered as Frame).payload);
    expect(bytesToHex(deliverPayload.senderDeviceId)).toBe(alice.deviceIdHex); // overwritten, not claimed zero
    expect(new TextDecoder().decode(deliverPayload.envelope)).toBe('ciphertext-1');
    expect(mailboxCount(ctx)).toBe(0);

    await sendFrame(relay, wsB, {
      version: 1,
      type: FrameType.MsgAck,
      msgId: randomId(),
      targetDeviceId: ZERO16.slice(),
      timestampMs: 1n,
      payload: encodeMsgAckPayload({ ackedMsgId: msgId, status: 0 }),
    });
    const ack = decodedFrames(wsA).find((f) => f.type === FrameType.MsgAck);
    expect(ack).toBeDefined();
    expect(bytesToHex(decodeMsgAckPayload((ack as Frame).payload).ackedMsgId)).toBe(bytesToHex(msgId));
  });

  it('offline mailbox: enqueue, reconnect flush, ACK deletes row', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, ctx, alice);
    wsA.clearSent();

    const msgId = randomId();
    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, msgId, new TextEncoder().encode('while-away')));
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBe(1);
    expect(ctx.storage.alarmAt).not.toBeNull();
    expectUsageMatchesMailbox(ctx);

    const wsB = await authDevice(relay, ctx, bob);
    const flushed = decodedFrames(wsB).find((f) => f.type === FrameType.MsgDeliver);
    expect(flushed).toBeDefined();
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBe(1); // survives until ACK
    expectUsageMatchesMailbox(ctx);

    wsA.clearSent();
    await sendFrame(relay, wsB, {
      version: 1,
      type: FrameType.MsgAck,
      msgId: randomId(),
      targetDeviceId: ZERO16.slice(),
      timestampMs: 1n,
      payload: encodeMsgAckPayload({ ackedMsgId: msgId, status: 0 }),
    });
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBe(0);
    expect(decodedFrames(wsA).some((f) => f.type === FrameType.MsgAck)).toBe(true);
    expectUsageMatchesMailbox(ctx);
  });

  it('mailbox caps: 200 msgs/device and 5MiB/device evict oldest; alarm prunes TTL rows', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, ctx, alice);

    for (let i = 0; i < 205; i++) {
      await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, randomId(), new Uint8Array([i & 0xff])));
    }
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBe(200);
    expectUsageMatchesMailbox(ctx);

    // Byte cap: big envelopes evict oldest until under 5MiB.
    const carol = await makeIdentity();
    for (let i = 0; i < 6; i++) {
      await sendFrame(relay, wsA, msgSendFrame(carol.deviceId, randomId(), new Uint8Array(1_000_000).fill(7)));
    }
    const carolRows = ctx.storage.sql.exec(
      'SELECT COUNT(*) AS n, COALESCE(SUM(byte_len),0) AS bytes FROM mailbox WHERE device_id_hex = ?',
      carol.deviceIdHex,
    ).toArray()[0] as { n: number; bytes: number };
    expect(Number(carolRows.bytes)).toBeLessThanOrEqual(5 * 1024 * 1024);
    const carolUsage = ctx.storage.sql.exec(
      'SELECT n, bytes FROM mailbox_usage WHERE device = ?',
      carol.deviceIdHex,
    ).toArray()[0] as { n: number; bytes: number };
    expect(Number(carolUsage.n)).toBe(Number(carolRows.n));
    expect(Number(carolUsage.bytes)).toBe(Number(carolRows.bytes));
    expectUsageMatchesMailbox(ctx);

    // Global cap: seed ~102MiB of legacy rows, one real enqueue evicts oldest globally.
    const seededDevice = 'seeded-offline-device';
    for (let i = 0; i < 51; i++) {
      ctx.storage.sql.exec(
        'INSERT INTO mailbox (device_id_hex, msg_id_hex, frame_blob, byte_len, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
        seededDevice,
        bytesToHex(randomId()),
        new Uint8Array([0]),
        2_000_000,
        Date.now(),
        Date.now() + 1000,
      );
    }
    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, randomId(), new Uint8Array([1])));
    const total = ctx.storage.sql.exec('SELECT COALESCE(SUM(byte_len),0) AS bytes FROM mailbox').toArray()[0] as { bytes: number };
    expect(Number(total.bytes)).toBeLessThanOrEqual(100 * 1024 * 1024);
    expectUsageMatchesMailbox(ctx);

    // TTL alarm: expired rows pruned, fresh rows kept, alarm rescheduled while non-empty.
    ctx.storage.sql.exec('UPDATE mailbox SET expires_at = 1 WHERE device_id_hex = ?', seededDevice);
    await relay.alarm();
    expect(mailboxCount(ctx, seededDevice)).toBe(0);
    expect(mailboxCount(ctx, bob.deviceIdHex)).toBeGreaterThan(0);
    expect(ctx.storage.alarmAt).not.toBeNull();
    expect(ctx.storage.sql.exec('SELECT COUNT(*) AS n FROM mailbox_usage WHERE device = ?', seededDevice).toArray()[0]).toEqual({ n: 0 });
    expectUsageMatchesMailbox(ctx);
  });

  it('prekey upload verifies signature; fetch pops OPKs FIFO then signed-only', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, ctx, alice);
    const wsB = await authDevice(relay, ctx, bob);

    const spkPair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
    const spkPub = new Uint8Array(await crypto.subtle.exportKey('raw', spkPair.publicKey));
    const identityPair = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair;
    const identityPub = new Uint8Array(await crypto.subtle.exportKey('raw', identityPair.publicKey));
    const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', identityPair.privateKey, spkPub as BufferSource));
    const opk = (n: number): PreKeyPayload['oneTimePreKeys'][number] => ({
      keyId: new Uint8Array(16).fill(n),
      pubKey: new Uint8Array(32).fill(n + 10),
    });
    const bundle: PreKeyPayload = {
      identityEd25519PubKey: identityPub,
      identityX25519PubKey: new Uint8Array(32).fill(3),
      signedPreKeyPubKey: spkPub,
      signedPreKeySignature: signature,
      oneTimePreKeys: [opk(1), opk(2)],
    };
    const sendUpload = async (payload: PreKeyPayload): Promise<void> => {
      await sendFrame(relay, wsA, {
        version: 1, type: FrameType.PreKeyUpload, msgId: randomId(), targetDeviceId: ZERO16.slice(), timestampMs: 1n,
        payload: encodePreKeyUploadPayload(payload),
      });
    };
    const sendFetch = async (): Promise<Frame | undefined> => {
      wsB.clearSent();
      await sendFrame(relay, wsB, {
        version: 1, type: FrameType.PreKeyFetch, msgId: randomId(), targetDeviceId: alice.deviceId.slice(), timestampMs: 1n,
        payload: encodePreKeyFetchPayload(),
      });
      return decodedFrames(wsB).find((f) => f.type === FrameType.PreKeyBundle);
    };

    // Forged signature upload is rejected and not stored.
    wsA.clearSent();
    await sendUpload({ ...bundle, signedPreKeySignature: new Uint8Array(64) });
    expect(await sendFetch()).toBeUndefined();
    const errFrame = decodedFrames(wsA).find((f) => f.type === FrameType.Error);
    expect(errFrame !== undefined && decodeErrorPayload(errFrame.payload).reason).toContain('invalid prekey signature');

    await sendUpload(bundle);
    const first = await sendFetch();
    expect(first !== undefined && decodePreKeyBundlePayload(first.payload).oneTimePreKeys).toHaveLength(1);
    const second = await sendFetch();
    expect(second !== undefined && decodePreKeyBundlePayload(second.payload).oneTimePreKeys).toHaveLength(1);
    const third = await sendFetch();
    expect(third !== undefined && decodePreKeyBundlePayload(third.payload).oneTimePreKeys).toHaveLength(0);
  });

  it('RTC_SIGNAL forwards to online peer; offline target gets correlated UNKNOWN_DEVICE', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}` } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, ctx, alice);
    const wsB = await authDevice(relay, ctx, bob);
    wsA.clearSent();
    wsB.clearSent();

    const signalFrame = (target: Uint8Array): Frame => ({
      version: 1,
      type: FrameType.RtcSignal,
      msgId: randomId(),
      targetDeviceId: target.slice(),
      timestampMs: 1n,
      payload: encodeRtcSignalPayload({ subtype: 1, encryptedPayload: new TextEncoder().encode('sdp-cipher') }),
    });
    await sendFrame(relay, wsA, signalFrame(bob.deviceId));
    expect(decodedFrames(wsB).some((f) => f.type === FrameType.RtcSignal)).toBe(true);

    const offline = await makeIdentity();
    const frame = signalFrame(offline.deviceId);
    await sendFrame(relay, wsA, frame);
    const err = decodedFrames(wsA).find((f) => f.type === FrameType.Error);
    expect(err !== undefined && decodeErrorPayload(err.payload).code).toBe(0x0006);
    expect(bytesToHex((err as Frame).msgId)).toBe(bytesToHex(frame.msgId));
  });

  it('PING echoes PONG with same MsgID; oversized frames are rejected+closed', async () => {
    const alice = await makeIdentity();
    const ctx = new FakeCtx();
    const env = { NULLWIRE_ALLOWLIST_KEYS: alice.pubKeyHex } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const ws = await authDevice(relay, ctx, alice);
    ws.clearSent();
    const pingId = randomId();
    await sendFrame(relay, ws, {
      version: 1, type: FrameType.Ping, msgId: pingId, targetDeviceId: ZERO16.slice(), timestampMs: 1n, payload: encodePingPayload(),
    });
    const pong = decodedFrames(ws).find((f) => f.type === FrameType.Pong);
    expect(pong !== undefined && bytesToHex(pong.msgId)).toBe(bytesToHex(pingId));

    await relay.webSocketMessage(ws as unknown as WebSocket, new Uint8Array(MAX_FRAME_BYTES + 1));
    expect(ws.closedWith).not.toBeNull();
  });

  it('PUSH_REGISTER stores subscription; offline enqueue fires one generic wake (debounced)', async () => {
    const alice = await makeIdentity();
    const bob = await makeIdentity();
    const vapid = await generateVapidKeys();
    const ctx = new FakeCtx();
    const env = {
      NULLWIRE_ALLOWLIST_KEYS: `${alice.pubKeyHex},${bob.pubKeyHex}`,
      NULLWIRE_VAPID_PUBLIC_KEY: vapid.publicKey,
      NULLWIRE_VAPID_PRIVATE_KEY: vapid.privateKey,
      NULLWIRE_VAPID_SUBJECT: 'mailto:ops@nullwire.local',
    } as RelayEnv;
    const relay = new NullWireRelay(ctx as unknown as DurableObjectState, env);
    const wsA = await authDevice(relay, ctx, alice);
    const wsB = await authDevice(relay, ctx, bob);

    const ecdh = (await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits'],
    )) as CryptoKeyPair;
    const p256dh = new Uint8Array(await crypto.subtle.exportKey('raw', ecdh.publicKey));
    await sendFrame(relay, wsB, {
      version: 1,
      type: FrameType.PushRegister,
      msgId: randomId(),
      targetDeviceId: ZERO16.slice(),
      timestampMs: 1n,
      payload: encodePushRegisterPayload({
        endpoint: 'https://push.example.test/sub/relay',
        p256dh,
        auth: new Uint8Array(16).fill(9),
      }),
    });
    const rows = ctx.storage.sql.exec('SELECT endpoint FROM push_subs WHERE device_id_hex = ?', bob.deviceIdHex).toArray();
    expect(rows).toHaveLength(1);

    // Bob goes offline; fetch stub captures the wake POST.
    ctx.disconnect(wsB);
    const calls: Array<{ url: string; authorization: string }> = [];
    vi.stubGlobal('fetch', async (input: string, init?: RequestInit) => {
      calls.push({ url: String(input), authorization: String(new Headers(init?.headers).get('authorization') ?? '') });
      return new Response(null, { status: 201 });
    });
    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, randomId(), new Uint8Array([1])));
    await vi.waitFor(() => expect(calls.length).toBe(1));
    expect(calls[0]?.url).toBe('https://push.example.test/sub/relay');
    expect(calls[0]?.authorization).toContain('WebPush ');
    // Second offline message inside the debounce window: no new wake.
    await sendFrame(relay, wsA, msgSendFrame(bob.deviceId, randomId(), new Uint8Array([2])));
    await new Promise((r) => setTimeout(r, 50));
    expect(calls.length).toBe(1);
  });
});
