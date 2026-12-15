import { describe, expect, it, vi } from 'vitest';

import { bytesToHex, hexToBytes } from '../../crypto/bytes';
import {
  FrameType,
  decodeFrame,
  encodeAuthChallengePayload,
  encodeAuthOkPayload,
  encodeFrame,
  decodePushRegisterPayload,
  encodeMsgDeliverPayload,
  encodePingPayload,
  encodePongPayload,
  type Frame,
} from '../../protocol';
import { WsClient, normalizeWsUrl, type VaultTransport, type WsSocketLike } from '../wsClient';

const DEVICE = 'ab'.repeat(16);
const ED_PUB = 'cd'.repeat(32);
const SIG = 'ef'.repeat(64);
const NONCE = '11'.repeat(32);

function frameBytes(type: FrameType, payload: Uint8Array, msgIdHex = '22'.repeat(16)): Uint8Array {
  const frame: Frame = {
    version: 1,
    type,
    msgId: hexToBytes(msgIdHex),
    targetDeviceId: new Uint8Array(16),
    timestampMs: 1_700_000_000_000n,
    payload,
  };
  return encodeFrame(frame);
}

class FakeSocket implements WsSocketLike {
  binaryType = '';
  readyState = 0;
  sent: Uint8Array[] = [];
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: unknown) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;

  send(data: Uint8Array): void {
    this.sent.push(data.slice());
  }
  close(): void {
    this.readyState = 3;
    this.onclose?.({});
  }
  emitOpen(): void {
    this.readyState = 1;
    this.onopen?.({});
  }
  emitMessage(bytes: Uint8Array): void {
    this.onmessage?.({ data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) });
  }
  emitClose(): void {
    this.readyState = 3;
    this.onclose?.({});
  }
  sentFrames(): Frame[] {
    const frames: Frame[] = [];
    for (const b of this.sent) {
      try {
        frames.push(decodeFrame(b));
      } catch {
        // raw outbox bytes injected by a test are not frames: skip them
      }
    }
    return frames;
  }
}

function fakeVault(outboxFrame?: Uint8Array): VaultTransport & { signedNonce: string[] } {
  const signedNonce: string[] = [];
  return {
    signedNonce,
    async signAuthChallenge(nonceHex: string) {
      signedNonce.push(nonceHex);
      return { signatureHex: SIG, deviceIdHex: DEVICE, ed25519PublicKeyHex: ED_PUB };
    },
    async ensurePreKeys() {
      return {
        deviceIdHex: DEVICE,
        ed25519PublicKeyHex: ED_PUB,
        x25519PublicKeyHex: '34'.repeat(32),
        signedPreKeyPublicKeyHex: '56'.repeat(32),
        signedPreKeySignatureHex: '78'.repeat(64),
        oneTimePreKeys: [{ keyIdHex: '99'.repeat(16), publicKeyHex: 'aa'.repeat(32) }],
      };
    },
    async listOutbox() {
      return outboxFrame !== undefined ? [{ id: 'outbox-1', frame: outboxFrame }] : [];
    },
  };
}

function makeClient(vault: VaultTransport, socket: FakeSocket, extra: object = {}): WsClient {
  return new WsClient({
    url: 'ws://127.0.0.1:9/ws',
    vault,
    socketFactory: () => socket,
    randomBytes: (n) => new Uint8Array(n).fill(0x5a),
    random: () => 0.5,
    now: () => 1_700_000_000_000,
    heartbeatMs: 60_000,
    listenWakeEvents: false,
    ...extra,
  });
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 20; i++) {
    await Promise.resolve();
  }
}

async function connectAuthed(client: WsClient, socket: FakeSocket): Promise<void> {
  client.connect();
  socket.emitOpen();
  socket.emitMessage(frameBytes(FrameType.AuthChallenge, encodeAuthChallengePayload({ nonce: hexToBytes(NONCE) })));
  await flushMicrotasks();
  socket.emitMessage(frameBytes(
    FrameType.AuthOk,
    encodeAuthOkPayload({ maxFrameBytes: 2_200_046, maxMailboxBytes: 100, serverTimeMs: 1_700_000_000_000n }),
  ));
  await flushMicrotasks();
}

describe('normalizeWsUrl', () => {
  it('adds schemes and the /ws path', () => {
    expect(normalizeWsUrl('127.0.0.1:8080')).toBe('ws://127.0.0.1:8080/ws');
    expect(normalizeWsUrl('relay.example.com')).toBe('wss://relay.example.com/ws');
    expect(normalizeWsUrl('http://relay.example.com:81/')).toBe('ws://relay.example.com:81/ws');
    expect(normalizeWsUrl('https://relay.example.com/ws')).toBe('wss://relay.example.com/ws');
    expect(() => normalizeWsUrl('  ')).toThrowError('empty');
  });
});

describe('WsClient auth + prekey upload + outbox flush', () => {
  it('signs the challenge via the vault, uploads prekeys, flushes outbox on AUTH_OK', async () => {
    const socket = new FakeSocket();
    const vault = fakeVault(new Uint8Array([9, 9, 9]));
    const client = makeClient(vault, socket);
    await connectAuthed(client, socket);

    expect(vault.signedNonce).toEqual([NONCE]);
    expect(socket.binaryType).toBe('arraybuffer');
    const frames = socket.sentFrames();
    const auth = frames.find((f) => f.type === FrameType.AuthResponse);
    expect(auth).toBeDefined();
    const payloadHex = bytesToHex(auth?.payload ?? new Uint8Array(0));
    expect(payloadHex).toContain(DEVICE);
    expect(payloadHex).toContain(ED_PUB);
    expect(payloadHex).toContain(SIG);
    expect(auth?.payload.length).toBe(112); // no invite supplied
    expect(frames.some((f) => f.type === FrameType.PreKeyUpload)).toBe(true);
    // Outbox frame bytes went out verbatim after the upload.
    expect(socket.sent.some((b) => bytesToHex(b) === '090909')).toBe(true);
    expect(client.state).toBe('connected');
    client.close();
  });

  it('includes a 32-byte invite token when one is configured', async () => {
    const socket = new FakeSocket();
    const vault = fakeVault();
    const client = makeClient(vault, socket, { inviteTokenHex: '77'.repeat(32) });
    client.connect();
    socket.emitOpen();
    socket.emitMessage(frameBytes(FrameType.AuthChallenge, encodeAuthChallengePayload({ nonce: hexToBytes(NONCE) })));
    await flushMicrotasks();
    const auth = socket.sentFrames().find((f) => f.type === FrameType.AuthResponse);
    expect(auth?.payload.length).toBe(144);
    expect(bytesToHex(auth?.payload ?? new Uint8Array(0))).toContain('77'.repeat(32));
    client.close();
  });
});

describe('WsClient PUSH_REGISTER on AUTH_OK', () => {
  const pushPayload = {
    endpoint: 'https://push.example.test/sub/wsclient',
    p256dh: (() => {
      const b = new Uint8Array(65).fill(9);
      b[0] = 0x04;
      return b;
    })(),
    auth: new Uint8Array(16).fill(3),
  };

  it('sends PUSH_REGISTER after AUTH_OK when a subscription exists', async () => {
    const socket = new FakeSocket();
    const client = makeClient(fakeVault(), socket, {
      getPushSubscription: async () => pushPayload,
    });
    await connectAuthed(client, socket);
    const frame = socket.sentFrames().find((f) => f.type === FrameType.PushRegister);
    expect(frame).toBeDefined();
    expect(frame?.targetDeviceId).toEqual(new Uint8Array(16));
    const decoded = decodePushRegisterPayload(frame?.payload ?? new Uint8Array(0));
    expect(decoded.endpoint).toBe(pushPayload.endpoint);
    expect(decoded.p256dh).toHaveLength(65);
    expect(decoded.auth).toHaveLength(16);
    client.close();
  });

  it('skips PUSH_REGISTER silently when there is no subscription or the getter fails', async () => {
    for (const getter of [
      async () => null,
      async () => {
        throw new Error('service worker unavailable');
      },
    ]) {
      const socket = new FakeSocket();
      const client = makeClient(fakeVault(), socket, { getPushSubscription: getter });
      await connectAuthed(client, socket);
      expect(socket.sentFrames().some((f) => f.type === FrameType.PushRegister)).toBe(false);
      expect(client.state).toBe('connected'); // auth flow undisturbed
      client.close();
    }
  });

  it('registerCurrentPushSubscription sends on demand (Settings toggle path)', async () => {
    const socket = new FakeSocket();
    const client = makeClient(fakeVault(), socket, {
      getPushSubscription: async () => pushPayload,
    });
    await connectAuthed(client, socket);
    socket.sent.length = 0;
    await expect(client.registerCurrentPushSubscription()).resolves.toBe(true);
    expect(socket.sentFrames().some((f) => f.type === FrameType.PushRegister)).toBe(true);
    client.close();
  });
});

describe('WsClient deliver → persist → ACK ordering', () => {
  it('sends MSG_ACK only after onDeliver resolves; none on throw', async () => {
    const socket = new FakeSocket();
    const vault = fakeVault();
    const client = makeClient(vault, socket);

    const deliverControl: { resolve?: (r: 'delivered') => void } = {};
    const deliverPromise = new Promise<'delivered'>((res) => { deliverControl.resolve = res; });
    const seen: string[] = [];
    client.onDeliver = async (event) => {
      seen.push(bytesToHex(event.msgId));
      return deliverPromise;
    };

    await connectAuthed(client, socket);
    socket.sent.length = 0;

    const msgId = '42'.repeat(16);
    socket.emitMessage(frameBytes(
      FrameType.MsgDeliver,
      encodeMsgDeliverPayload({ senderDeviceId: hexToBytes(DEVICE), envelope: new Uint8Array([1, 2, 3]) }),
      msgId,
    ));
    await flushMicrotasks();
    expect(seen).toEqual([msgId]);
    expect(socket.sentFrames().some((f) => f.type === FrameType.MsgAck)).toBe(false);

    deliverControl.resolve?.('delivered');
    await flushMicrotasks();
    const ack = socket.sentFrames().find((f) => f.type === FrameType.MsgAck);
    expect(ack).toBeDefined();
    expect(bytesToHex(ack?.payload.subarray(0, 16) ?? new Uint8Array(0))).toBe(msgId);
    expect(ack?.payload[16]).toBe(0x00);
    client.close();

    // Throwing handler → no ACK (mailbox copy retained for redelivery).
    const socket2 = new FakeSocket();
    const client2 = makeClient(fakeVault(), socket2);
    client2.onDeliver = async () => {
      throw new Error('db unavailable');
    };
    await connectAuthed(client2, socket2);
    socket2.sent.length = 0;
    socket2.emitMessage(frameBytes(
      FrameType.MsgDeliver,
      encodeMsgDeliverPayload({ senderDeviceId: hexToBytes(DEVICE), envelope: new Uint8Array([1]) }),
      '43'.repeat(16),
    ));
    await flushMicrotasks();
    expect(socket2.sentFrames().some((f) => f.type === FrameType.MsgAck)).toBe(false);
    client2.close();
  });
});

describe('Chat readiness', () => {
  it('waits for the matching post-outbox pong, then rechecks on wake without replaying the outbox', async () => {
    const socket = new FakeSocket();
    const vault = fakeVault(new Uint8Array([9, 9, 9]));
    const client = makeClient(vault, socket);
    const ready = vi.fn();
    client.onChatReady = ready;
    await connectAuthed(client, socket);
    expect(ready).not.toHaveBeenCalled();
    const ping = socket.sentFrames().find((frame) => frame.type === FrameType.Ping);
    expect(ping).toBeDefined();
    const pong = frameBytes(FrameType.Pong, encodePongPayload(), bytesToHex(ping!.msgId));
    socket.emitMessage(frameBytes(FrameType.Pong, encodePongPayload(), '11'.repeat(16)));
    await flushMicrotasks();
    expect(ready).not.toHaveBeenCalled();
    socket.emitMessage(pong);
    await flushMicrotasks();
    expect(ready.mock.calls).toEqual([[true]]);
    client.wake();
    expect(ready.mock.calls).toEqual([[true], [false]]);
    socket.emitMessage(pong);
    await flushMicrotasks();
    expect(ready.mock.calls).toEqual([[true], [false], [true]]);
    expect(socket.sent.filter((b) => bytesToHex(b) === '090909')).toHaveLength(1);
    client.close();
  });

  it('closes a silent socket without enabling sends', async () => {
    vi.useFakeTimers();
    const socket = new FakeSocket();
    const client = makeClient(fakeVault(), socket);
    client.onChatReady = vi.fn();
    try {
      await connectAuthed(client, socket);
      await vi.advanceTimersByTimeAsync(10_001);
      expect(client.state).toBe('closed');
      expect(client.onChatReady).not.toHaveBeenCalled();
    } finally {
      client.close();
      vi.useRealTimers();
    }
  });

  it('does not use a superseded connection to flush or report readiness', async () => {
    const socket = new FakeSocket();
    const vault = fakeVault();
    let finish!: () => void;
    vault.listOutbox = () => new Promise((resolve) => {
      finish = () => resolve([{ id: 'late', frame: new Uint8Array([9]) }]);
    });
    const client = makeClient(vault, socket);
    client.onChatReady = vi.fn();
    await connectAuthed(client, socket);
    client.close();
    finish();
    await flushMicrotasks();
    expect(socket.sent.some((b) => b.length === 1)).toBe(false);
    expect(socket.sentFrames().some((frame) => frame.type === FrameType.Ping)).toBe(false);
    expect(client.onChatReady).not.toHaveBeenCalled();
  });
});

describe('WsClient heartbeat RTT + reconnect backoff', () => {
  it('measures RTT from the PONG echoing our PING MsgID', async () => {
    const socket = new FakeSocket();
    let tick = 1_000;
    const client = new WsClient({
      url: 'ws://127.0.0.1:9/ws',
      vault: fakeVault(),
      socketFactory: () => socket,
      randomBytes: (n) => new Uint8Array(n).fill(0x33),
      now: () => tick,
      heartbeatMs: 60_000,
      listenWakeEvents: false,
    });
    const rtts: number[] = [];
    client.onRtt = (ms) => { rtts.push(ms); };
    client.connect();
    socket.emitOpen();
    socket.emitMessage(frameBytes(FrameType.AuthChallenge, encodeAuthChallengePayload({ nonce: hexToBytes(NONCE) })));
    await flushMicrotasks();
    expect(client.state).toBe('authenticating');
    socket.emitMessage(frameBytes(
      FrameType.AuthOk,
      encodeAuthOkPayload({ maxFrameBytes: 1, maxMailboxBytes: 1, serverTimeMs: 1n }),
    ));
    await flushMicrotasks();
    expect(client.state).toBe('connected');
    // The connect-time ping used MsgID 0x33×16; answer it 42ms later.
    const ping = socket.sentFrames().find((f) => f.type === FrameType.Ping);
    expect(ping).toBeDefined();
    tick += 42;
    socket.emitMessage(frameBytes(FrameType.Pong, encodePongPayload(), bytesToHex(ping?.msgId ?? new Uint8Array(16))));
    await flushMicrotasks();
    expect(rtts).toContain(42);
    expect(client.lastRttMs).toBe(42);
    client.close();
  });

  it('schedules exponential-backoff reconnect after an unexpected close', async () => {
    vi.useFakeTimers();
    try {
      const sockets: FakeSocket[] = [];
      const client = new WsClient({
        url: 'ws://127.0.0.1:9/ws',
        vault: fakeVault(),
        socketFactory: () => {
          const s = new FakeSocket();
          sockets.push(s);
          return s;
        },
        randomBytes: (n) => new Uint8Array(n).fill(0x44),
        random: () => 0, // jitter floor: delay = 0.75 × base
        reconnectBaseMs: 1000,
        reconnectMaxMs: 30_000,
        listenWakeEvents: false,
      });
      client.connect();
      expect(sockets).toHaveLength(1);
      sockets[0]?.emitClose();
      expect(client.state).toBe('closed');
      await vi.advanceTimersByTimeAsync(749);
      expect(sockets).toHaveLength(1);
      await vi.advanceTimersByTimeAsync(1);
      expect(sockets).toHaveLength(2);
      client.close();
      await vi.advanceTimersByTimeAsync(120_000);
      expect(sockets).toHaveLength(2); // intentional close: no more retries
    } finally {
      vi.useRealTimers();
    }
  });

  it('answers a server PING with PONG echoing its MsgID', async () => {
    const socket = new FakeSocket();
    const client = makeClient(fakeVault(), socket);
    await connectAuthed(client, socket);
    socket.sent.length = 0;
    socket.emitMessage(frameBytes(FrameType.Ping, encodePingPayload(), '55'.repeat(16)));
    await flushMicrotasks();
    const pong = socket.sentFrames().find((f) => f.type === FrameType.Pong);
    expect(pong).toBeDefined();
    expect(bytesToHex(pong?.msgId ?? new Uint8Array(0))).toBe('55'.repeat(16));
    client.close();
  });
});
