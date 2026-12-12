import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex, concatBytes, hexToBytes, utf8Encode } from '../../crypto/bytes';
import {
  decryptMediaChunk,
  encryptMediaChunk,
  generateMediaKey,
  mediaContentHash,
} from '../../crypto/mediaCrypto';
import { initSodium } from '../../crypto/sodium';
import { RtcSignalSubtype } from '../../protocol';
import {
  FileTransferReceiver,
  FileTransferSender,
  RtcFileTransferManager,
  encodeChunkFrame,
  encodeHeaderFrame,
  encodeMediaAckFrame,
  encodeMediaFrame,
  encodeSimpleFrame,
  parseTransferFrame,
  splitChunks,
  FT_CHUNK_SIZE,
  FT_FRAME_CANCEL,
  FT_FRAME_COMPLETE,
  type PeerConnectionLike,
  type TransferChannelLike,
} from '../fileTransfer';

beforeAll(async () => {
  await initSodium();
});

class FakeChannel implements TransferChannelLike {
  bufferedAmount = 0;
  bufferedAmountLowThreshold = 1024;
  binaryType = '';
  readyState = 'open';
  sent: Uint8Array[] = [];
  maxBufferedObserved = 0;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: unknown) => void) | null = null;
  onbufferedamountlow: ((event: unknown) => void) | null = null;

  send(data: Uint8Array): void {
    this.sent.push(data.slice());
    this.bufferedAmount += data.length;
    this.maxBufferedObserved = Math.max(this.maxBufferedObserved, this.bufferedAmount);
  }
  close(): void {}
  drainTo(amount: number): void {
    this.bufferedAmount = amount;
    this.onbufferedamountlow?.({});
  }
}

async function tick(times = 10): Promise<void> {
  for (let i = 0; i < times; i++) {
    await Promise.resolve();
  }
  await new Promise((resolve) => setTimeout(resolve, 0));
}

describe('transfer frame codecs', () => {
  it('round-trips header, chunk, complete, cancel, media frames', () => {
    const fileId = hexToBytes('11'.repeat(16));
    const headerBytes = encodeHeaderFrame({
      fileId,
      key: hexToBytes('22'.repeat(32)),
      contentHash: hexToBytes('33'.repeat(32)),
      totalSize: 123456789,
      chunkCount: 1884,
      filename: 'clip.mp4',
      contentType: 'video/mp4',
    });
    const header = parseTransferFrame(headerBytes);
    expect(header.kind).toBe('header');
    if (header.kind === 'header') {
      expect(header.totalSize).toBe(123456789);
      expect(header.filename).toBe('clip.mp4');
      expect(header.key).toEqual(hexToBytes('22'.repeat(32)));
    }

    const chunkFrame = parseTransferFrame(encodeChunkFrame(fileId, 7, hexToBytes('aa'.repeat(48))));
    expect(chunkFrame.kind).toBe('chunk');
    if (chunkFrame.kind === 'chunk') {
      expect(chunkFrame.index).toBe(7);
      expect(chunkFrame.data).toEqual(hexToBytes('aa'.repeat(48)));
    }

    expect(parseTransferFrame(encodeSimpleFrame(FT_FRAME_COMPLETE, fileId)).kind).toBe('complete');
    expect(parseTransferFrame(encodeSimpleFrame(FT_FRAME_CANCEL, fileId)).kind).toBe('cancel');

    const media = parseTransferFrame(encodeMediaFrame(hexToBytes('44'.repeat(16)), new Uint8Array([1, 2])));
    expect(media.kind).toBe('media');

    const ack = parseTransferFrame(encodeMediaAckFrame(hexToBytes('44'.repeat(16)), true));
    expect(ack.kind).toBe('mediaAck');
    if (ack.kind === 'mediaAck') expect(ack.delivered).toBe(true);
  });

  it('rejects truncated frames', () => {
    const fileId = hexToBytes('11'.repeat(16));
    expect(() => parseTransferFrame(encodeChunkFrame(fileId, 0, new Uint8Array(3)))).toThrowError();
    expect(() => parseTransferFrame(new Uint8Array([0x7f]))).toThrowError('unknown type');
    expect(() => parseTransferFrame(encodeHeaderFrame({
      fileId,
      key: hexToBytes('22'.repeat(32)),
      contentHash: hexToBytes('33'.repeat(32)),
      totalSize: 1,
      chunkCount: 1,
      filename: 'x',
      contentType: 'a/b',
    }).subarray(0, 20))).toThrowError('truncated');
  });

  it('splitChunks respects 64 KiB boundaries', () => {
    const data = new Uint8Array(FT_CHUNK_SIZE * 2 + 17).fill(0x5a);
    const chunks = splitChunks(data);
    expect(chunks).toHaveLength(3);
    expect(chunks[0]?.length).toBe(FT_CHUNK_SIZE);
    expect(chunks[2]?.length).toBe(17);
    expect(splitChunks(new Uint8Array(0))).toEqual([]);
  });
});

describe('encrypted chunk streaming (sender → receiver)', () => {
  const fileId = hexToBytes('ab'.repeat(16));

  async function setup(data: Uint8Array) {
    const key = await generateMediaKey();
    const hash = await mediaContentHash(data);
    const count = splitChunks(data).length;
    const channel = new FakeChannel();
    const sender = new FileTransferSender({
      channel,
      fileId,
      encryptChunk: (index, chunk) => encryptMediaChunk(key, fileId, hash, index, count, chunk),
    });
    const receiver = new FileTransferReceiver({
      chunkCount: count,
      totalSize: data.length,
      expectedHash: hash,
      decryptChunk: (index, chunk) => decryptMediaChunk(key, fileId, hash, index, count, chunk),
      computeHash: (d) => mediaContentHash(d),
    });
    return { key, hash, count, channel, sender, receiver };
  }

  it('round-trips multi-chunk data and verifies BLAKE2b on completion', async () => {
    const data = new Uint8Array(200_000);
    for (let i = 0; i < data.length; i++) data[i] = (i * 31) % 251;
    const { channel, sender, receiver } = await setup(data);
    await sender.sendAll(data);
    let result: { complete: boolean; data?: Uint8Array } = { complete: false };
    for (const frame of channel.sent) {
      const parsed = parseTransferFrame(frame);
      if (parsed.kind === 'chunk') {
        result = await receiver.accept(parsed.index, parsed.data);
      }
    }
    expect(result.complete).toBe(true);
    expect(result.data).toEqual(data);
  });

  it('receiver rejects tampered chunk ciphertext', async () => {
    const data = utf8Encode('tamper-evident transfer payload '.repeat(4));
    const { channel, sender, receiver } = await setup(data);
    await sender.sendAll(data);
    const first = channel.sent
      .map((f) => parseTransferFrame(f))
      .find((f) => f.kind === 'chunk');
    if (first === undefined || first.kind !== 'chunk') throw new Error('no chunk frame');
    const tampered = first.data.slice();
    tampered[tampered.length - 1] = (tampered[tampered.length - 1] as number) ^ 0x01;
    await expect(receiver.accept(first.index, tampered)).rejects.toThrowError('aead: decryption failed');
  });

  it('receiver rejects out-of-order chunks', async () => {
    const data = new Uint8Array(FT_CHUNK_SIZE + 10).fill(0x42);
    const { channel, sender, receiver } = await setup(data);
    await sender.sendAll(data);
    const chunks = channel.sent
      .map((f) => parseTransferFrame(f))
      .filter((f) => f.kind === 'chunk');
    const second = chunks[1];
    if (second === undefined || second.kind !== 'chunk') throw new Error('no second chunk');
    await expect(receiver.accept(second.index, second.data)).rejects.toThrowError('out-of-order');
  });

  it('receiver rejects a complete file whose hash does not match the header', async () => {
    const data = utf8Encode('short payload');
    const key = await generateMediaKey();
    const hash = await mediaContentHash(data);
    const wrongHash = hash.slice();
    wrongHash[0] = (wrongHash[0] as number) ^ 0xff;
    const count = 1;
    const encrypted = await encryptMediaChunk(key, fileId, wrongHash, 0, count, data);
    // Encrypt under the wrong hash so per-chunk AD verifies against it, but
    // the final BLAKE2b of the plaintext will not match expectedHash...
    // receiver below expects the TRUE hash while chunks were sealed with the
    // wrong one — decryption itself must fail (AD binds contentHash).
    const receiver = new FileTransferReceiver({
      chunkCount: count,
      totalSize: data.length,
      expectedHash: hash,
      decryptChunk: (index, chunk) => decryptMediaChunk(key, fileId, hash, index, count, chunk),
      computeHash: (d) => mediaContentHash(d),
    });
    await expect(receiver.accept(0, encrypted)).rejects.toThrowError('aead: decryption failed');
  });
});

describe('backpressure chunker', () => {
  it('pauses at the high-water mark and resumes on bufferedamountlow', async () => {
    const data = new Uint8Array(FT_CHUNK_SIZE * 6).fill(0x77);
    const channel = new FakeChannel();
    channel.bufferedAmountLowThreshold = 16 * 1024;
    const sends: number[] = [];
    const sender = new FileTransferSender({
      channel,
      fileId: hexToBytes('cd'.repeat(16)),
      encryptChunk: async (_index, chunk) => chunk.slice(), // identity for sizing only
      highWaterBytes: 128 * 1024,
      onProgress: (n) => sends.push(n),
    });

    const done = sender.sendAll(data);
    await tick(30);
    // 128 KiB high-water: at most ~2 full chunks (64 KiB each) queued before pausing.
    expect(channel.sent.length).toBeLessThanOrEqual(3);
    expect(channel.bufferedAmount).toBeGreaterThan(128 * 1024);

    channel.drainTo(0);
    await tick(30);
    channel.drainTo(0);
    await done;
    expect(channel.sent).toHaveLength(6);
    expect(sends[sends.length - 1]).toBe(data.length);
    expect(channel.maxBufferedObserved).toBeLessThanOrEqual(128 * 1024 + FT_CHUNK_SIZE + 64);
  });
});

describe('RtcFileTransferManager waiting/retry states', () => {
  function makeManager() {
    const sentSignals: Array<{ peer: string; subtype: number; payload: Uint8Array }> = [];
    const updates: string[] = [];
    const channels: FakeChannel[] = [];
    const manager = new RtcFileTransferManager({
      ownDeviceIdHex: 'ee'.repeat(16),
      vault: {
        hashData: async (d) => mediaContentHash(d),
        fileTransferInit: async () => ({ fileId: hexToBytes('11'.repeat(16)), key: hexToBytes('22'.repeat(32)) }),
        fileTransferReceiveInit: async () => undefined,
        encryptFileChunk: async (_f, _i, d) => d.slice(),
        decryptFileChunk: async (_f, _i, d) => d.slice(),
        fileTransferEnd: async () => undefined,
        mediaPut: async () => ({ hashHex: 'ff'.repeat(32) }),
      },
      transport: {
        sendRtcSignal: (peer, subtype, payload) => {
          sentSignals.push({ peer, subtype, payload: payload.slice() });
          return bytesToHex(new Uint8Array(16).fill(0x42));
        },
      },
      signaling: {
        encryptSignal: async (_peer, pt) => pt.slice(),
        decryptSignal: async (_peer, outer) => outer.slice(),
      },
      callbacks: {
        onUpdate: (snap) => updates.push(`${snap.transferId}:${snap.state}`),
      },
      peerConnectionFactory: () => {
        const channel = new FakeChannel();
        channels.push(channel);
        const pc: PeerConnectionLike = {
          createDataChannel: () => channel,
          createOffer: async () => ({ type: 'offer', sdp: 'fake-offer' }),
          createAnswer: async () => ({ type: 'answer', sdp: 'fake-answer' }),
          setLocalDescription: async () => undefined,
          setRemoteDescription: async () => undefined,
          addIceCandidate: async () => undefined,
          localDescription: { type: 'offer', sdp: 'fake-offer' },
          close: () => undefined,
          onicecandidate: null,
          ondatachannel: null,
        };
        return pc;
      },
    });
    return { manager, sentSignals, updates, channels };
  }

  it('goes negotiating on offer, back to waiting on UNKNOWN_DEVICE, retries on reconnect', async () => {
    const { manager, sentSignals, updates } = makeManager();
    const transferId = '42'.repeat(16);
    const snap = await manager.startOutgoing({
      peerHex: 'ab'.repeat(16),
      transferId,
      messageId: transferId,
      filename: 'clip.mp4',
      contentType: 'video/mp4',
      data: new Uint8Array(1024),
    });
    expect(snap.state).toBe('negotiating'); // negotiation kicks off immediately
    expect(updates[0]).toBe(`${transferId}:waiting`); // ...after the waiting emit
    await tick(20);
    expect(manager.getSnapshot(transferId)?.state).toBe('negotiating');
    expect(sentSignals.some((s) => s.subtype === RtcSignalSubtype.Offer)).toBe(true);

    // Relay reports the signal's peer as unknown/offline (echoed MsgID 0x42*16).
    manager.handleSignalError('42'.repeat(16), 0x0006);
    expect(manager.getSnapshot(transferId)?.state).toBe('waiting');

    manager.notifyTransportConnected();
    await tick(20);
    expect(manager.getSnapshot(transferId)?.state).toBe('negotiating');
    expect(updates).toContain(`${transferId}:waiting`);

    await manager.cancel(transferId);
    expect(manager.getSnapshot(transferId)?.state).toBe('cancelled');
    manager.close();
  });

  it('clears pending offer correlations when the answer arrives', async () => {
    const { manager, channels } = makeManager();
    const transferId = '44'.repeat(16);
    await manager.startOutgoing({
      peerHex: 'ab'.repeat(16),
      transferId,
      messageId: transferId,
      filename: 'clip.mp4',
      contentType: 'video/mp4',
      data: new Uint8Array(1024),
    });
    await tick(20);
    const internals = manager as unknown as { pendingOffers: Map<string, string> };
    expect(internals.pendingOffers.size).toBe(1);

    const wire = concatBytes(
      hexToBytes('ab'.repeat(16)),
      new Uint8Array([0x01]), // SIGNAL_ROUTE_FILE
      utf8Encode(JSON.stringify({ action: 'answer', transferId, sdp: { type: 'answer', sdp: 'remote' } })),
    );
    await manager.handleSignal(wire);
    expect(internals.pendingOffers.size).toBe(0);
    void channels;
    manager.close();
  });

  it('exposes snapshots for UI progress rendering', async () => {
    const { manager } = makeManager();
    await manager.startOutgoing({
      peerHex: 'ab'.repeat(16),
      transferId: '43'.repeat(16),
      messageId: '43'.repeat(16),
      filename: 'archive.zip',
      contentType: 'application/zip',
      data: new Uint8Array(2048),
    });
    const snap = manager.getSnapshot('43'.repeat(16));
    expect(snap?.filename).toBe('archive.zip');
    expect(snap?.totalSize).toBe(2048);
    expect(concatBytes(new Uint8Array([1]), new Uint8Array([2])).length).toBe(2);
    manager.close();
  });
});
