/**
 * Large-file P2P transfer lane (Prompt 06): WebRTC DataChannels with
 * 64 KiB individually-encrypted chunks, backpressure-aware sending, and
 * full-file BLAKE2b verification before the receiver commits plaintext
 * to the encrypted media store. Files over the small-lane limit NEVER
 * touch the Go relay (RAM mailbox stays for small media + signaling).
 *
 * DataChannel frame layouts (all integers big-endian):
 *   header:  type(0x00) ‖ fileId(16) ‖ key(32) ‖ contentHash(32)
 *            ‖ totalSize u64 ‖ chunkCount u32
 *            ‖ filenameLen u16 ‖ filename ‖ contentTypeLen u16 ‖ contentType
 *   chunk:   type(0x01) ‖ fileId(16) ‖ index u32 ‖ nonce(24)‖ciphertext
 *   complete: type(0x02) ‖ fileId(16)
 *   cancel:   type(0x03) ‖ fileId(16)
 *   media:    type(0x10) ‖ msgId(16) ‖ outerEnvelope   (small-lane fast path)
 *   mediaAck: type(0x11) ‖ msgId(16) ‖ status u8 (0=delivered, 1=rejected)
 *
 * Chunk AEAD (mediaCrypto) binds fileId ‖ index ‖ count ‖ contentHash, so
 * reordering/tampering/splicing fails authentication at the receiver
 * before anything is committed. Signaling (offer/answer/ICE) rides the
 * relay as ratchet-encrypted RTC_SIGNAL payloads (sender hint byte-prefixed
 * because the wire frame has no sender field).
 */

import { bytesToHex, compareBytes, concatBytes, hexToBytes, utf8Encode } from '../crypto/bytes';
import { RtcSignalSubtype } from '../protocol';

export const FT_CHUNK_SIZE = 64 * 1024;
export const FT_FRAME_HEADER = 0x00;
export const FT_FRAME_CHUNK = 0x01;
export const FT_FRAME_COMPLETE = 0x02;
export const FT_FRAME_CANCEL = 0x03;
export const FT_FRAME_MEDIA = 0x10;
export const FT_FRAME_MEDIA_ACK = 0x11;
export const FT_DEFAULT_HIGH_WATER_BYTES = 1024 * 1024;
export const FT_DEFAULT_LOW_WATER_BYTES = 256 * 1024;
/** RTC_SIGNAL app-layer routing byte (after the 16B sender hint): separates file-transfer signals from call signals (Prompt 07) so exactly one manager ratchet-decrypts each payload. */
export const SIGNAL_ROUTE_FILE = 0x01;
export const SIGNAL_ROUTE_CALL = 0x02;
const FT_MAGIC = utf8Encode('NWFT');

export type TransferDirection = 'out' | 'in';
export type TransferState = 'waiting' | 'negotiating' | 'transferring' | 'complete' | 'failed' | 'cancelled';

export interface TransferSnapshot {
  transferId: string;
  peerHex: string;
  direction: TransferDirection;
  state: TransferState;
  filename: string;
  contentType: string;
  totalSize: number;
  sentBytes: number;
  receivedBytes: number;
  messageId: string;
  mediaHash: string | null;
}

export interface TransferChannelLike {
  bufferedAmount: number;
  bufferedAmountLowThreshold: number;
  binaryType: string;
  readyState?: string;
  send(data: Uint8Array): void;
  close(): void;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onclose: ((event: unknown) => void) | null;
  onbufferedamountlow: ((event: unknown) => void) | null;
}

export interface PeerConnectionLike {
  createDataChannel(label: string, init?: { ordered?: boolean }): TransferChannelLike;
  createOffer(): Promise<unknown>;
  createAnswer(): Promise<unknown>;
  setLocalDescription(description?: unknown): Promise<void>;
  setRemoteDescription(description: unknown): Promise<void>;
  addIceCandidate?(candidate: unknown): Promise<void>;
  localDescription: unknown;
  close(): void;
  onicecandidate: ((event: { candidate: unknown }) => void) | null;
  ondatachannel: ((event: { channel: TransferChannelLike }) => void) | null;
}

export function splitChunks(data: Uint8Array, chunkSize: number = FT_CHUNK_SIZE): Uint8Array[] {
  if (!Number.isInteger(chunkSize) || chunkSize < 1) {
    throw new Error('fileTransfer: invalid chunk size');
  }
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < data.length; offset += chunkSize) {
    chunks.push(data.subarray(offset, Math.min(data.length, offset + chunkSize)));
  }
  return chunks;
}

// --- frame codecs -------------------------------------------------------------

class Writer {
  private parts: Uint8Array[] = [];
  bytes(v: Uint8Array): void { this.parts.push(v); }
  u8(v: number): void { this.parts.push(new Uint8Array([v & 0xff])); }
  u16(v: number): void {
    const b = new Uint8Array(2);
    new DataView(b.buffer).setUint16(0, v, false);
    this.parts.push(b);
  }
  u32(v: number): void {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v >>> 0, false);
    this.parts.push(b);
  }
  u64(v: number): void {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(Math.trunc(v)), false);
    this.parts.push(b);
  }
  done(): Uint8Array { return concatBytes(...this.parts); }
}

class Reader {
  private offset = 0;
  constructor(private readonly buf: Uint8Array) {}
  need(n: number): void {
    if (this.buf.length - this.offset < n) throw new Error('fileTransfer frame: truncated');
  }
  take(n: number): Uint8Array {
    this.need(n);
    const out = this.buf.slice(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }
  u8(): number { this.need(1); const v = this.buf[this.offset] ?? 0; this.offset += 1; return v; }
  u16(): number {
    this.need(2);
    const v = new DataView(this.buf.buffer, this.buf.byteOffset + this.offset, 2).getUint16(0, false);
    this.offset += 2;
    return v;
  }
  u32(): number {
    this.need(4);
    const v = new DataView(this.buf.buffer, this.buf.byteOffset + this.offset, 4).getUint32(0, false);
    this.offset += 4;
    return v;
  }
  u64(): number {
    this.need(8);
    const v = new DataView(this.buf.buffer, this.buf.byteOffset + this.offset, 8).getBigUint64(0, false);
    this.offset += 8;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('fileTransfer frame: size too large');
    return Number(v);
  }
  get remaining(): number { return this.buf.length - this.offset; }
}

export interface FileHeaderFrame {
  fileId: Uint8Array;
  key: Uint8Array;
  contentHash: Uint8Array;
  totalSize: number;
  chunkCount: number;
  filename: string;
  contentType: string;
}

export function encodeHeaderFrame(header: FileHeaderFrame): Uint8Array {
  const filename = utf8Encode(header.filename.slice(0, 255));
  const contentType = utf8Encode(header.contentType.slice(0, 128));
  const w = new Writer();
  w.bytes(FT_MAGIC);
  w.u8(FT_FRAME_HEADER);
  w.bytes(header.fileId);
  w.bytes(header.key);
  w.bytes(header.contentHash);
  w.u64(header.totalSize);
  w.u32(header.chunkCount);
  w.u16(filename.length);
  w.bytes(filename);
  w.u16(contentType.length);
  w.bytes(contentType);
  return w.done();
}

export type ParsedTransferFrame =
  | ({ kind: 'header' } & FileHeaderFrame)
  | { kind: 'chunk'; fileId: Uint8Array; index: number; data: Uint8Array }
  | { kind: 'complete' | 'cancel'; fileId: Uint8Array }
  | { kind: 'media'; msgId: Uint8Array; data: Uint8Array }
  | { kind: 'mediaAck'; msgId: Uint8Array; delivered: boolean };

export function parseTransferFrame(bytes: Uint8Array): ParsedTransferFrame {
  if (bytes.length >= 4 && bytes.subarray(0, 4).every((b, i) => b === FT_MAGIC[i])) {
    const r = new Reader(bytes.subarray(4));
    if (r.u8() !== FT_FRAME_HEADER) throw new Error('fileTransfer frame: unknown header type');
    const fileId = r.take(16);
    const key = r.take(32);
    const contentHash = r.take(32);
    const totalSize = r.u64();
    const chunkCount = r.u32();
    const filename = new TextDecoder('utf-8', { fatal: true }).decode(r.take(r.u16()));
    const contentType = new TextDecoder('utf-8', { fatal: true }).decode(r.take(r.u16()));
    if (r.remaining !== 0) throw new Error('fileTransfer frame: trailing bytes');
    return { kind: 'header', fileId, key, contentHash, totalSize, chunkCount, filename, contentType };
  }
  if (bytes.length < 1) throw new Error('fileTransfer frame: truncated');
  const type = bytes[0] ?? 0;
  const r = new Reader(bytes);
  r.u8();
  switch (type) {
    case FT_FRAME_CHUNK: {
      const fileId = r.take(16);
      const index = r.u32();
      const data = r.take(r.remaining);
      if (data.length < 40) throw new Error('fileTransfer frame: chunk too short');
      return { kind: 'chunk', fileId, index, data };
    }
    case FT_FRAME_COMPLETE:
    case FT_FRAME_CANCEL: {
      const fileId = r.take(16);
      if (r.remaining !== 0) throw new Error('fileTransfer frame: trailing bytes');
      return { kind: type === FT_FRAME_COMPLETE ? 'complete' : 'cancel', fileId };
    }
    case FT_FRAME_MEDIA: {
      const msgId = r.take(16);
      const data = r.take(r.remaining);
      if (data.length === 0) throw new Error('fileTransfer frame: empty media payload');
      return { kind: 'media', msgId, data };
    }
    case FT_FRAME_MEDIA_ACK: {
      const msgId = r.take(16);
      const status = r.u8();
      if (r.remaining !== 0 || (status !== 0 && status !== 1)) {
        throw new Error('fileTransfer frame: invalid media ack');
      }
      return { kind: 'mediaAck', msgId, delivered: status === 0 };
    }
    default:
      throw new Error('fileTransfer frame: unknown type');
  }
}

export function encodeChunkFrame(fileId: Uint8Array, index: number, chunk: Uint8Array): Uint8Array {
  const w = new Writer();
  w.u8(FT_FRAME_CHUNK);
  w.bytes(fileId);
  w.u32(index);
  w.bytes(chunk);
  return w.done();
}

export function encodeSimpleFrame(type: typeof FT_FRAME_COMPLETE | typeof FT_FRAME_CANCEL, fileId: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([type]), fileId);
}

export function encodeMediaFrame(msgId: Uint8Array, outerEnvelope: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([FT_FRAME_MEDIA]), msgId, outerEnvelope);
}

export function encodeMediaAckFrame(msgId: Uint8Array, delivered: boolean): Uint8Array {
  return concatBytes(new Uint8Array([FT_FRAME_MEDIA_ACK]), msgId, new Uint8Array([delivered ? 0 : 1]));
}

// --- sender / receiver cores ----------------------------------------------------

export interface FileTransferSenderOptions {
  channel: TransferChannelLike;
  fileId: Uint8Array;
  encryptChunk: (index: number, data: Uint8Array) => Promise<Uint8Array>;
  highWaterBytes?: number;
  onProgress?: (sentBytes: number) => void;
}

export class FileTransferSender {
  sentBytes = 0;

  constructor(private readonly options: FileTransferSenderOptions) {}

  private async waitForDrain(): Promise<void> {
    const channel = this.options.channel;
    const low = channel.bufferedAmountLowThreshold > 0 ? channel.bufferedAmountLowThreshold : FT_DEFAULT_LOW_WATER_BYTES;
    if (channel.bufferedAmount <= low) return;
    await new Promise<void>((resolve) => {
      let finished = false;
      const previous = channel.onbufferedamountlow;
      const cleanup = (): void => {
        clearInterval(interval);
        if (channel.onbufferedamountlow === handler) {
          channel.onbufferedamountlow = previous;
        }
      };
      const finish = (): void => {
        if (finished) return;
        finished = true;
        cleanup();
        resolve();
      };
      const handler = (event: unknown): void => {
        previous?.call(channel, event);
        finish();
      };
      const interval = setInterval(() => {
        if (channel.bufferedAmount <= low) finish();
      }, 25);
      channel.onbufferedamountlow = handler;
    });
  }

  async sendAll(data: Uint8Array, shouldCancel?: () => boolean): Promise<void> {
    const highWater = this.options.highWaterBytes ?? FT_DEFAULT_HIGH_WATER_BYTES;
    const chunks = splitChunks(data);
    for (let i = 0; i < chunks.length; i++) {
      if (shouldCancel?.() === true) {
        throw new Error('fileTransfer: cancelled');
      }
      if (this.options.channel.bufferedAmount > highWater) {
        await this.waitForDrain();
      }
      const chunk = chunks[i] as Uint8Array;
      const encrypted = await this.options.encryptChunk(i, chunk);
      if (shouldCancel?.() === true) {
        throw new Error('fileTransfer: cancelled');
      }
      this.options.channel.send(encodeChunkFrame(this.options.fileId, i, encrypted));
      this.sentBytes += chunk.length;
      this.options.onProgress?.(this.sentBytes);
    }
  }
}

export interface FileTransferReceiverOptions {
  chunkCount: number;
  totalSize: number;
  expectedHash: Uint8Array;
  decryptChunk: (index: number, chunk: Uint8Array) => Promise<Uint8Array>;
  computeHash: (data: Uint8Array) => Promise<Uint8Array>;
  onProgress?: (receivedBytes: number) => void;
}

export class FileTransferReceiver {
  receivedBytes = 0;
  private expectedIndex = 0;
  private parts: Uint8Array[] = [];

  constructor(private readonly options: FileTransferReceiverOptions) {}

  get complete(): boolean {
    return this.expectedIndex >= this.options.chunkCount && this.options.chunkCount > 0;
  }

  discard(): void {
    this.parts = [];
    this.receivedBytes = 0;
    this.expectedIndex = 0;
  }

  async accept(index: number, chunk: Uint8Array): Promise<{ complete: boolean; data?: Uint8Array }> {
    if (index !== this.expectedIndex) {
      throw new Error(`fileTransfer: out-of-order chunk ${index}, expected ${this.expectedIndex}`);
    }
    if (index >= this.options.chunkCount) {
      throw new Error('fileTransfer: chunk index beyond declared count');
    }
    const plaintext = await this.options.decryptChunk(index, chunk);
    this.parts.push(plaintext);
    this.receivedBytes += plaintext.length;
    this.expectedIndex += 1;
    this.options.onProgress?.(this.receivedBytes);
    if (this.expectedIndex < this.options.chunkCount) {
      return { complete: false };
    }
    const data = concatBytes(...this.parts);
    if (data.length !== this.options.totalSize) {
      throw new Error('fileTransfer: reassembled size mismatch');
    }
    const actualHash = await this.options.computeHash(data);
    if (compareBytes(actualHash, this.options.expectedHash) !== 0) {
      throw new Error('fileTransfer: content hash mismatch');
    }
    this.parts = [];
    return { complete: true, data };
  }
}

// --- manager -------------------------------------------------------------------

export interface FileTransferVaultLike {
  hashData(data: Uint8Array): Promise<Uint8Array>;
  fileTransferInit(contentHash: Uint8Array, chunkCount: number): Promise<{ fileId: Uint8Array; key: Uint8Array }>;
  fileTransferReceiveInit(input: { fileId: Uint8Array; key: Uint8Array; contentHash: Uint8Array; chunkCount: number }): Promise<void>;
  encryptFileChunk(fileId: Uint8Array, index: number, data: Uint8Array): Promise<Uint8Array>;
  decryptFileChunk(fileId: Uint8Array, index: number, chunk: Uint8Array): Promise<Uint8Array>;
  fileTransferEnd(fileId: Uint8Array): Promise<void>;
  mediaPut(data: Uint8Array): Promise<{ hashHex: string }>;
}

export interface FileTransferSignalingLike {
  encryptSignal(peerDeviceIdHex: string, plaintext: Uint8Array): Promise<Uint8Array>;
  decryptSignal(peerDeviceIdHex: string, outer: Uint8Array): Promise<Uint8Array>;
}

export interface FileTransferTransportLike {
  sendRtcSignal(targetDeviceIdHex: string, subtype: RtcSignalSubtype, encryptedPayload: Uint8Array): string | null;
}

export interface FileTransferManagerCallbacks {
  onUpdate: (snapshot: TransferSnapshot) => void;
  onMediaFrame?: (peerHex: string, msgId: Uint8Array, outerEnvelope: Uint8Array) => Promise<'delivered' | 'rejected'>;
  onMediaAck?: (peerHex: string, msgId: Uint8Array, status: 'DELIVERED' | 'REJECTED') => void;
}

export interface FileTransferManagerDeps {
  vault: FileTransferVaultLike;
  transport: FileTransferTransportLike;
  signaling: FileTransferSignalingLike;
  ownDeviceIdHex: string;
  callbacks: FileTransferManagerCallbacks;
  peerConnectionFactory?: () => PeerConnectionLike;
  iceServers?: RTCIceServer[];
}

interface ActiveTransfer {
  snapshot: TransferSnapshot;
  data?: Uint8Array;
  pc?: PeerConnectionLike;
  channel?: TransferChannelLike;
  channelOpen: boolean;
  fileId?: Uint8Array;
  receiver?: FileTransferReceiver;
  streaming: boolean;
  cancelled: boolean;
  retryTimer?: ReturnType<typeof setTimeout>;
}

type SignalMessage =
  | { action: 'offer'; transferId: string; filename: string; contentType: string; totalSize: number; sdp: unknown }
  | { action: 'answer'; transferId: string; sdp: unknown }
  | { action: 'ice'; transferId: string; candidate: unknown }
  | { action: 'cancel'; transferId: string };

function serializeCandidate(candidate: unknown): unknown {
  if (candidate === null || candidate === undefined) return null;
  const record = candidate as Record<string, unknown>;
  const pick = (key: string): unknown => record[key];
  const viaToJson = typeof record['toJSON'] === 'function'
    ? (record['toJSON'] as () => unknown).call(candidate)
    : null;
  if (viaToJson !== null && typeof viaToJson === 'object') {
    return viaToJson;
  }
  return {
    candidate: pick('candidate') ?? '',
    sdpMid: pick('sdpMid') ?? null,
    sdpMLineIndex: pick('sdpMLineIndex') ?? null,
    usernameFragment: pick('usernameFragment') ?? null,
  };
}

export class RtcFileTransferManager {
  private readonly transfers = new Map<string, ActiveTransfer>();
  private readonly pendingOffers = new Map<string, string>();
  private readonly ownDeviceId: Uint8Array;

  constructor(private readonly deps: FileTransferManagerDeps) {
    this.ownDeviceId = hexToBytes(deps.ownDeviceIdHex);
  }

  getSnapshot(transferId: string): TransferSnapshot | null {
    const t = this.transfers.get(transferId);
    return t === undefined ? null : { ...t.snapshot };
  }

  listSnapshots(): TransferSnapshot[] {
    return [...this.transfers.values()].map((t) => ({ ...t.snapshot }));
  }

  private emit(t: ActiveTransfer): void {
    this.deps.callbacks.onUpdate({ ...t.snapshot });
  }

  private setState(t: ActiveTransfer, state: TransferState): void {
    t.snapshot.state = state;
    this.emit(t);
  }

  private peerConnectionFactory(): PeerConnectionLike {
    if (this.deps.peerConnectionFactory !== undefined) {
      return this.deps.peerConnectionFactory();
    }
    const iceServers = this.deps.iceServers ?? [{ urls: 'stun:stun.l.google.com:19302' }];
    return new RTCPeerConnection({ iceServers }) as unknown as PeerConnectionLike;
  }

  private cleanupPc(t: ActiveTransfer): void {
    if (t.retryTimer !== undefined) {
      clearTimeout(t.retryTimer);
      t.retryTimer = undefined;
    }
    try {
      t.pc?.close();
    } catch {
      // already closed
    }
    t.pc = undefined;
    t.channel = undefined;
    t.channelOpen = false;
  }

  private async endVaultSession(t: ActiveTransfer): Promise<void> {
    if (t.fileId !== undefined) {
      const fileId = t.fileId;
      t.fileId = undefined;
      await this.deps.vault.fileTransferEnd(fileId).catch(() => undefined);
    }
  }

  private async sendSignal(
    peerHex: string,
    message: SignalMessage,
    subtype: RtcSignalSubtype,
  ): Promise<string | null> {
    const outer = await this.deps.signaling.encryptSignal(peerHex, utf8Encode(JSON.stringify(message)));
    const wire = concatBytes(this.ownDeviceId, new Uint8Array([SIGNAL_ROUTE_FILE]), outer);
    return this.deps.transport.sendRtcSignal(peerHex, subtype, wire);
  }

  /** Begin (or restart) an outgoing transfer; resolves once registered. */
  async startOutgoing(input: {
    peerHex: string;
    transferId: string;
    messageId: string;
    filename: string;
    contentType: string;
    data: Uint8Array;
  }): Promise<TransferSnapshot> {
    let t = this.transfers.get(input.transferId);
    if (t !== undefined) {
      this.cleanupPc(t);
      t.data = input.data;
      t.cancelled = false;
      t.snapshot = {
        ...t.snapshot,
        peerHex: input.peerHex,
        filename: input.filename,
        contentType: input.contentType,
        totalSize: input.data.length,
        state: 'waiting',
        sentBytes: 0,
        mediaHash: t.snapshot.mediaHash,
      };
    } else {
      t = {
        snapshot: {
          transferId: input.transferId,
          peerHex: input.peerHex,
          direction: 'out',
          state: 'waiting',
          filename: input.filename,
          contentType: input.contentType,
          totalSize: input.data.length,
          sentBytes: 0,
          receivedBytes: 0,
          messageId: input.messageId,
          mediaHash: null,
        },
        data: input.data,
        channelOpen: false,
        streaming: false,
        cancelled: false,
      };
      this.transfers.set(input.transferId, t);
    }
    this.emit(t);
    void this.negotiate(t).catch(() => {
      if (t !== undefined && t.snapshot.state !== 'cancelled') {
        this.setState(t, 'waiting');
      }
    });
    return { ...t.snapshot };
  }

  async retry(transferId: string): Promise<void> {
    const t = this.transfers.get(transferId);
    if (t === undefined || t.snapshot.direction !== 'out' || t.data === undefined) return;
    if (t.snapshot.state === 'complete') return;
    t.cancelled = false;
    t.snapshot.sentBytes = 0;
    this.cleanupPc(t);
    this.setState(t, 'waiting');
    await this.negotiate(t).catch(() => this.setState(t, 'waiting'));
  }

  async cancel(transferId: string): Promise<void> {
    const t = this.transfers.get(transferId);
    if (t === undefined) return;
    t.cancelled = true;
    const wasState = t.snapshot.state;
    this.clearPendingOffers(transferId);
    this.setState(t, 'cancelled');
    t.receiver?.discard();
    t.receiver = undefined;
    if (t.channelOpen && t.channel !== undefined && t.fileId !== undefined) {
      try {
        t.channel.send(encodeSimpleFrame(FT_FRAME_CANCEL, t.fileId));
      } catch {
        // channel dying anyway
      }
    } else if (wasState === 'negotiating' || wasState === 'waiting') {
      void this.sendSignal(
        t.snapshot.peerHex,
        { action: 'cancel', transferId },
        RtcSignalSubtype.Hangup,
      ).catch(() => undefined);
    }
    this.cleanupPc(t);
    await this.endVaultSession(t);
  }

  notifyTransportConnected(): void {
    for (const t of this.transfers.values()) {
      if (t.snapshot.direction === 'out' && t.snapshot.state === 'waiting' && t.data !== undefined && !t.cancelled) {
        void this.negotiate(t).catch(() => this.setState(t, 'waiting'));
      }
    }
  }

  notifyPeerActive(peerHex: string): void {
    for (const t of this.transfers.values()) {
      if (
        t.snapshot.direction === 'out'
        && t.snapshot.state === 'waiting'
        && t.snapshot.peerHex === peerHex
        && t.data !== undefined
        && !t.cancelled
      ) {
        void this.negotiate(t).catch(() => this.setState(t, 'waiting'));
      }
    }
  }

  /** Relay UNKNOWN_DEVICE error echo for one of our offer signals → back to waiting. */
  handleSignalError(msgIdHex: string, code: number): void {
    const transferId = this.pendingOffers.get(msgIdHex);
    if (transferId === undefined) return;
    this.pendingOffers.delete(msgIdHex);
    if (code !== 0x0006) return; // UNKNOWN_DEVICE only
    const t = this.transfers.get(transferId);
    if (t !== undefined && t.snapshot.state === 'negotiating') {
      this.cleanupPc(t);
      this.setState(t, 'waiting');
    }
  }

  async handleSignal(payloadWire: Uint8Array): Promise<void> {
    if (payloadWire.length <= 17) return;
    if ((payloadWire[16] ?? 0) !== SIGNAL_ROUTE_FILE) return; // routed elsewhere (calls)
    const senderHex = bytesToHex(payloadWire.subarray(0, 16));
    const outer = payloadWire.subarray(17);
    let plaintext: Uint8Array;
    try {
      plaintext = await this.deps.signaling.decryptSignal(senderHex, outer);
    } catch {
      return;
    }
    let message: SignalMessage;
    try {
      message = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext)) as SignalMessage;
    } catch {
      return;
    }
    switch (message.action) {
      case 'offer':
        await this.handleOffer(senderHex, message);
        return;
      case 'answer': {
        const t = this.transfers.get(message.transferId);
        this.clearPendingOffers(message.transferId);
        if (t?.pc !== undefined) {
          await t.pc.setRemoteDescription(message.sdp).catch(() => undefined);
          this.clearRetry(t);
        }
        return;
      }
      case 'ice': {
        const t = this.transfers.get(message.transferId);
        await t?.pc?.addIceCandidate?.(message.candidate).catch(() => undefined);
        return;
      }
      case 'cancel': {
        const t = this.transfers.get(message.transferId);
        if (t !== undefined && t.snapshot.state !== 'complete') {
          t.cancelled = true;
          t.receiver?.discard();
          t.receiver = undefined;
          this.cleanupPc(t);
          void this.endVaultSession(t);
          this.setState(t, 'cancelled');
        }
        return;
      }
      default:
        return;
    }
  }

  private clearPendingOffers(transferId: string): void {
    for (const [msgIdHex, id] of [...this.pendingOffers.entries()]) {
      if (id === transferId) {
        this.pendingOffers.delete(msgIdHex);
      }
    }
  }

  private clearRetry(t: ActiveTransfer): void {
    if (t.retryTimer !== undefined) {
      clearTimeout(t.retryTimer);
      t.retryTimer = undefined;
    }
  }

  /** Opportunistic small-media fast lane over any open file channel to the peer. */
  async sendMedia(peerHex: string, msgId: Uint8Array, outerEnvelope: Uint8Array): Promise<boolean> {
    for (const t of this.transfers.values()) {
      if (t.snapshot.peerHex !== peerHex) continue;
      if (!t.channelOpen || t.channel === undefined) continue;
      try {
        t.channel.send(encodeMediaFrame(msgId, outerEnvelope));
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  close(): void {
    for (const t of this.transfers.values()) {
      t.cancelled = true;
      this.cleanupPc(t);
      void this.endVaultSession(t);
    }
    this.pendingOffers.clear();
  }

  private async negotiate(t: ActiveTransfer): Promise<void> {
    if (t.cancelled || t.snapshot.state === 'complete' || t.snapshot.state === 'cancelled') return;
    this.clearPendingOffers(t.snapshot.transferId);
    // One live PC per peer: retire any previous (completed) channel to them.
    for (const other of this.transfers.values()) {
      if (other !== t && other.snapshot.peerHex === t.snapshot.peerHex) {
        this.cleanupPc(other);
      }
    }
    this.cleanupPc(t);
    this.setState(t, 'negotiating');
    const pc = this.peerConnectionFactory();
    t.pc = pc;
    pc.onicecandidate = (event) => {
      const candidate = serializeCandidate(event.candidate);
      if (candidate !== null) {
        void this.sendSignal(
          t.snapshot.peerHex,
          { action: 'ice', transferId: t.snapshot.transferId, candidate },
          RtcSignalSubtype.IceCandidate,
        ).catch(() => undefined);
      }
    };
    const channel = pc.createDataChannel('nullwire-files', { ordered: true });
    this.setupChannel(t, channel);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const msgIdHex = await this.sendSignal(
      t.snapshot.peerHex,
      {
        action: 'offer',
        transferId: t.snapshot.transferId,
        filename: t.snapshot.filename,
        contentType: t.snapshot.contentType,
        totalSize: t.snapshot.totalSize,
        sdp: pc.localDescription,
      },
      RtcSignalSubtype.Offer,
    );
    if (msgIdHex === null) {
      // Transport not connected (or invalid peer): stay waiting, retry on reconnect.
      this.cleanupPc(t);
      this.setState(t, 'waiting');
      return;
    }
    this.pendingOffers.set(msgIdHex, t.snapshot.transferId);
    this.clearRetry(t);
    t.retryTimer = setTimeout(() => {
      if (t.snapshot.state === 'negotiating' && !t.cancelled) {
        this.cleanupPc(t);
        void this.negotiate(t).catch(() => this.setState(t, 'waiting'));
      }
    }, 25_000);
  }

  private async handleOffer(
    senderHex: string,
    message: Extract<SignalMessage, { action: 'offer' }>,
  ): Promise<void> {
    if (typeof message.transferId !== 'string' || message.transferId.length === 0) return;
    const existing = this.transfers.get(message.transferId);
    if (existing !== undefined) {
      if (existing.snapshot.state === 'complete' || existing.snapshot.state === 'cancelled') return;
      if (existing.snapshot.state === 'transferring') return; // duplicate offer mid-stream
      this.cleanupPc(existing);
    }
    const t: ActiveTransfer = existing ?? {
      snapshot: {
        transferId: message.transferId,
        peerHex: senderHex,
        direction: 'in',
        state: 'negotiating',
        filename: typeof message.filename === 'string' ? message.filename.slice(0, 255) : 'file',
        contentType: typeof message.contentType === 'string' ? message.contentType.slice(0, 128) : 'application/octet-stream',
        totalSize: typeof message.totalSize === 'number' && message.totalSize >= 0 ? Math.trunc(message.totalSize) : 0,
        sentBytes: 0,
        receivedBytes: 0,
        messageId: message.transferId,
        mediaHash: null,
      },
      channelOpen: false,
      streaming: false,
      cancelled: false,
    };
    if (existing === undefined) {
      this.transfers.set(message.transferId, t);
    }
    // Retire any older live PC to this peer.
    for (const other of this.transfers.values()) {
      if (other !== t && other.snapshot.peerHex === senderHex) {
        this.cleanupPc(other);
      }
    }
    this.setState(t, 'negotiating');
    const pc = this.peerConnectionFactory();
    t.pc = pc;
    pc.onicecandidate = (event) => {
      const candidate = serializeCandidate(event.candidate);
      if (candidate !== null) {
        void this.sendSignal(
          senderHex,
          { action: 'ice', transferId: t.snapshot.transferId, candidate },
          RtcSignalSubtype.IceCandidate,
        ).catch(() => undefined);
      }
    };
    pc.ondatachannel = (event) => {
      this.setupChannel(t, event.channel);
    };
    try {
      await pc.setRemoteDescription(message.sdp);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await this.sendSignal(
        senderHex,
        { action: 'answer', transferId: t.snapshot.transferId, sdp: pc.localDescription },
        RtcSignalSubtype.Answer,
      );
    } catch {
      this.setState(t, 'failed');
    }
  }

  private setupChannel(t: ActiveTransfer, channel: TransferChannelLike): void {
    t.channel = channel;
    try {
      channel.binaryType = 'arraybuffer';
    } catch {
      // read-only in some embeddings
    }
    channel.bufferedAmountLowThreshold = FT_DEFAULT_LOW_WATER_BYTES;
    channel.onopen = () => {
      t.channelOpen = true;
      this.clearRetry(t);
      this.clearPendingOffers(t.snapshot.transferId);
      if (t.snapshot.direction === 'out' && t.data !== undefined) {
        void this.streamOutgoing(t);
      }
    };
    channel.onclose = () => {
      t.channelOpen = false;
      if (t.snapshot.state === 'transferring' || t.snapshot.state === 'negotiating') {
        if (t.snapshot.direction === 'out') {
          this.setState(t, 'waiting');
        } else {
          this.setState(t, 'failed');
        }
      }
    };
    channel.onmessage = (event) => {
      void this.handleChannelMessage(t, event.data);
    };
  }

  private async streamOutgoing(t: ActiveTransfer): Promise<void> {
    if (t.streaming || t.data === undefined || t.channel === undefined) return;
    t.streaming = true;
    this.setState(t, 'transferring');
    try {
      const data = t.data;
      const hash = await this.deps.vault.hashData(data);
      const chunkCount = Math.ceil(data.length / FT_CHUNK_SIZE);
      const init = await this.deps.vault.fileTransferInit(hash, chunkCount);
      t.fileId = init.fileId;
      const channel = t.channel;
      if (channel === undefined || t.cancelled) return;
      channel.send(encodeHeaderFrame({
        fileId: init.fileId,
        key: init.key,
        contentHash: hash,
        totalSize: data.length,
        chunkCount,
        filename: t.snapshot.filename,
        contentType: t.snapshot.contentType,
      }));
      const sender = new FileTransferSender({
        channel,
        fileId: init.fileId,
        encryptChunk: (index, chunk) => this.deps.vault.encryptFileChunk(init.fileId, index, chunk),
        onProgress: (sent) => {
          t.snapshot.sentBytes = sent;
          this.emit(t);
        },
      });
      await sender.sendAll(data, () => t.cancelled);
      if (t.cancelled) return;
      channel.send(encodeSimpleFrame(FT_FRAME_COMPLETE, init.fileId));
      // Remains 'transferring' until the receiver's complete frame verifies.
    } catch (error) {
      if (!t.cancelled && !(error instanceof Error && error.message.includes('cancelled'))) {
        this.setState(t, 'waiting');
      }
    } finally {
      t.streaming = false;
    }
  }

  private async handleChannelMessage(t: ActiveTransfer, raw: unknown): Promise<void> {
    let bytes: Uint8Array;
    if (raw instanceof ArrayBuffer) {
      bytes = new Uint8Array(raw);
    } else if (raw instanceof Uint8Array) {
      bytes = raw;
    } else if (typeof Blob !== 'undefined' && raw instanceof Blob) {
      bytes = new Uint8Array(await raw.arrayBuffer());
    } else {
      return;
    }
    let frame: ParsedTransferFrame;
    try {
      frame = parseTransferFrame(bytes);
    } catch {
      return;
    }
    switch (frame.kind) {
      case 'header': {
        if (t.snapshot.direction !== 'in') return;
        try {
          await this.deps.vault.fileTransferReceiveInit({
            fileId: frame.fileId,
            key: frame.key,
            contentHash: frame.contentHash,
            chunkCount: frame.chunkCount,
          });
        } catch {
          this.setState(t, 'failed');
          return;
        }
        t.fileId = frame.fileId;
        t.snapshot.filename = frame.filename;
        t.snapshot.contentType = frame.contentType;
        t.snapshot.totalSize = frame.totalSize;
        t.receiver = new FileTransferReceiver({
          chunkCount: frame.chunkCount,
          totalSize: frame.totalSize,
          expectedHash: frame.contentHash,
          decryptChunk: (index, chunk) => this.deps.vault.decryptFileChunk(frame.fileId, index, chunk),
          computeHash: (data) => this.deps.vault.hashData(data),
          onProgress: (received) => {
            t.snapshot.receivedBytes = received;
            this.emit(t);
          },
        });
        this.setState(t, 'transferring');
        return;
      }
      case 'chunk': {
        if (t.receiver === undefined || t.fileId === undefined) return;
        if (compareBytes(frame.fileId, t.fileId) !== 0) return;
        try {
          const result = await t.receiver.accept(frame.index, frame.data);
          if (result.complete && result.data !== undefined) {
            const stored = await this.deps.vault.mediaPut(result.data);
            t.snapshot.mediaHash = stored.hashHex;
            t.snapshot.receivedBytes = t.snapshot.totalSize;
            this.setState(t, 'complete');
            try {
              t.channel?.send(encodeSimpleFrame(FT_FRAME_COMPLETE, frame.fileId));
            } catch {
              // sender will reconcile via retry/state
            }
            await this.endVaultSession(t);
          }
        } catch {
          t.receiver.discard();
          t.receiver = undefined;
          this.setState(t, 'failed');
          await this.endVaultSession(t);
        }
        return;
      }
      case 'complete': {
        if (t.snapshot.direction === 'out' && t.snapshot.state !== 'cancelled') {
          this.setState(t, 'complete');
          await this.endVaultSession(t);
        }
        return;
      }
      case 'cancel': {
        if (t.snapshot.state !== 'complete') {
          t.cancelled = true;
          t.receiver?.discard();
          t.receiver = undefined;
          this.cleanupPc(t);
          await this.endVaultSession(t);
          this.setState(t, 'cancelled');
        }
        return;
      }
      case 'media': {
        const result = await this.deps.callbacks.onMediaFrame?.(t.snapshot.peerHex, frame.msgId, frame.data) ?? 'rejected';
        try {
          t.channel?.send(encodeMediaAckFrame(frame.msgId, result === 'delivered'));
        } catch {
          // channel closing
        }
        return;
      }
      case 'mediaAck': {
        this.deps.callbacks.onMediaAck?.(
          t.snapshot.peerHex,
          frame.msgId,
          frame.delivered ? 'DELIVERED' : 'REJECTED',
        );
        return;
      }
    }
  }
}
