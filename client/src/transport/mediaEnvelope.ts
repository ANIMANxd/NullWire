/**
 * Small-media wire formats (Prompt 06, dual-lane delivery).
 *
 * A small-media message (compressed image / voice note / file ≤ 1.8 MB)
 * travels as: outer envelope (Prompt 05, media flag set) wrapping a
 * media wire, which is:
 *
 *   u32BE headerEnvelopeLen ‖ headerEnvelope ‖ u16BE chunkCount
 *     ‖ per chunk: u32BE chunkLen ‖ chunk (nonce(24) ‖ ciphertext)
 *
 * `headerEnvelope` is a Double Ratchet envelope (produced/consumed inside
 * the vault worker) whose plaintext is the binary media header below —
 * it carries the random per-file media key, so the key itself only ever
 * travels ratchet-encrypted. Chunks are mediaCrypto chunks (Promp​t 03):
 * AD binds fileId ‖ index ‖ count ‖ contentHash.
 *
 * Media header plaintext layout (all BE):
 *   magic "NWMD" ‖ version u8 ‖ kind u8 (1=image, 2=voice, 3=file)
 *   ‖ fileId(16) ‖ key(32) ‖ contentHash(32)
 *   ‖ totalSize u32 ‖ chunkCount u32
 *   ‖ filenameLen u16 ‖ filename ‖ contentTypeLen u16 ‖ contentType
 *   ‖ width u32 ‖ height u32 ‖ durationMs u32
 *   ‖ peaksCount u16 ‖ peaks (u8 each, 0..255 scaled)
 *   ‖ thumbnailLen u32 ‖ thumbnail bytes (0 = none)
 *   [v2 routing, Prompt 09] flags u8 (bit0 groupId, bit1 senderUserId,
 *     bit2 peerUserId) ‖ present 16-byte ids in that order ‖ mid(16, 0 = none)
 *   [v3 additions] flags bit3 senderDisplayName (u16 len ‖ utf8, ≤40 chars),
 *     bit4 replyToId (16 bytes) — both inside the ratchet-encrypted header,
 *     so display names / reply links never touch the wire protocol.
 * Decoders accept v1 (no routing trailer), v2, and v3.
 */

import { assertLength, bytesToHex, concatBytes, hexToBytes, utf8Encode } from '../crypto/bytes';

export type MediaKindName = 'image' | 'voice' | 'file';

const KIND_TO_BYTE: Record<MediaKindName, number> = { image: 1, voice: 2, file: 3 };
const BYTE_TO_KIND: Record<number, MediaKindName> = { 1: 'image', 2: 'voice', 3: 'file' };
const MAGIC = utf8Encode('NWMD');
export const MEDIA_HEADER_VERSION = 3;
const MEDIA_HEADER_VERSION_1 = 1;
export const MEDIA_HEADER_VERSION_2 = 2;
export const MAX_PEAKS = 2048;

export interface MediaHeaderMeta {
  kind: MediaKindName;
  filename: string;
  contentType: string;
  width: number;
  height: number;
  durationMs: number;
  /** Voice waveform amplitudes, 0..1 floats (stored scaled to u8). */
  peaks: number[];
  /** Prompt 09 routing (fan-out/group/self-sync attribution), hex ids. */
  groupIdHex?: string;
  senderUserIdHex?: string;
  peerUserIdHex?: string;
  midHex?: string;
  /** Sender's self-chosen display name (v3, encrypted header only). */
  senderDisplayName?: string;
  /** Message this media replies to, hex id (v3, encrypted header only). */
  replyToIdHex?: string;
}

function routingIdBytes(value: string | undefined, field: string): Uint8Array | null {
  if (value === undefined) return null;
  let bytes: Uint8Array;
  try {
    bytes = hexToBytes(value);
  } catch {
    throw new Error(`media header: invalid ${field}`);
  }
  assertLength(bytes, 16, field);
  return bytes;
}

export interface MediaHeader extends MediaHeaderMeta {
  fileId: Uint8Array;
  key: Uint8Array;
  contentHash: Uint8Array;
  totalSize: number;
  chunkCount: number;
  thumbnail: Uint8Array | null;
}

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
  done(): Uint8Array { return concatBytes(...this.parts); }
}

class Reader {
  private offset = 0;
  constructor(private readonly buf: Uint8Array) {}
  need(n: number): void {
    if (this.buf.length - this.offset < n) throw new Error('media header: truncated');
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
  get remaining(): number { return this.buf.length - this.offset; }
  finish(): void {
    if (this.remaining !== 0) throw new Error('media header: trailing bytes');
  }
}

function clampU32(value: number): number {
  if (!Number.isFinite(value) || value < 0) return 0;
  return Math.min(0xffffffff, Math.trunc(value));
}

export function encodeMediaHeader(header: MediaHeader): Uint8Array {
  assertLength(header.fileId, 16, 'fileId');
  assertLength(header.key, 32, 'media key');
  assertLength(header.contentHash, 32, 'contentHash');
  const filename = utf8Encode(header.filename.slice(0, 255));
  const contentType = utf8Encode(header.contentType.slice(0, 128));
  const peaks = header.peaks.slice(0, MAX_PEAKS).map((p) => {
    const clamped = Number.isFinite(p) ? Math.max(0, Math.min(1, p)) : 0;
    return Math.round(clamped * 255);
  });
  const w = new Writer();
  w.bytes(MAGIC);
  w.u8(MEDIA_HEADER_VERSION);
  w.u8(KIND_TO_BYTE[header.kind]);
  w.bytes(header.fileId);
  w.bytes(header.key);
  w.bytes(header.contentHash);
  w.u32(clampU32(header.totalSize));
  w.u32(clampU32(header.chunkCount));
  w.u16(filename.length);
  w.bytes(filename);
  w.u16(contentType.length);
  w.bytes(contentType);
  w.u32(clampU32(header.width));
  w.u32(clampU32(header.height));
  w.u32(clampU32(header.durationMs));
  w.u16(peaks.length);
  w.bytes(new Uint8Array(peaks));
  const thumb = header.thumbnail ?? new Uint8Array(0);
  w.u32(thumb.length);
  if (thumb.length > 0) w.bytes(thumb);
  // v2 routing trailer (Prompt 09).
  const groupId = routingIdBytes(header.groupIdHex, 'groupId');
  const senderUserId = routingIdBytes(header.senderUserIdHex, 'senderUserId');
  const peerUserId = routingIdBytes(header.peerUserIdHex, 'peerUserId');
  const mid = routingIdBytes(header.midHex, 'mid');
  const replyTo = routingIdBytes(header.replyToIdHex, 'replyToId');
  const displayName = (header.senderDisplayName ?? '').trim().slice(0, 40);
  const displayNameBytes = displayName.length > 0 ? utf8Encode(displayName) : null;
  let flags = 0;
  if (groupId !== null) flags |= 0x01;
  if (senderUserId !== null) flags |= 0x02;
  if (peerUserId !== null) flags |= 0x04;
  if (displayNameBytes !== null) flags |= 0x08;
  if (replyTo !== null) flags |= 0x10;
  w.u8(flags);
  if (groupId !== null) w.bytes(groupId);
  if (senderUserId !== null) w.bytes(senderUserId);
  if (peerUserId !== null) w.bytes(peerUserId);
  w.bytes(mid ?? new Uint8Array(16));
  if (displayNameBytes !== null) {
    w.u16(displayNameBytes.length);
    w.bytes(displayNameBytes);
  }
  if (replyTo !== null) w.bytes(replyTo);
  return w.done();
}

export function decodeMediaHeader(bytes: Uint8Array): MediaHeader {
  const r = new Reader(bytes);
  const magic = r.take(4);
  if (!magic.every((b, i) => b === MAGIC[i])) {
    throw new Error('media header: bad magic');
  }
  const version = r.u8();
  if (version !== MEDIA_HEADER_VERSION_1 && version !== MEDIA_HEADER_VERSION_2 && version !== MEDIA_HEADER_VERSION) {
    throw new Error('media header: unsupported version');
  }
  const kindByte = r.u8();
  const kind = BYTE_TO_KIND[kindByte];
  if (kind === undefined) {
    throw new Error('media header: unknown kind');
  }
  const fileId = r.take(16);
  const key = r.take(32);
  const contentHash = r.take(32);
  const totalSize = r.u32();
  const chunkCount = r.u32();
  const filename = new TextDecoder('utf-8', { fatal: true }).decode(r.take(r.u16()));
  const contentType = new TextDecoder('utf-8', { fatal: true }).decode(r.take(r.u16()));
  const width = r.u32();
  const height = r.u32();
  const durationMs = r.u32();
  const peaksCount = r.u16();
  if (peaksCount > MAX_PEAKS) {
    throw new Error('media header: peaks exceed maximum');
  }
  const peaks = Array.from(r.take(peaksCount), (b) => b / 255);
  const thumbLen = r.u32();
  const thumbnail = thumbLen > 0 ? r.take(thumbLen) : null;
  const routing: Pick<MediaHeaderMeta, 'groupIdHex' | 'senderUserIdHex' | 'peerUserIdHex' | 'midHex' | 'senderDisplayName' | 'replyToIdHex'> = {};
  if (version === MEDIA_HEADER_VERSION_2 || version === MEDIA_HEADER_VERSION) {
    const flags = r.u8();
    const allowed = version === MEDIA_HEADER_VERSION ? 0x1f : 0x07;
    if ((flags & ~allowed) !== 0) throw new Error('media header: invalid routing flags');
    if ((flags & 0x01) !== 0) routing.groupIdHex = bytesToHex(r.take(16));
    if ((flags & 0x02) !== 0) routing.senderUserIdHex = bytesToHex(r.take(16));
    if ((flags & 0x04) !== 0) routing.peerUserIdHex = bytesToHex(r.take(16));
    const mid = r.take(16);
    if (!mid.every((b) => b === 0)) routing.midHex = bytesToHex(mid);
    if (version === MEDIA_HEADER_VERSION) {
      if ((flags & 0x08) !== 0) {
        const nameLen = r.u16();
        if (nameLen > 512) throw new Error('media header: sender display name too long');
        const name = new TextDecoder('utf-8', { fatal: true }).decode(r.take(nameLen)).trim().slice(0, 40);
        if (name.length > 0) routing.senderDisplayName = name;
      }
      if ((flags & 0x10) !== 0) {
        routing.replyToIdHex = bytesToHex(r.take(16));
      }
    }
  }
  r.finish();
  return { kind, filename, contentType, width, height, durationMs, peaks, ...routing, fileId, key, contentHash, totalSize, chunkCount, thumbnail };
}

// --- media wire ---------------------------------------------------------------

export interface ParsedMediaWire {
  headerEnvelope: Uint8Array;
  chunks: Uint8Array[];
}

export function encodeMediaWire(headerEnvelope: Uint8Array, chunks: readonly Uint8Array[]): Uint8Array {
  if (headerEnvelope.length === 0) {
    throw new Error('media wire: empty header envelope');
  }
  if (chunks.length > 0xffff) {
    throw new Error('media wire: too many chunks');
  }
  const w = new Writer();
  w.u32(headerEnvelope.length);
  w.bytes(headerEnvelope);
  w.u16(chunks.length);
  for (const chunk of chunks) {
    w.u32(chunk.length);
    w.bytes(chunk);
  }
  return w.done();
}

export function parseMediaWire(bytes: Uint8Array): ParsedMediaWire {
  const r = new Reader(bytes);
  const headerLen = r.u32();
  if (headerLen === 0 || headerLen > 1_000_000) {
    throw new Error('media wire: invalid header envelope length');
  }
  const headerEnvelope = r.take(headerLen);
  const chunkCount = r.u16();
  const chunks: Uint8Array[] = [];
  for (let i = 0; i < chunkCount; i++) {
    const len = r.u32();
    if (len === 0) {
      throw new Error('media wire: empty chunk');
    }
    chunks.push(r.take(len));
  }
  r.finish();
  return { headerEnvelope, chunks };
}
