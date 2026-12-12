import { describe, expect, it } from 'vitest';

import { hexToBytes } from '../../crypto/bytes';
import {
  decodeMediaHeader,
  encodeMediaHeader,
  encodeMediaWire,
  parseMediaWire,
  type MediaHeader,
} from '../mediaEnvelope';
import { buildEnvelope, parseEnvelope } from '../envelope';

const header: MediaHeader = {
  kind: 'voice',
  filename: 'voice-note.opus',
  contentType: 'audio/webm;codecs=opus',
  width: 0,
  height: 0,
  durationMs: 24000,
  peaks: [0, 0.5, 1, 0.25],
  fileId: hexToBytes('11'.repeat(16)),
  key: hexToBytes('22'.repeat(32)),
  contentHash: hexToBytes('33'.repeat(32)),
  totalSize: 123456,
  chunkCount: 2,
  thumbnail: hexToBytes('deadbeef'),
};

describe('media header codec', () => {
  it('round-trips all fields (peaks scaled to u8)', () => {
    const decoded = decodeMediaHeader(encodeMediaHeader(header));
    expect(decoded.kind).toBe('voice');
    expect(decoded.filename).toBe('voice-note.opus');
    expect(decoded.contentType).toBe('audio/webm;codecs=opus');
    expect(decoded.durationMs).toBe(24000);
    expect(decoded.fileId).toEqual(header.fileId);
    expect(decoded.key).toEqual(header.key);
    expect(decoded.contentHash).toEqual(header.contentHash);
    expect(decoded.totalSize).toBe(123456);
    expect(decoded.chunkCount).toBe(2);
    expect(decoded.peaks).toHaveLength(4);
    expect(decoded.peaks[0]).toBeCloseTo(0);
    expect(decoded.peaks[1]).toBeCloseTo(0.5, 1);
    expect(decoded.peaks[2]).toBeCloseTo(1);
    expect(decoded.thumbnail).toEqual(header.thumbnail);
  });

  it('round-trips without thumbnail/peaks', () => {
    const decoded = decodeMediaHeader(encodeMediaHeader({ ...header, kind: 'file', thumbnail: null, peaks: [] }));
    expect(decoded.kind).toBe('file');
    expect(decoded.thumbnail).toBeNull();
    expect(decoded.peaks).toEqual([]);
  });

  it('round-trips v3 sender display name + reply id (encrypted header only)', () => {
    const withExtras: MediaHeader = {
      ...header,
      midHex: 'ab'.repeat(16),
      senderDisplayName: 'Aarav Mehta',
      replyToIdHex: 'cd'.repeat(16),
    };
    const decoded = decodeMediaHeader(encodeMediaHeader(withExtras));
    expect(decoded.senderDisplayName).toBe('Aarav Mehta');
    expect(decoded.replyToIdHex).toBe('cd'.repeat(16));
    expect(decoded.midHex).toBe('ab'.repeat(16));
  });

  it('decodes a v2 header (version byte flipped, no v3 trailer fields)', () => {
    const v3 = encodeMediaHeader({ ...header, midHex: 'ab'.repeat(16) });
    const v2 = v3.slice();
    v2[4] = 2; // version offset: magic(4) then version u8
    const decoded = decodeMediaHeader(v2);
    expect(decoded.kind).toBe('voice');
    expect(decoded.midHex).toBe('ab'.repeat(16));
    expect(decoded.senderDisplayName).toBeUndefined();
    expect(decoded.replyToIdHex).toBeUndefined();
  });

  it('rejects bad magic, truncated, and trailing bytes', () => {
    const good = encodeMediaHeader(header);
    const bad = good.slice();
    bad[0] = 0x58;
    expect(() => decodeMediaHeader(bad)).toThrowError('bad magic');
    expect(() => decodeMediaHeader(good.subarray(0, 20))).toThrowError('truncated');
    const trailing = new Uint8Array(good.length + 1);
    trailing.set(good);
    expect(() => decodeMediaHeader(trailing)).toThrowError('trailing');
  });
});

describe('media wire codec', () => {
  it('round-trips header envelope + chunks', () => {
    const wire = encodeMediaWire(hexToBytes('aabbcc'), [hexToBytes('0011'), hexToBytes('22334455')]);
    const parsed = parseMediaWire(wire);
    expect(parsed.headerEnvelope).toEqual(hexToBytes('aabbcc'));
    expect(parsed.chunks).toHaveLength(2);
    expect(parsed.chunks[1]).toEqual(hexToBytes('22334455'));
  });

  it('rejects truncated wire', () => {
    const wire = encodeMediaWire(hexToBytes('aabb'), [hexToBytes('0011')]);
    expect(() => parseMediaWire(wire.subarray(0, wire.length - 1))).toThrowError('truncated');
  });
});

describe('outer envelope media flag', () => {
  it('marks media envelopes and round-trips', () => {
    const built = buildEnvelope(null, new Uint8Array([1, 2, 3]), { media: true });
    const parsed = parseEnvelope(built);
    expect(parsed.media).toBe(true);
    expect(parsed.ratchetEnvelope).toEqual(new Uint8Array([1, 2, 3]));
  });

  it('plain envelopes are not media', () => {
    const parsed = parseEnvelope(buildEnvelope(null, new Uint8Array([9])));
    expect(parsed.media).toBe(false);
  });
});
