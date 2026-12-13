/**
 * Golden-vector suite: the EXACT protocol/vectors/frames.json contract
 * shared with the Go relay and the TS client, run against the shared
 * client/src/protocol codec re-exported by relay-cf/src/protocol.ts.
 * Every valid vector must decode + re-encode byte-for-byte; every
 * malformed vector must reject at the stated stage.
 */
import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import {
  FrameType,
  decodeFrame,
  encodeFrame,
  frameTypeName,
  validatePayload,
} from '../src/protocol';

interface ValidVector {
  name: string;
  frameType: string;
  frameHex: string;
}

interface MalformedVector {
  name: string;
  stage: string;
  frameHex: string;
  expectError: string;
}

const raw = readFileSync(new URL('../../protocol/vectors/frames.json', import.meta.url), 'utf8');
const vectors = JSON.parse(raw) as { valid: ValidVector[]; malformed: MalformedVector[] };

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

describe('golden vectors (shared with Go + client)', () => {
  it('covers every FrameType in the registry', () => {
    const seen = new Set(vectors.valid.map((v) => v.frameType));
    for (let value = FrameType.AuthChallenge; value <= FrameType.RtcConfig; value++) {
      expect(seen.has(frameTypeName(value)), `no valid vector for ${frameTypeName(value)}`).toBe(true);
    }
  });

  for (const v of vectors.valid) {
    it(v.name, () => {
      const frame = decodeFrame(hexToBytes(v.frameHex));
      expect(() => validatePayload(frame)).not.toThrow();
      expect(bytesToHex(encodeFrame(frame))).toBe(v.frameHex.toLowerCase());
    });
  }

  for (const m of vectors.malformed) {
    it(m.name, () => {
      const frameBytes = hexToBytes(m.frameHex);
      if (m.stage === 'frame') {
        expect(() => decodeFrame(frameBytes)).toThrowError(m.expectError);
      } else {
        const frame = decodeFrame(frameBytes);
        expect(() => validatePayload(frame)).toThrowError(m.expectError);
      }
    });
  }
});
