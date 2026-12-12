/**
 * Direct unit tests for encoder-side validation and boundary behaviour that
 * the shared golden vectors (vectors.test.ts) do not cover. Mirrors
 * server/internal/protocol/protocol_test.go.
 */

import { describe, expect, it } from 'vitest';

import {
  FrameType,
  HEADER_SIZE,
  MAX_FRAME_BYTES,
  MAX_PAYLOAD_LEN,
  ZERO_DEVICE_ID,
  decodeFrame,
  encodeFrame,
  encodeFrameInto,
  frameTypeName,
  isValidFrameType,
  parseFrameType,
  type Frame,
} from '../frame';
import {
  SIZE_MSG_ENVELOPE_FIXED,
  MsgAckStatus,
  RtcSignalSubtype,
  encodeMsgAckPayload,
  encodeMsgSendPayload,
  encodePreKeyBundlePayload,
  encodePreKeyUploadPayload,
  encodeRtcSignalPayload,
  type PreKeyPayload,
} from '../payload';

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function baseFrame(overrides: Partial<Frame> = {}): Frame {
  return {
    version: 0x01,
    type: FrameType.Ping,
    msgId: hexToBytes('000102030405060708090a0b0c0d0e0f'),
    targetDeviceId: ZERO_DEVICE_ID.slice(),
    timestampMs: 42n,
    payload: new Uint8Array(0),
    ...overrides,
  };
}

describe('frame encoding validation', () => {
  it('rejects unsupported version', () => {
    expect(() => encodeFrame(baseFrame({ version: 0x02 }))).toThrowError('unsupported version');
  });

  it('rejects unknown frame type', () => {
    expect(() => encodeFrame(baseFrame({ type: 0x7f as FrameType }))).toThrowError(
      'unknown frame type',
    );
  });

  it('rejects oversized payload', () => {
    expect(() =>
      encodeFrame(baseFrame({ payload: new Uint8Array(MAX_PAYLOAD_LEN + 1) })),
    ).toThrowError('payload length exceeds maximum');
  });

  it('encodeFrameInto writes at an offset and rejects small buffers', () => {
    const dst = new Uint8Array(2 + HEADER_SIZE);
    dst[0] = 0xaa;
    dst[1] = 0xbb;
    const written = encodeFrameInto(dst, 2, baseFrame());
    expect(written).toBe(HEADER_SIZE);
    expect(dst[0]).toBe(0xaa);
    const decoded = decodeFrame(dst.subarray(2));
    expect(decoded.timestampMs).toBe(42n);
    expect(() => encodeFrameInto(new Uint8Array(4), 0, baseFrame())).toThrowError(
      'destination buffer too small',
    );
  });
});

describe('max payload boundary', () => {
  it('round-trips a payload of exactly MAX_PAYLOAD_LEN and rejects one more byte', () => {
    const envelope = new Uint8Array(MAX_PAYLOAD_LEN - SIZE_MSG_ENVELOPE_FIXED);
    for (let i = 0; i < envelope.length; i++) {
      envelope[i] = i & 0xff;
    }
    const sender = hexToBytes('a0a1a2a3a4a5a6a7a8a9aaabacadaeaf');
    const payload = encodeMsgSendPayload({ senderDeviceId: sender, envelope });
    expect(payload.length).toBe(MAX_PAYLOAD_LEN);

    const encoded = encodeFrame(
      baseFrame({
        type: FrameType.MsgSend,
        msgId: hexToBytes('101112131415161718191a1b1c1d1e1f'),
        timestampMs: 1735689600000n,
        payload,
      }),
    );
    expect(encoded.length).toBe(MAX_FRAME_BYTES);
    const decoded = decodeFrame(encoded);
    // Byte-wise comparison: Vitest's deep equality on 2.2 MB arrays is
    // needlessly slow (and times out), while this loop is a few ms.
    expect(decoded.payload.length).toBe(payload.length);
    let mismatches = 0;
    for (let i = 0; i < payload.length; i++) {
      if (decoded.payload[i] !== payload[i]) {
        mismatches++;
      }
    }
    expect(mismatches).toBe(0);

    expect(() =>
      encodeMsgSendPayload({
        senderDeviceId: sender,
        envelope: new Uint8Array(envelope.length + 1),
      }),
    ).toThrowError('envelope too large');
  });
});

describe('payload encoder validation', () => {
  it('rejects invalid MSG_ACK status and RTC subtype', () => {
    expect(() =>
      encodeMsgAckPayload({
        ackedMsgId: new Uint8Array(16),
        status: 0x09 as MsgAckStatus,
      }),
    ).toThrowError('invalid MSG_ACK status');
    expect(() =>
      encodeRtcSignalPayload({
        subtype: 0x7f as RtcSignalSubtype,
        encryptedPayload: new Uint8Array(0),
      }),
    ).toThrowError('invalid RTC signal subtype');
  });

  it('bundle encoder rejects 2 OPKs while upload encoder accepts them', () => {
    const opk = { keyId: new Uint8Array(16), pubKey: new Uint8Array(32) };
    const p: PreKeyPayload = {
      identityEd25519PubKey: new Uint8Array(32),
      identityX25519PubKey: new Uint8Array(32),
      signedPreKeyPubKey: new Uint8Array(32),
      signedPreKeySignature: new Uint8Array(64),
      oneTimePreKeys: [opk, opk],
    };
    expect(() => encodePreKeyBundlePayload(p)).toThrowError(
      'prekey bundle exceeds one one-time prekey',
    );
    expect(encodePreKeyUploadPayload(p).length).toBe(162 + 2 * 48);
  });
});

describe('frame type registry', () => {
  it('names round-trip for every registry value', () => {
    for (let value = FrameType.AuthChallenge; value <= FrameType.Error; value++) {
      const name = frameTypeName(value);
      expect(isValidFrameType(value)).toBe(true);
      expect(parseFrameType(name)).toBe(value);
    }
    expect(frameTypeName(0x7f)).toBe('UNKNOWN');
    expect(isValidFrameType(0x7f)).toBe(false);
    expect(() => parseFrameType('NOPE')).toThrowError('unknown frame type name');
  });
});
