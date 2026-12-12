/**
 * Golden-vector tests: load protocol/vectors/frames.json (the cross-language
 * contract shared with server/internal/protocol) and assert, for every valid
 * vector, exact header/payload decoding plus byte-for-byte re-encoding, and
 * for every malformed vector, rejection at the stated stage.
 */

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import {
  FrameType,
  HEADER_SIZE,
  decodeFrame,
  encodeFrame,
  frameTypeName,
  parseFrameType,
  type Frame,
} from '../frame';
import {
  decodeAuthChallengePayload,
  decodeAuthOkPayload,
  decodeAuthResponsePayload,
  decodeErrorPayload,
  decodeMsgAckPayload,
  decodeMsgDeliverPayload,
  decodeMsgSendPayload,
  decodePingPayload,
  decodePongPayload,
  decodePreKeyBundlePayload,
  decodePreKeyFetchPayload,
  decodePreKeyUploadPayload,
  decodePushRegisterPayload,
  decodeRtcConfigPayload,
  decodeRtcSignalPayload,
  encodeAuthChallengePayload,
  encodeAuthOkPayload,
  encodeAuthResponsePayload,
  encodeErrorPayload,
  encodeMsgAckPayload,
  encodeMsgDeliverPayload,
  encodeMsgSendPayload,
  encodePingPayload,
  encodePongPayload,
  encodePreKeyBundlePayload,
  encodePreKeyFetchPayload,
  encodePreKeyUploadPayload,
  encodePushRegisterPayload,
  encodeRtcConfigPayload,
  encodeRtcSignalPayload,
  msgAckStatusName,
  rtcSignalSubtypeName,
  validatePayload,
  type PreKeyPayload,
} from '../payload';

interface ValidVector {
  name: string;
  frameType: string;
  version: number;
  msgIdHex: string;
  targetDeviceIdHex: string;
  timestampMs: number;
  payloadHex: string;
  frameHex: string;
  payload: Record<string, unknown>;
}

interface MalformedVector {
  name: string;
  description: string;
  stage: string;
  frameHex: string;
  expectError: string;
}

interface VectorsFile {
  version: number;
  description: string;
  valid: ValidVector[];
  malformed: MalformedVector[];
}

function loadVectors(): VectorsFile {
  const url = new URL('../../../../protocol/vectors/frames.json', import.meta.url);
  const raw = readFileSync(url, 'utf8');
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed !== 'object' || parsed === null) {
    throw new Error('vectors file is not an object');
  }
  const vf = parsed as VectorsFile;
  if (!Array.isArray(vf.valid) || !Array.isArray(vf.malformed)) {
    throw new Error('vectors file missing valid/malformed arrays');
  }
  return vf;
}

const vectors = loadVectors();

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) {
    throw new Error(`odd-length hex string: ${hex}`);
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function expectHex(actual: Uint8Array, expectedHex: string, what: string): void {
  expect(bytesToHex(actual), what).toBe(expectedHex.toLowerCase());
}

function stringField(payload: Record<string, unknown>, key: string): string {
  const value = payload[key];
  if (typeof value !== 'string') {
    throw new Error(`payload field ${key} missing/not a string: ${String(value)}`);
  }
  return value;
}

function numberField(payload: Record<string, unknown>, key: string): number {
  const value = payload[key];
  if (typeof value !== 'number') {
    throw new Error(`payload field ${key} missing/not a number: ${String(value)}`);
  }
  return value;
}

function checkPreKeyFields(payload: Record<string, unknown>, p: PreKeyPayload): void {
  expectHex(p.identityEd25519PubKey, stringField(payload, 'identityEd25519PubKeyHex'), 'identityEd25519PubKeyHex');
  expectHex(p.identityX25519PubKey, stringField(payload, 'identityX25519PubKeyHex'), 'identityX25519PubKeyHex');
  expectHex(p.signedPreKeyPubKey, stringField(payload, 'signedPreKeyPubKeyHex'), 'signedPreKeyPubKeyHex');
  expectHex(p.signedPreKeySignature, stringField(payload, 'signedPreKeySignatureHex'), 'signedPreKeySignatureHex');
  const rawOPKs = payload['oneTimePreKeys'];
  if (!Array.isArray(rawOPKs)) {
    throw new Error('oneTimePreKeys missing/not an array');
  }
  expect(p.oneTimePreKeys).toHaveLength(rawOPKs.length);
  rawOPKs.forEach((raw, i) => {
    if (typeof raw !== 'object' || raw === null) {
      throw new Error(`oneTimePreKeys[${i}] not an object`);
    }
    const entry = raw as Record<string, unknown>;
    const opk = p.oneTimePreKeys[i] as (typeof p.oneTimePreKeys)[number];
    expectHex(opk.keyId, stringField(entry, 'keyIdHex'), `oneTimePreKeys[${i}].keyIdHex`);
    expectHex(opk.pubKey, stringField(entry, 'pubKeyHex'), `oneTimePreKeys[${i}].pubKeyHex`);
  });
}

function checkPayloadFields(v: ValidVector, f: Frame): void {
  const payload = v.payload;
  switch (f.type) {
    case FrameType.AuthChallenge: {
      const p = decodeAuthChallengePayload(f.payload);
      expectHex(p.nonce, stringField(payload, 'nonceHex'), 'nonceHex');
      break;
    }
    case FrameType.AuthResponse: {
      const p = decodeAuthResponsePayload(f.payload);
      expectHex(p.deviceId, stringField(payload, 'deviceIdHex'), 'deviceIdHex');
      expectHex(p.ed25519PubKey, stringField(payload, 'ed25519PubKeyHex'), 'ed25519PubKeyHex');
      expectHex(p.signature, stringField(payload, 'signatureHex'), 'signatureHex');
      const invite = payload['inviteTokenHex'];
      if (invite === null) {
        expect(p.inviteToken).toBeNull();
      } else if (typeof invite === 'string') {
        expect(p.inviteToken).not.toBeNull();
        expectHex(p.inviteToken as Uint8Array, invite, 'inviteTokenHex');
      } else {
        throw new Error(`inviteTokenHex not a string/null: ${String(invite)}`);
      }
      break;
    }
    case FrameType.AuthOk: {
      const p = decodeAuthOkPayload(f.payload);
      expect(p.maxFrameBytes).toBe(numberField(payload, 'maxFrameBytes'));
      expect(p.maxMailboxBytes).toBe(numberField(payload, 'maxMailboxBytes'));
      expect(p.serverTimeMs).toBe(BigInt(numberField(payload, 'serverTimeMs')));
      break;
    }
    case FrameType.PreKeyUpload:
      checkPreKeyFields(payload, decodePreKeyUploadPayload(f.payload));
      break;
    case FrameType.PreKeyBundle:
      checkPreKeyFields(payload, decodePreKeyBundlePayload(f.payload));
      break;
    case FrameType.PreKeyFetch:
      decodePreKeyFetchPayload(f.payload);
      break;
    case FrameType.MsgSend: {
      const p = decodeMsgSendPayload(f.payload);
      expectHex(p.senderDeviceId, stringField(payload, 'senderDeviceIdHex'), 'senderDeviceIdHex');
      expectHex(p.envelope, stringField(payload, 'envelopeHex'), 'envelopeHex');
      break;
    }
    case FrameType.MsgDeliver: {
      const p = decodeMsgDeliverPayload(f.payload);
      expectHex(p.senderDeviceId, stringField(payload, 'senderDeviceIdHex'), 'senderDeviceIdHex');
      expectHex(p.envelope, stringField(payload, 'envelopeHex'), 'envelopeHex');
      break;
    }
    case FrameType.MsgAck: {
      const p = decodeMsgAckPayload(f.payload);
      expectHex(p.ackedMsgId, stringField(payload, 'ackedMsgIdHex'), 'ackedMsgIdHex');
      expect(msgAckStatusName(p.status)).toBe(stringField(payload, 'status'));
      break;
    }
    case FrameType.RtcSignal: {
      const p = decodeRtcSignalPayload(f.payload);
      expect(rtcSignalSubtypeName(p.subtype)).toBe(stringField(payload, 'subtype'));
      expectHex(p.encryptedPayload, stringField(payload, 'encryptedPayloadHex'), 'encryptedPayloadHex');
      break;
    }
    case FrameType.PushRegister: {
      const p = decodePushRegisterPayload(f.payload);
      expect(p.endpoint).toBe(stringField(payload, 'endpoint'));
      expectHex(p.p256dh, stringField(payload, 'p256dhHex'), 'p256dhHex');
      expectHex(p.auth, stringField(payload, 'authHex'), 'authHex');
      break;
    }
    case FrameType.Ping:
      decodePingPayload(f.payload);
      break;
    case FrameType.Pong:
      decodePongPayload(f.payload);
      break;
    case FrameType.Error: {
      const p = decodeErrorPayload(f.payload);
      expect(p.code).toBe(numberField(payload, 'code'));
      expect(p.reason).toBe(stringField(payload, 'reason'));
      break;
    }
    case FrameType.RtcConfig: {
      const p = decodeRtcConfigPayload(f.payload);
      expect(p.isRequest).toBe(payload['isRequest'] === true);
      if (!p.isRequest) {
        expect(p.ttlSeconds).toBe(numberField(payload, 'ttlSeconds'));
        const rawServers = payload['servers'];
        if (!Array.isArray(rawServers)) {
          throw new Error('servers missing/not an array');
        }
        expect(p.servers).toHaveLength(rawServers.length);
        rawServers.forEach((raw, i) => {
          if (typeof raw !== 'object' || raw === null) {
            throw new Error(`servers[${i}] not an object`);
          }
          const entry = raw as Record<string, unknown>;
          const server = p.servers[i] as (typeof p.servers)[number];
          expect(server.url).toBe(stringField(entry, 'url'));
          expect(server.username).toBe(stringField(entry, 'username'));
          expect(server.credential).toBe(stringField(entry, 'credential'));
        });
      }
      break;
    }
    default:
      throw new Error(`unhandled frame type ${String(f.type)}`);
  }
}

function reencodePayload(f: Frame): Uint8Array {
  switch (f.type) {
    case FrameType.AuthChallenge:
      return encodeAuthChallengePayload(decodeAuthChallengePayload(f.payload));
    case FrameType.AuthResponse:
      return encodeAuthResponsePayload(decodeAuthResponsePayload(f.payload));
    case FrameType.AuthOk:
      return encodeAuthOkPayload(decodeAuthOkPayload(f.payload));
    case FrameType.PreKeyUpload:
      return encodePreKeyUploadPayload(decodePreKeyUploadPayload(f.payload));
    case FrameType.PreKeyBundle:
      return encodePreKeyBundlePayload(decodePreKeyBundlePayload(f.payload));
    case FrameType.PreKeyFetch:
      decodePreKeyFetchPayload(f.payload);
      return encodePreKeyFetchPayload();
    case FrameType.MsgSend:
      return encodeMsgSendPayload(decodeMsgSendPayload(f.payload));
    case FrameType.MsgDeliver:
      return encodeMsgDeliverPayload(decodeMsgDeliverPayload(f.payload));
    case FrameType.MsgAck:
      return encodeMsgAckPayload(decodeMsgAckPayload(f.payload));
    case FrameType.RtcSignal:
      return encodeRtcSignalPayload(decodeRtcSignalPayload(f.payload));
    case FrameType.PushRegister:
      return encodePushRegisterPayload(decodePushRegisterPayload(f.payload));
    case FrameType.Ping:
      decodePingPayload(f.payload);
      return encodePingPayload();
    case FrameType.Pong:
      decodePongPayload(f.payload);
      return encodePongPayload();
    case FrameType.Error:
      return encodeErrorPayload(decodeErrorPayload(f.payload));
    case FrameType.RtcConfig:
      return encodeRtcConfigPayload(decodeRtcConfigPayload(f.payload));
    default:
      throw new Error(`no payload encoder for ${frameTypeName(f.type)}`);
  }
}

describe('golden vectors: valid frames', () => {
  it('covers every FrameType in the registry', () => {
    const seen = new Set<string>(vectors.valid.map((v) => v.frameType));
    for (let value = FrameType.AuthChallenge; value <= FrameType.RtcConfig; value++) {
      expect(seen.has(frameTypeName(value)), `no valid vector for ${frameTypeName(value)}`).toBe(true);
    }
  });

  for (const v of vectors.valid) {
    it(v.name, () => {
      const frameBytes = hexToBytes(v.frameHex);
      expect(frameBytes.length).toBe(HEADER_SIZE + hexToBytes(v.payloadHex).length);

      const f = decodeFrame(frameBytes);
      expect(f.version).toBe(v.version);
      expect(f.type).toBe(parseFrameType(v.frameType));
      expectHex(f.msgId, v.msgIdHex, 'msgIdHex');
      expectHex(f.targetDeviceId, v.targetDeviceIdHex, 'targetDeviceIdHex');
      expect(f.timestampMs).toBe(BigInt(v.timestampMs));
      expectHex(f.payload, v.payloadHex, 'payloadHex');

      checkPayloadFields(v, f);
      expectHex(reencodePayload(f), v.payloadHex, 're-encoded payload');
      expectHex(encodeFrame(f), v.frameHex, 're-encoded frame');
    });
  }
});

describe('golden vectors: malformed frames', () => {
  it('has malformed vectors', () => {
    expect(vectors.malformed.length).toBeGreaterThan(0);
  });

  for (const m of vectors.malformed) {
    it(m.name, () => {
      const frameBytes = hexToBytes(m.frameHex);
      if (m.stage === 'frame') {
        expect(() => decodeFrame(frameBytes)).toThrowError(m.expectError);
      } else if (m.stage === 'payload') {
        const f = decodeFrame(frameBytes);
        expect(() => validatePayload(f)).toThrowError(m.expectError);
      } else {
        throw new Error(`unknown stage ${m.stage}`);
      }
    });
  }
});
