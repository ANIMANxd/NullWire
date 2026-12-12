/**
 * Payload codecs for docs/PROTOCOL.md §4 — the TypeScript mirror of
 * server/internal/protocol/payload.go.
 *
 * Every payload is exact-length unless its section states otherwise:
 * decoders reject truncated payloads and trailing bytes. Encoders validate
 * before allocating/writing, so a failed encode produces nothing.
 * Variable-length fields (message envelopes, RTC ciphertext, push keys)
 * are length-checked before any slicing. Error substrings match the Go
 * codec exactly and are pinned by protocol/vectors/frames.json.
 *
 * Allocation behaviour: encoders allocate exactly one output buffer sized
 * to the payload. Decoders return views (`subarray`) for variable-length
 * opaque fields (envelopes, RTC ciphertext) and copies for fixed-size
 * fields.
 */

import { FrameType, MAX_PAYLOAD_LEN, frameTypeName, type Frame } from './frame';

/** Payload size limits (docs/PROTOCOL.md §1, §4). */
export const SIZE_NONCE = 32;
export const SIZE_AUTH_RESPONSE_NO_INVITE = 112;
export const SIZE_AUTH_RESPONSE_INVITE = 144;
export const SIZE_AUTH_OK = 16;
export const SIZE_PREKEY_FIXED = 162;
export const SIZE_ONE_TIME_PREKEY = 48;
export const MAX_ONE_TIME_PREKEYS_UPLOAD = 100;
export const MAX_ONE_TIME_PREKEYS_BUNDLE = 1;
export const SIZE_MSG_ENVELOPE_FIXED = 20;
export const SIZE_MSG_ACK = 17;
export const SIZE_P256DH = 65;
export const SIZE_PUSH_AUTH = 16;
export const MAX_PUSH_ENDPOINT_LEN = 4096;
export const MAX_ERROR_REASON_LEN = 256;

function invalidLen(type: FrameType, got: number): Error {
  return new Error(
    `nullwire protocol: invalid payload length for ${frameTypeName(type)}: ${got}`,
  );
}

function expectLen(buf: Uint8Array, want: number, type: FrameType): void {
  if (buf.length !== want) {
    throw invalidLen(type, buf.length);
  }
}

function assertFixed(value: Uint8Array, size: number, field: string): void {
  if (value.length !== size) {
    throw new Error(
      `nullwire protocol: invalid ${field} length: expected ${size}, got ${value.length}`,
    );
  }
}

/** Big-endian cursor over an outgoing buffer; bounds are pre-checked by sizing. */
class Writer {
  readonly buf: Uint8Array;
  readonly view: DataView;
  private offset = 0;

  constructor(size: number) {
    this.buf = new Uint8Array(size);
    this.view = new DataView(this.buf.buffer);
  }

  bytes(value: Uint8Array): void {
    this.buf.set(value, this.offset);
    this.offset += value.length;
  }

  u8(value: number): void {
    this.view.setUint8(this.offset, value);
    this.offset += 1;
  }

  u16(value: number): void {
    this.view.setUint16(this.offset, value, false);
    this.offset += 2;
  }

  u32(value: number): void {
    this.view.setUint32(this.offset, value, false);
    this.offset += 4;
  }

  u64(value: bigint): void {
    this.view.setBigUint64(this.offset, value, false);
    this.offset += 8;
  }

  done(): Uint8Array {
    return this.buf;
  }
}

/** Bounds-checked big-endian cursor over an incoming payload. */
class Reader {
  private offset = 0;

  constructor(
    private readonly buf: Uint8Array,
    private readonly type: FrameType,
  ) {}

  private need(count: number): void {
    if (this.buf.length - this.offset < count) {
      throw invalidLen(this.type, this.buf.length);
    }
  }

  /** Copy out `count` bytes. */
  take(count: number): Uint8Array {
    this.need(count);
    const out = this.buf.slice(this.offset, this.offset + count);
    this.offset += count;
    return out;
  }

  /** View (no copy) over the next `count` bytes. */
  view(count: number): Uint8Array {
    this.need(count);
    const out = this.buf.subarray(this.offset, this.offset + count);
    this.offset += count;
    return out;
  }

  /** View over all remaining bytes. */
  rest(): Uint8Array {
    const out = this.buf.subarray(this.offset);
    this.offset = this.buf.length;
    return out;
  }

  u8(): number {
    this.need(1);
    const value = this.buf[this.offset] ?? 0;
    this.offset += 1;
    return value;
  }

  u16(): number {
    this.need(2);
    const value = new DataView(
      this.buf.buffer,
      this.buf.byteOffset + this.offset,
      2,
    ).getUint16(0, false);
    this.offset += 2;
    return value;
  }

  u32(): number {
    this.need(4);
    const value = new DataView(
      this.buf.buffer,
      this.buf.byteOffset + this.offset,
      4,
    ).getUint32(0, false);
    this.offset += 4;
    return value;
  }

  u64(): bigint {
    this.need(8);
    const value = new DataView(
      this.buf.buffer,
      this.buf.byteOffset + this.offset,
      8,
    ).getBigUint64(0, false);
    this.offset += 8;
    return value;
  }

  /** Require that the cursor consumed the whole buffer (no trailing bytes). */
  finish(): void {
    if (this.offset !== this.buf.length) {
      throw invalidLen(this.type, this.buf.length);
    }
  }

  get remaining(): number {
    return this.buf.length - this.offset;
  }
}

// ---- §4.1 AUTH_CHALLENGE -------------------------------------------------

export interface AuthChallengePayload {
  nonce: Uint8Array;
}

export function encodeAuthChallengePayload(p: AuthChallengePayload): Uint8Array {
  assertFixed(p.nonce, SIZE_NONCE, 'nonce');
  const w = new Writer(SIZE_NONCE);
  w.bytes(p.nonce);
  return w.done();
}

export function decodeAuthChallengePayload(buf: Uint8Array): AuthChallengePayload {
  expectLen(buf, SIZE_NONCE, FrameType.AuthChallenge);
  return { nonce: buf.slice() };
}

// ---- §4.2 AUTH_RESPONSE --------------------------------------------------

export interface AuthResponsePayload {
  deviceId: Uint8Array;
  ed25519PubKey: Uint8Array;
  signature: Uint8Array;
  /** `null` when no invite token is present (112-byte form). */
  inviteToken: Uint8Array | null;
}

export function encodeAuthResponsePayload(p: AuthResponsePayload): Uint8Array {
  assertFixed(p.deviceId, 16, 'deviceId');
  assertFixed(p.ed25519PubKey, 32, 'ed25519PubKey');
  assertFixed(p.signature, 64, 'signature');
  if (p.inviteToken !== null) {
    assertFixed(p.inviteToken, 32, 'inviteToken');
  }
  const w = new Writer(p.inviteToken === null ? SIZE_AUTH_RESPONSE_NO_INVITE : SIZE_AUTH_RESPONSE_INVITE);
  w.bytes(p.deviceId);
  w.bytes(p.ed25519PubKey);
  w.bytes(p.signature);
  if (p.inviteToken !== null) {
    w.bytes(p.inviteToken);
  }
  return w.done();
}

export function decodeAuthResponsePayload(buf: Uint8Array): AuthResponsePayload {
  if (
    buf.length !== SIZE_AUTH_RESPONSE_NO_INVITE &&
    buf.length !== SIZE_AUTH_RESPONSE_INVITE
  ) {
    throw invalidLen(FrameType.AuthResponse, buf.length);
  }
  const r = new Reader(buf, FrameType.AuthResponse);
  const deviceId = r.take(16);
  const ed25519PubKey = r.take(32);
  const signature = r.take(64);
  const inviteToken = buf.length === SIZE_AUTH_RESPONSE_INVITE ? r.take(32) : null;
  r.finish();
  return { deviceId, ed25519PubKey, signature, inviteToken };
}

// ---- §4.3 AUTH_OK --------------------------------------------------------

export interface AuthOkPayload {
  maxFrameBytes: number;
  maxMailboxBytes: number;
  serverTimeMs: bigint;
}

export function encodeAuthOkPayload(p: AuthOkPayload): Uint8Array {
  const w = new Writer(SIZE_AUTH_OK);
  w.u32(p.maxFrameBytes);
  w.u32(p.maxMailboxBytes);
  w.u64(p.serverTimeMs);
  return w.done();
}

export function decodeAuthOkPayload(buf: Uint8Array): AuthOkPayload {
  expectLen(buf, SIZE_AUTH_OK, FrameType.AuthOk);
  const r = new Reader(buf, FrameType.AuthOk);
  const maxFrameBytes = r.u32();
  const maxMailboxBytes = r.u32();
  const serverTimeMs = r.u64();
  r.finish();
  return { maxFrameBytes, maxMailboxBytes, serverTimeMs };
}

// ---- §4.4 / §4.6 PREKEY_UPLOAD / PREKEY_BUNDLE ---------------------------

export interface OneTimePreKey {
  keyId: Uint8Array;
  pubKey: Uint8Array;
}

export interface PreKeyPayload {
  identityEd25519PubKey: Uint8Array;
  identityX25519PubKey: Uint8Array;
  signedPreKeyPubKey: Uint8Array;
  signedPreKeySignature: Uint8Array;
  oneTimePreKeys: readonly OneTimePreKey[];
}

/** §4.4 upload payload (max 100 one-time prekeys). */
export type PreKeyUploadPayload = PreKeyPayload;
/** §4.6 bundle payload (max 1 one-time prekey). */
export type PreKeyBundlePayload = PreKeyPayload;

function assertPreKeyFixed(p: PreKeyPayload): void {
  assertFixed(p.identityEd25519PubKey, 32, 'identityEd25519PubKey');
  assertFixed(p.identityX25519PubKey, 32, 'identityX25519PubKey');
  assertFixed(p.signedPreKeyPubKey, 32, 'signedPreKeyPubKey');
  assertFixed(p.signedPreKeySignature, 64, 'signedPreKeySignature');
  for (const opk of p.oneTimePreKeys) {
    assertFixed(opk.keyId, 16, 'oneTimePreKey.keyId');
    assertFixed(opk.pubKey, 32, 'oneTimePreKey.pubKey');
  }
}

function encodePreKeyPayload(p: PreKeyPayload, maxOPK: number, type: FrameType): Uint8Array {
  if (p.oneTimePreKeys.length > maxOPK) {
    if (type === FrameType.PreKeyBundle) {
      throw new Error(
        `nullwire protocol: prekey bundle exceeds one one-time prekey: ${p.oneTimePreKeys.length} > ${maxOPK}`,
      );
    }
    throw new Error(
      `nullwire protocol: one-time prekey count exceeds maximum: ${p.oneTimePreKeys.length} > ${maxOPK}`,
    );
  }
  assertPreKeyFixed(p);
  const w = new Writer(SIZE_PREKEY_FIXED + p.oneTimePreKeys.length * SIZE_ONE_TIME_PREKEY);
  w.bytes(p.identityEd25519PubKey);
  w.bytes(p.identityX25519PubKey);
  w.bytes(p.signedPreKeyPubKey);
  w.bytes(p.signedPreKeySignature);
  w.u16(p.oneTimePreKeys.length);
  for (const opk of p.oneTimePreKeys) {
    w.bytes(opk.keyId);
    w.bytes(opk.pubKey);
  }
  return w.done();
}

function decodePreKeyPayload(buf: Uint8Array, maxOPK: number, type: FrameType): PreKeyPayload {
  if (buf.length < SIZE_PREKEY_FIXED) {
    throw invalidLen(type, buf.length);
  }
  const r = new Reader(buf, type);
  const identityEd25519PubKey = r.take(32);
  const identityX25519PubKey = r.take(32);
  const signedPreKeyPubKey = r.take(32);
  const signedPreKeySignature = r.take(64);
  const count = r.u16();
  if (count > maxOPK) {
    if (type === FrameType.PreKeyBundle) {
      throw new Error(
        `nullwire protocol: prekey bundle exceeds one one-time prekey: ${count} > ${maxOPK}`,
      );
    }
    throw new Error(
      `nullwire protocol: one-time prekey count exceeds maximum: ${count} > ${maxOPK}`,
    );
  }
  if (buf.length !== SIZE_PREKEY_FIXED + count * SIZE_ONE_TIME_PREKEY) {
    throw invalidLen(type, buf.length);
  }
  const oneTimePreKeys: OneTimePreKey[] = [];
  for (let i = 0; i < count; i++) {
    const keyId = r.take(16);
    const pubKey = r.take(32);
    oneTimePreKeys.push({ keyId, pubKey });
  }
  r.finish();
  return {
    identityEd25519PubKey,
    identityX25519PubKey,
    signedPreKeyPubKey,
    signedPreKeySignature,
    oneTimePreKeys,
  };
}

export function encodePreKeyUploadPayload(p: PreKeyUploadPayload): Uint8Array {
  return encodePreKeyPayload(p, MAX_ONE_TIME_PREKEYS_UPLOAD, FrameType.PreKeyUpload);
}

export function decodePreKeyUploadPayload(buf: Uint8Array): PreKeyUploadPayload {
  return decodePreKeyPayload(buf, MAX_ONE_TIME_PREKEYS_UPLOAD, FrameType.PreKeyUpload);
}

export function encodePreKeyBundlePayload(p: PreKeyBundlePayload): Uint8Array {
  return encodePreKeyPayload(p, MAX_ONE_TIME_PREKEYS_BUNDLE, FrameType.PreKeyBundle);
}

export function decodePreKeyBundlePayload(buf: Uint8Array): PreKeyBundlePayload {
  return decodePreKeyPayload(buf, MAX_ONE_TIME_PREKEYS_BUNDLE, FrameType.PreKeyBundle);
}

// ---- §4.5 PREKEY_FETCH ---------------------------------------------------

/** Empty §4.5 payload; the requested device is the header TargetDeviceID. */
export interface PreKeyFetchPayload {
  readonly _brand?: never;
}

export function encodePreKeyFetchPayload(): Uint8Array {
  return new Uint8Array(0);
}

export function decodePreKeyFetchPayload(buf: Uint8Array): PreKeyFetchPayload {
  expectLen(buf, 0, FrameType.PreKeyFetch);
  return {};
}

// ---- §4.7 MSG_SEND / MSG_DELIVER -----------------------------------------

export interface MsgEnvelopePayload {
  senderDeviceId: Uint8Array;
  /** Opaque E2EE envelope. Views over the decode input (no copy). */
  envelope: Uint8Array;
}

function encodeMsgEnvelopePayload(p: MsgEnvelopePayload, type: FrameType): Uint8Array {
  assertFixed(p.senderDeviceId, 16, 'senderDeviceId');
  if (SIZE_MSG_ENVELOPE_FIXED + p.envelope.length > MAX_PAYLOAD_LEN) {
    throw new Error(
      `nullwire protocol: envelope too large for ${frameTypeName(type)}: ${p.envelope.length}`,
    );
  }
  const w = new Writer(SIZE_MSG_ENVELOPE_FIXED + p.envelope.length);
  w.bytes(p.senderDeviceId);
  w.u32(p.envelope.length);
  w.bytes(p.envelope);
  return w.done();
}

function decodeMsgEnvelopePayload(buf: Uint8Array, type: FrameType): MsgEnvelopePayload {
  if (buf.length < SIZE_MSG_ENVELOPE_FIXED) {
    throw invalidLen(type, buf.length);
  }
  const r = new Reader(buf, type);
  const senderDeviceId = r.take(16);
  const envelopeLen = r.u32();
  if (envelopeLen !== r.remaining) {
    throw new Error(
      `nullwire protocol: envelope length mismatch for ${frameTypeName(type)}: declared ${envelopeLen}, present ${r.remaining}`,
    );
  }
  const envelope = r.rest();
  return { senderDeviceId, envelope };
}

export function encodeMsgSendPayload(p: MsgEnvelopePayload): Uint8Array {
  return encodeMsgEnvelopePayload(p, FrameType.MsgSend);
}

export function decodeMsgSendPayload(buf: Uint8Array): MsgEnvelopePayload {
  return decodeMsgEnvelopePayload(buf, FrameType.MsgSend);
}

export function encodeMsgDeliverPayload(p: MsgEnvelopePayload): Uint8Array {
  return encodeMsgEnvelopePayload(p, FrameType.MsgDeliver);
}

export function decodeMsgDeliverPayload(buf: Uint8Array): MsgEnvelopePayload {
  return decodeMsgEnvelopePayload(buf, FrameType.MsgDeliver);
}

// ---- §4.8 MSG_ACK --------------------------------------------------------

export enum MsgAckStatus {
  Delivered = 0x00,
  Rejected = 0x01,
}

export function msgAckStatusName(status: number): string {
  switch (status) {
    case MsgAckStatus.Delivered:
      return 'DELIVERED';
    case MsgAckStatus.Rejected:
      return 'REJECTED';
    default:
      return 'UNKNOWN';
  }
}

export function isValidMsgAckStatus(status: number): boolean {
  return status === MsgAckStatus.Delivered || status === MsgAckStatus.Rejected;
}

export interface MsgAckPayload {
  ackedMsgId: Uint8Array;
  status: MsgAckStatus;
}

export function encodeMsgAckPayload(p: MsgAckPayload): Uint8Array {
  assertFixed(p.ackedMsgId, 16, 'ackedMsgId');
  if (!isValidMsgAckStatus(p.status)) {
    throw new Error(
      `nullwire protocol: invalid MSG_ACK status: 0x${p.status.toString(16).padStart(2, '0')}`,
    );
  }
  const w = new Writer(SIZE_MSG_ACK);
  w.bytes(p.ackedMsgId);
  w.u8(p.status);
  return w.done();
}

export function decodeMsgAckPayload(buf: Uint8Array): MsgAckPayload {
  expectLen(buf, SIZE_MSG_ACK, FrameType.MsgAck);
  const r = new Reader(buf, FrameType.MsgAck);
  const ackedMsgId = r.take(16);
  const statusValue = r.u8();
  if (!isValidMsgAckStatus(statusValue)) {
    throw new Error(
      `nullwire protocol: invalid MSG_ACK status: 0x${statusValue.toString(16).padStart(2, '0')}`,
    );
  }
  r.finish();
  return { ackedMsgId, status: statusValue as MsgAckStatus };
}

// ---- §4.9 RTC_SIGNAL -----------------------------------------------------

export enum RtcSignalSubtype {
  Offer = 0x00,
  Answer = 0x01,
  IceCandidate = 0x02,
  Hangup = 0x03,
}

export function rtcSignalSubtypeName(subtype: number): string {
  switch (subtype) {
    case RtcSignalSubtype.Offer:
      return 'OFFER';
    case RtcSignalSubtype.Answer:
      return 'ANSWER';
    case RtcSignalSubtype.IceCandidate:
      return 'ICE_CANDIDATE';
    case RtcSignalSubtype.Hangup:
      return 'HANGUP';
    default:
      return 'UNKNOWN';
  }
}

export function isValidRtcSignalSubtype(subtype: number): boolean {
  return (
    subtype >= RtcSignalSubtype.Offer && subtype <= RtcSignalSubtype.Hangup
  );
}

export interface RtcSignalPayload {
  subtype: RtcSignalSubtype;
  /** Opaque E2EE-encrypted SDP/ICE bytes. Views over the decode input. */
  encryptedPayload: Uint8Array;
}

export function encodeRtcSignalPayload(p: RtcSignalPayload): Uint8Array {
  if (!isValidRtcSignalSubtype(p.subtype)) {
    throw new Error(
      `nullwire protocol: invalid RTC signal subtype: 0x${p.subtype.toString(16).padStart(2, '0')}`,
    );
  }
  const w = new Writer(1 + p.encryptedPayload.length);
  w.u8(p.subtype);
  w.bytes(p.encryptedPayload);
  return w.done();
}

export function decodeRtcSignalPayload(buf: Uint8Array): RtcSignalPayload {
  if (buf.length < 1) {
    throw invalidLen(FrameType.RtcSignal, buf.length);
  }
  const r = new Reader(buf, FrameType.RtcSignal);
  const subtypeValue = r.u8();
  if (!isValidRtcSignalSubtype(subtypeValue)) {
    throw new Error(
      `nullwire protocol: invalid RTC signal subtype: 0x${subtypeValue.toString(16).padStart(2, '0')}`,
    );
  }
  const encryptedPayload = r.rest();
  return { subtype: subtypeValue as RtcSignalSubtype, encryptedPayload };
}

// ---- §4.10 PUSH_REGISTER -------------------------------------------------

export interface PushRegisterPayload {
  endpoint: string;
  p256dh: Uint8Array;
  auth: Uint8Array;
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function encodePushRegisterPayload(p: PushRegisterPayload): Uint8Array {
  assertFixed(p.p256dh, SIZE_P256DH, 'p256dh');
  assertFixed(p.auth, SIZE_PUSH_AUTH, 'auth');
  const endpointBytes = utf8Encoder.encode(p.endpoint);
  if (endpointBytes.length === 0 || endpointBytes.length > MAX_PUSH_ENDPOINT_LEN) {
    throw new Error(
      `nullwire protocol: invalid push endpoint length: ${endpointBytes.length}`,
    );
  }
  if ((p.p256dh[0] ?? 0) !== 0x04) {
    throw new Error(
      `nullwire protocol: invalid p256dh prefix: 0x${(p.p256dh[0] ?? 0).toString(16).padStart(2, '0')}`,
    );
  }
  const w = new Writer(2 + endpointBytes.length + 2 + SIZE_P256DH + 2 + SIZE_PUSH_AUTH);
  w.u16(endpointBytes.length);
  w.bytes(endpointBytes);
  w.u16(SIZE_P256DH);
  w.bytes(p.p256dh);
  w.u16(SIZE_PUSH_AUTH);
  w.bytes(p.auth);
  return w.done();
}

export function decodePushRegisterPayload(buf: Uint8Array): PushRegisterPayload {
  const type = FrameType.PushRegister;
  const r = new Reader(buf, type);
  const endpointLen = r.u16();
  if (endpointLen === 0 || endpointLen > MAX_PUSH_ENDPOINT_LEN) {
    throw new Error(
      `nullwire protocol: invalid push endpoint length: ${endpointLen}`,
    );
  }
  const endpointBytes = r.take(endpointLen);
  let endpoint: string;
  try {
    endpoint = utf8Decoder.decode(endpointBytes);
  } catch {
    throw new Error('nullwire protocol: invalid push endpoint UTF-8');
  }
  const p256dhLen = r.u16();
  if (p256dhLen !== SIZE_P256DH) {
    throw new Error(`nullwire protocol: invalid p256dh length: ${p256dhLen}`);
  }
  // Peek the prefix before copying so a bad prefix reports its own error
  // even when the remaining bytes are also short in a later field.
  const p256dh = r.take(p256dhLen);
  if ((p256dh[0] ?? 0) !== 0x04) {
    throw new Error(
      `nullwire protocol: invalid p256dh prefix: 0x${(p256dh[0] ?? 0).toString(16).padStart(2, '0')}`,
    );
  }
  const authLen = r.u16();
  if (authLen !== SIZE_PUSH_AUTH) {
    throw new Error(`nullwire protocol: invalid push auth length: ${authLen}`);
  }
  const auth = r.take(authLen);
  r.finish();
  return { endpoint, p256dh, auth };
}

// ---- §4.11 PING / PONG ---------------------------------------------------

export interface PingPayload {
  readonly _brand?: never;
}

export interface PongPayload {
  readonly _brand?: never;
}

export function encodePingPayload(): Uint8Array {
  return new Uint8Array(0);
}

export function decodePingPayload(buf: Uint8Array): PingPayload {
  expectLen(buf, 0, FrameType.Ping);
  return {};
}

export function encodePongPayload(): Uint8Array {
  return new Uint8Array(0);
}

export function decodePongPayload(buf: Uint8Array): PongPayload {
  expectLen(buf, 0, FrameType.Pong);
  return {};
}

// ---- §4.12 ERROR ---------------------------------------------------------

export interface ErrorPayload {
  code: number;
  reason: string;
}

function validateReasonBytes(bytes: Uint8Array): void {
  if (bytes.length > MAX_ERROR_REASON_LEN) {
    throw new Error(
      `nullwire protocol: invalid ERROR reason length: ${bytes.length} > ${MAX_ERROR_REASON_LEN}`,
    );
  }
  for (const c of bytes) {
    if (c < 0x20 || c > 0x7e) {
      throw new Error(
        `nullwire protocol: invalid ERROR reason encoding: byte 0x${c.toString(16).padStart(2, '0')}`,
      );
    }
  }
}

export function encodeErrorPayload(p: ErrorPayload): Uint8Array {
  if (!Number.isInteger(p.code) || p.code < 0 || p.code > 0xffff) {
    throw new Error(`nullwire protocol: invalid ERROR code: ${p.code}`);
  }
  const reasonBytes = utf8Encoder.encode(p.reason);
  validateReasonBytes(reasonBytes);
  const w = new Writer(2 + reasonBytes.length);
  w.u16(p.code);
  w.bytes(reasonBytes);
  return w.done();
}

export function decodeErrorPayload(buf: Uint8Array): ErrorPayload {
  if (buf.length < 2) {
    throw invalidLen(FrameType.Error, buf.length);
  }
  const r = new Reader(buf, FrameType.Error);
  const code = r.u16();
  const reasonBytes = r.rest();
  validateReasonBytes(reasonBytes);
  // Bytes are printable ASCII, so UTF-8 decoding cannot fail here.
  const reason = utf8Decoder.decode(reasonBytes);
  return { code, reason };
}

// ---- §4.13 RTC_CONFIG -----------------------------------------------------

export const MAX_RTC_CONFIG_SERVERS = 32;
export const MAX_RTC_CONFIG_FIELD_LEN = 256;

export interface RtcConfigServer {
  url: string;
  username: string;
  credential: string;
}

export interface RtcConfigPayload {
  servers: RtcConfigServer[];
  ttlSeconds: number;
  /** True when decoded from the empty client→server request payload. */
  isRequest: boolean;
}

function validateRtcConfigField(value: string, field: string, allowEmpty: boolean, byteLen: number): void {
  if (byteLen > MAX_RTC_CONFIG_FIELD_LEN || (!allowEmpty && byteLen === 0)) {
    throw new Error(`nullwire protocol: invalid RTC_CONFIG ${field} length: ${byteLen}`);
  }
  void value;
}

/** Empty client→server RTC_CONFIG request payload. */
export function encodeRtcConfigRequestPayload(): Uint8Array {
  return new Uint8Array(0);
}

export function encodeRtcConfigPayload(p: RtcConfigPayload): Uint8Array {
  if (p.isRequest) {
    return new Uint8Array(0);
  }
  if (p.servers.length > MAX_RTC_CONFIG_SERVERS) {
    throw new Error(`nullwire protocol: invalid RTC_CONFIG server count: ${p.servers.length}`);
  }
  const enc = (s: string): Uint8Array => utf8Encoder.encode(s);
  const fields: Uint8Array[] = [];
  for (const server of p.servers) {
    const url = enc(server.url);
    const username = enc(server.username);
    const credential = enc(server.credential);
    validateRtcConfigField(server.url, 'url', false, url.length);
    validateRtcConfigField(server.username, 'username', true, username.length);
    validateRtcConfigField(server.credential, 'credential', true, credential.length);
    fields.push(url, username, credential);
  }
  const w = new Writer(2 + fields.reduce((n, f) => n + 2 + f.length, 0) + 4);
  w.u16(p.servers.length);
  for (const field of fields) {
    w.u16(field.length);
    w.bytes(field);
  }
  w.u32(p.ttlSeconds);
  return w.done();
}

export function decodeRtcConfigPayload(buf: Uint8Array): RtcConfigPayload {
  if (buf.length === 0) {
    return { servers: [], ttlSeconds: 0, isRequest: true };
  }
  const r = new Reader(buf, FrameType.RtcConfig);
  const utf8 = (field: string, allowEmpty: boolean): string => {
    const len = r.u16();
    const bytes = r.take(len);
    let value: string;
    try {
      value = utf8Decoder.decode(bytes);
    } catch {
      throw new Error(`nullwire protocol: invalid RTC_CONFIG ${field} UTF-8`);
    }
    validateRtcConfigField(value, field, allowEmpty, len);
    return value;
  };
  const count = r.u16();
  if (count > MAX_RTC_CONFIG_SERVERS) {
    throw new Error(`nullwire protocol: invalid RTC_CONFIG server count: ${count}`);
  }
  const servers: RtcConfigServer[] = [];
  for (let i = 0; i < count; i++) {
    servers.push({ url: utf8('url', false), username: utf8('username', true), credential: utf8('credential', true) });
  }
  const ttlSeconds = r.u32();
  r.finish();
  return { servers, ttlSeconds, isRequest: false };
}

// ---- dispatch ------------------------------------------------------------

/**
 * Check that `frame`'s payload is structurally valid for its FrameType,
 * discarding the decoded value. Mirrors Go's `ValidatePayload`.
 */
export function validatePayload(frame: Frame): void {
  const buf = frame.payload;
  // Captured before the switch: in the default arm `frame.type` narrows to
  // `never`, so the raw numeric value is needed for the error message.
  const typeValue: number = frame.type;
  switch (frame.type) {
    case FrameType.AuthChallenge:
      decodeAuthChallengePayload(buf);
      return;
    case FrameType.AuthResponse:
      decodeAuthResponsePayload(buf);
      return;
    case FrameType.AuthOk:
      decodeAuthOkPayload(buf);
      return;
    case FrameType.PreKeyUpload:
      decodePreKeyUploadPayload(buf);
      return;
    case FrameType.PreKeyFetch:
      decodePreKeyFetchPayload(buf);
      return;
    case FrameType.PreKeyBundle:
      decodePreKeyBundlePayload(buf);
      return;
    case FrameType.MsgSend:
      decodeMsgSendPayload(buf);
      return;
    case FrameType.MsgDeliver:
      decodeMsgDeliverPayload(buf);
      return;
    case FrameType.MsgAck:
      decodeMsgAckPayload(buf);
      return;
    case FrameType.RtcSignal:
      decodeRtcSignalPayload(buf);
      return;
    case FrameType.PushRegister:
      decodePushRegisterPayload(buf);
      return;
    case FrameType.Ping:
      decodePingPayload(buf);
      return;
    case FrameType.Pong:
      decodePongPayload(buf);
      return;
    case FrameType.Error:
      decodeErrorPayload(buf);
      return;
    case FrameType.RtcConfig:
      decodeRtcConfigPayload(buf);
      return;
    default:
      throw new Error(
        `nullwire protocol: unknown frame type: 0x${typeValue.toString(16).padStart(2, '0')}`,
      );
  }
}
