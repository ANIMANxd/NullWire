/**
 * NullWire v1 canonical binary frame codec (docs/PROTOCOL.md §1–§3).
 *
 * This is the TypeScript half of a cross-language contract, mirroring
 * server/internal/protocol/protocol.go byte-for-byte. Behaviour is pinned
 * against the shared golden vectors in protocol/vectors/frames.json; any
 * change here MUST update docs/PROTOCOL.md, the vectors, and the Go codec
 * together.
 *
 * Error messages are part of the contract: they carry the same substrings
 * the Go codec emits (prefixed with `nullwire protocol:`), and the vectors
 * pin them via `expectError`.
 *
 * Allocation behaviour: `encodeFrame` allocates exactly one output buffer.
 * `decodeFrame` copies the fixed 16-byte ID fields and returns the payload
 * as a view (`subarray`) over the input buffer — callers must not mutate
 * the input while holding the decoded frame.
 */

/** Only supported protocol version byte (docs/PROTOCOL.md §1). */
export const PROTOCOL_VERSION = 0x01;
/** Fixed frame header size in bytes. */
export const HEADER_SIZE = 46;
/** Hard cap on PayloadLen in bytes (payload only, excludes header). */
export const MAX_PAYLOAD_LEN = 2_200_000;
/** Maximum total frame size in bytes, header included. */
export const MAX_FRAME_BYTES = HEADER_SIZE + MAX_PAYLOAD_LEN;
/** Default per-device RAM mailbox cap advertised in AUTH_OK (5 MiB). */
export const DEFAULT_MAX_MAILBOX_BYTES = 5_242_880;

/** All-zero DeviceID used for server-addressed control frames. */
export const ZERO_DEVICE_ID: Uint8Array = new Uint8Array(16);

/** FrameType registry values (docs/PROTOCOL.md §3). */
export enum FrameType {
  AuthChallenge = 0x01,
  AuthResponse = 0x02,
  AuthOk = 0x03,
  PreKeyUpload = 0x04,
  PreKeyFetch = 0x05,
  PreKeyBundle = 0x06,
  MsgSend = 0x07,
  MsgDeliver = 0x08,
  MsgAck = 0x09,
  RtcSignal = 0x0a,
  PushRegister = 0x0b,
  Ping = 0x0c,
  Pong = 0x0d,
  Error = 0x0e,
  RtcConfig = 0x0f,
}

const FRAME_TYPE_NAMES: ReadonlyMap<number, string> = new Map<number, string>([
  [FrameType.AuthChallenge, 'AUTH_CHALLENGE'],
  [FrameType.AuthResponse, 'AUTH_RESPONSE'],
  [FrameType.AuthOk, 'AUTH_OK'],
  [FrameType.PreKeyUpload, 'PREKEY_UPLOAD'],
  [FrameType.PreKeyFetch, 'PREKEY_FETCH'],
  [FrameType.PreKeyBundle, 'PREKEY_BUNDLE'],
  [FrameType.MsgSend, 'MSG_SEND'],
  [FrameType.MsgDeliver, 'MSG_DELIVER'],
  [FrameType.MsgAck, 'MSG_ACK'],
  [FrameType.RtcSignal, 'RTC_SIGNAL'],
  [FrameType.PushRegister, 'PUSH_REGISTER'],
  [FrameType.Ping, 'PING'],
  [FrameType.Pong, 'PONG'],
  [FrameType.Error, 'ERROR'],
  [FrameType.RtcConfig, 'RTC_CONFIG'],
]);

const FRAME_TYPE_BY_NAME: ReadonlyMap<string, FrameType> = new Map<string, FrameType>(
  Array.from(FRAME_TYPE_NAMES.entries()).map(([value, name]) => [name, value as FrameType]),
);

/** Registry name for a FrameType value, or `'UNKNOWN'` if not in the registry. */
export function frameTypeName(type: number): string {
  return FRAME_TYPE_NAMES.get(type) ?? 'UNKNOWN';
}

/** Whether a numeric value is in the §3 FrameType registry. */
export function isValidFrameType(type: number): boolean {
  return FRAME_TYPE_NAMES.has(type);
}

/**
 * Map a registry name to its FrameType value.
 * @throws Error if the name is not in the registry.
 */
export function parseFrameType(name: string): FrameType {
  const value = FRAME_TYPE_BY_NAME.get(name);
  if (value === undefined) {
    throw new Error(`nullwire protocol: unknown frame type name: ${name}`);
  }
  return value;
}

/** A decoded §2 frame. `payload` is a view over the decode input buffer. */
export interface Frame {
  version: number;
  type: FrameType;
  msgId: Uint8Array;
  targetDeviceId: Uint8Array;
  timestampMs: bigint;
  payload: Uint8Array;
}

const OFFSET_VERSION = 0;
const OFFSET_FRAME_TYPE = 1;
const OFFSET_MSG_ID = 2;
const OFFSET_TARGET_DEVICE_ID = 18;
const OFFSET_TIMESTAMP_MS = 34;
const OFFSET_PAYLOAD_LEN = 42;
const SIZE_ID = 16;

const MAX_UINT64 = (1n << 64n) - 1n;

function assertFixedId(value: Uint8Array, field: string): void {
  if (value.length !== SIZE_ID) {
    throw new Error(
      `nullwire protocol: invalid ${field} length: expected ${SIZE_ID}, got ${value.length}`,
    );
  }
}

/**
 * Validate frame-level invariants (docs/PROTOCOL.md §2): supported version,
 * known type, IDs exactly 16 bytes, timestamp in uint64 range, payload
 * within the hard cap.
 */
export function validateFrame(frame: Frame): void {
  if (frame.version !== PROTOCOL_VERSION) {
    throw new Error(`nullwire protocol: unsupported version: ${frame.version}`);
  }
  if (!isValidFrameType(frame.type)) {
    throw new Error(
      `nullwire protocol: unknown frame type: 0x${frame.type.toString(16).padStart(2, '0')}`,
    );
  }
  assertFixedId(frame.msgId, 'MsgID');
  assertFixedId(frame.targetDeviceId, 'TargetDeviceID');
  if (frame.timestampMs < 0n || frame.timestampMs > MAX_UINT64) {
    throw new Error('nullwire protocol: invalid TimestampMs: out of uint64 range');
  }
  if (frame.payload.length > MAX_PAYLOAD_LEN) {
    throw new Error(
      `nullwire protocol: payload length exceeds maximum: ${frame.payload.length} > ${MAX_PAYLOAD_LEN}`,
    );
  }
}

/**
 * Encode `frame` into `dst` starting at `offset`, which must have room for
 * the whole frame. Returns the number of bytes written
 * (`HEADER_SIZE + payload.length`).
 */
export function encodeFrameInto(dst: Uint8Array, offset: number, frame: Frame): number {
  validateFrame(frame);
  const total = HEADER_SIZE + frame.payload.length;
  if (offset < 0 || dst.length - offset < total) {
    throw new Error('nullwire protocol: destination buffer too small');
  }
  const view = new DataView(dst.buffer, dst.byteOffset + offset, total);
  view.setUint8(OFFSET_VERSION, frame.version);
  view.setUint8(OFFSET_FRAME_TYPE, frame.type);
  dst.set(frame.msgId, offset + OFFSET_MSG_ID);
  dst.set(frame.targetDeviceId, offset + OFFSET_TARGET_DEVICE_ID);
  view.setBigUint64(OFFSET_TIMESTAMP_MS, frame.timestampMs, false);
  view.setUint32(OFFSET_PAYLOAD_LEN, frame.payload.length, false);
  dst.set(frame.payload, offset + HEADER_SIZE);
  return total;
}

/** Encode a frame into a freshly allocated buffer of exactly the right size. */
export function encodeFrame(frame: Frame): Uint8Array {
  const out = new Uint8Array(HEADER_SIZE + frame.payload.length);
  encodeFrameInto(out, 0, frame);
  return out;
}

/**
 * Parse exactly one frame from `buf` (docs/PROTOCOL.md §2 rejection rules,
 * checked in the specified order). The returned payload is a view over `buf`.
 */
export function decodeFrame(buf: Uint8Array): Frame {
  if (buf.length < HEADER_SIZE) {
    throw new Error('nullwire protocol: truncated frame: header incomplete');
  }
  const view = new DataView(buf.buffer, buf.byteOffset, buf.length);
  const version = view.getUint8(OFFSET_VERSION);
  if (version !== PROTOCOL_VERSION) {
    throw new Error(`nullwire protocol: unsupported version: ${version}`);
  }
  const typeValue = view.getUint8(OFFSET_FRAME_TYPE);
  if (!isValidFrameType(typeValue)) {
    throw new Error(
      `nullwire protocol: unknown frame type: 0x${typeValue.toString(16).padStart(2, '0')}`,
    );
  }
  const payloadLen = view.getUint32(OFFSET_PAYLOAD_LEN, false);
  if (payloadLen > MAX_PAYLOAD_LEN) {
    throw new Error(
      `nullwire protocol: payload length exceeds maximum: ${payloadLen} > ${MAX_PAYLOAD_LEN}`,
    );
  }
  const available = buf.length - HEADER_SIZE;
  if (available < payloadLen) {
    throw new Error('nullwire protocol: truncated frame: payload incomplete');
  }
  if (available > payloadLen) {
    throw new Error(
      `nullwire protocol: trailing bytes after frame: ${available - payloadLen} extra`,
    );
  }
  return {
    version,
    type: typeValue as FrameType,
    msgId: buf.slice(OFFSET_MSG_ID, OFFSET_MSG_ID + SIZE_ID),
    targetDeviceId: buf.slice(
      OFFSET_TARGET_DEVICE_ID,
      OFFSET_TARGET_DEVICE_ID + SIZE_ID,
    ),
    timestampMs: view.getBigUint64(OFFSET_TIMESTAMP_MS, false),
    payload: buf.subarray(HEADER_SIZE, HEADER_SIZE + payloadLen),
  };
}
