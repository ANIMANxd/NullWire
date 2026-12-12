/**
 * Double Ratchet (Signal-style) over XChaCha20-Poly1305 with HKDF-SHA256
 * root/chain steps (see kdf.ts for the exact domain-separated derivations):
 *
 *  - Root step:  HKDF(ikm = DH output, salt = root key,
 *                      info = "NullWire-v1-RootRatchet", 64B)
 *                → (new root key, chain key)
 *  - Chain step: HKDF(ikm = chain key, salt = 0²⁵⁶,
 *                      info = "NullWire-v1-ChainRatchet", 64B)
 *                → (message key, next chain key)
 *  - Message envelope: header(40B) ‖ nonce(24B) ‖ ciphertext+tag, where
 *    header = sender DH public key(32B) ‖ PN u32BE ‖ N u32BE.
 *    AEAD associated data = header ‖ senderDeviceId ‖ recipientDeviceId,
 *    so headers and party identities are cryptographically bound — a
 *    bit flip anywhere (header, nonce, ciphertext, AD) fails decryption.
 *
 * Session establishment mirrors Signal: the initiator's first sending
 * ratchet key is the X3DH ephemeral key and the responder's initial
 * receiving chain derives from DH(responder SPK, ephemeral) under a root
 * keyed by the X3DH shared secret. The responder therefore cannot send
 * until the first message arrives (standard Double Ratchet behaviour).
 *
 * Out-of-order resilience: message keys skipped over while advancing a
 * chain are retained in a bounded map (max {@link MAX_SKIPPED_MESSAGE_KEYS},
 * oldest evicted and zeroed) keyed by (DH public key, N). Consumed keys
 * are deleted and zeroed, so replays fail cleanly; gaps larger than the
 * bound are rejected before deriving keys (DoS guard), and stale headers
 * (N below the current receive count with no skipped key) are rejected
 * without advancing state.
 *
 * Sessions are plain mutable objects owned by the caller (the vault
 * worker in Prompt 04). {@link serializeSession} produces a versioned
 * binary snapshot containing private keys — it MUST be encrypted before
 * storage, hence {@link serializeSessionEncrypted} /
 * {@link deserializeSessionEncrypted} which seal it with a storage key
 * under domain-separated AD. Failed decryptions may advance receive
 * state (normal for ratchets: the next valid message still derives
 * correctly after a ciphertext-only tamper); a header/DH tamper can
 * desynchronise a session, in which case callers re-establish via X3DH.
 */

import { open, seal, AEAD_NONCE_BYTES, AEAD_TAG_BYTES } from './aead';
import { assertLength, bytesToHex, concatBytes, equalBytes, readU32be, u32be, utf8Encode } from './bytes';
import { generateX25519KeyPair, x25519Dh, type X25519KeyPair } from './identity';
import { deriveKey, DOMAIN_CHAIN_RATCHET, DOMAIN_ROOT_RATCHET, DOMAIN_SESSION_STATE, memzero } from './kdf';
import { initSodium } from './sodium';

/** Maximum retained skipped message keys per session (oldest evicted). */
export const MAX_SKIPPED_MESSAGE_KEYS = 256;
/** Serialized header length: DH pub(32) ‖ PN u32BE ‖ N u32BE. */
export const RATCHET_HEADER_BYTES = 40;
const SESSION_FORMAT_VERSION = 1;

export interface RatchetSession {
  ownDeviceId: Uint8Array;
  peerDeviceId: Uint8Array;
  rootKey: Uint8Array;
  ownRatchetKeyPair: X25519KeyPair;
  peerRatchetPublicKey: Uint8Array | null;
  sendingChainKey: Uint8Array | null;
  receivingChainKey: Uint8Array | null;
  sendCount: number;
  recvCount: number;
  prevSendCount: number;
  /**
   * True only for a responder session that has not yet successfully
   * decrypted the initiator's first message. Guards the lazy first
   * sending DH step in encryptMessage (sending before the first receive
   * would desynchronise root keys, as in Signal's algorithm).
   */
  awaitingFirstMessage: boolean;
  skippedMessageKeys: Map<string, Uint8Array>;
}

export interface RatchetHeader {
  dhPublicKey: Uint8Array;
  prevCount: number;
  count: number;
}

// --- KDF steps ---------------------------------------------------------------

async function rootStep(saltRootKey: Uint8Array, dhOutput: Uint8Array): Promise<{ rootKey: Uint8Array; chainKey: Uint8Array }> {
  assertLength(saltRootKey, 32, 'root key');
  const out = await deriveKey(dhOutput, DOMAIN_ROOT_RATCHET, 64, saltRootKey);
  return { rootKey: out.slice(0, 32), chainKey: out.slice(32, 64) };
}

async function chainStep(chainKey: Uint8Array): Promise<{ messageKey: Uint8Array; nextChainKey: Uint8Array }> {
  assertLength(chainKey, 32, 'chain key');
  const out = await deriveKey(chainKey, DOMAIN_CHAIN_RATCHET, 64);
  return { messageKey: out.slice(0, 32), nextChainKey: out.slice(32, 64) };
}

// --- header / envelope ---------------------------------------------------------

export function serializeHeader(header: RatchetHeader): Uint8Array {
  assertLength(header.dhPublicKey, 32, 'header DH public key');
  return concatBytes(header.dhPublicKey, u32be(header.prevCount), u32be(header.count));
}

export function parseHeader(bytes: Uint8Array): RatchetHeader {
  assertLength(bytes, RATCHET_HEADER_BYTES, 'ratchet header');
  return {
    dhPublicKey: bytes.slice(0, 32),
    prevCount: readU32be(bytes, 32),
    count: readU32be(bytes, 36),
  };
}

function associatedData(headerBytes: Uint8Array, senderDeviceId: Uint8Array, recipientDeviceId: Uint8Array): Uint8Array {
  return concatBytes(headerBytes, senderDeviceId, recipientDeviceId);
}

function skippedKeyId(dhPublicKey: Uint8Array, count: number): string {
  return `${bytesToHex(dhPublicKey)}:${count}`;
}

function storeSkippedKey(session: RatchetSession, dhPublicKey: Uint8Array, count: number, messageKey: Uint8Array): void {
  const id = skippedKeyId(dhPublicKey, count);
  session.skippedMessageKeys.set(id, messageKey);
  while (session.skippedMessageKeys.size > MAX_SKIPPED_MESSAGE_KEYS) {
    const oldest = session.skippedMessageKeys.keys().next();
    if (oldest.done === true) {
      break;
    }
    const evicted = session.skippedMessageKeys.get(oldest.value);
    session.skippedMessageKeys.delete(oldest.value);
    if (evicted !== undefined) {
      memzero(evicted);
    }
  }
}

// --- session establishment -------------------------------------------------------

export interface InitiatorSessionParams {
  sharedSecret: Uint8Array;
  ephemeralKeyPair: X25519KeyPair;
  peerSignedPreKeyPublicKey: Uint8Array;
  ownDeviceId: Uint8Array;
  peerDeviceId: Uint8Array;
}

/** Create the initiator session after X3DH (first sending chain ready). */
export async function initInitiatorSession(params: InitiatorSessionParams): Promise<RatchetSession> {
  assertLength(params.sharedSecret, 32, 'shared secret');
  assertLength(params.ownDeviceId, 16, 'ownDeviceId');
  assertLength(params.peerDeviceId, 16, 'peerDeviceId');
  const dhOutput = await x25519Dh(params.ephemeralKeyPair.privateKey, params.peerSignedPreKeyPublicKey);
  const { rootKey, chainKey } = await rootStep(params.sharedSecret, dhOutput);
  memzero(dhOutput);
  return {
    ownDeviceId: params.ownDeviceId.slice(),
    peerDeviceId: params.peerDeviceId.slice(),
    rootKey,
    ownRatchetKeyPair: {
      publicKey: params.ephemeralKeyPair.publicKey.slice(),
      privateKey: params.ephemeralKeyPair.privateKey.slice(),
    },
    peerRatchetPublicKey: params.peerSignedPreKeyPublicKey.slice(),
    sendingChainKey: chainKey,
    receivingChainKey: null,
    sendCount: 0,
    recvCount: 0,
    prevSendCount: 0,
    awaitingFirstMessage: false,
    skippedMessageKeys: new Map<string, Uint8Array>(),
  };
}

export interface ResponderSessionParams {
  sharedSecret: Uint8Array;
  ownSignedPreKeyKeyPair: X25519KeyPair;
  initiatorEphemeralPublicKey: Uint8Array;
  ownDeviceId: Uint8Array;
  peerDeviceId: Uint8Array;
}

/**
 * Create the responder session after X3DH. The signed-prekey keypair is
 * the initial ratchet keypair; only the receiving chain exists until the
 * initiator's first message triggers the first DH step.
 */
export async function initResponderSession(params: ResponderSessionParams): Promise<RatchetSession> {
  assertLength(params.sharedSecret, 32, 'shared secret');
  assertLength(params.ownDeviceId, 16, 'ownDeviceId');
  assertLength(params.peerDeviceId, 16, 'peerDeviceId');
  const dhOutput = await x25519Dh(params.ownSignedPreKeyKeyPair.privateKey, params.initiatorEphemeralPublicKey);
  const { rootKey, chainKey } = await rootStep(params.sharedSecret, dhOutput);
  memzero(dhOutput);
  return {
    ownDeviceId: params.ownDeviceId.slice(),
    peerDeviceId: params.peerDeviceId.slice(),
    rootKey,
    ownRatchetKeyPair: {
      publicKey: params.ownSignedPreKeyKeyPair.publicKey.slice(),
      privateKey: params.ownSignedPreKeyKeyPair.privateKey.slice(),
    },
    peerRatchetPublicKey: params.initiatorEphemeralPublicKey.slice(),
    sendingChainKey: null,
    receivingChainKey: chainKey,
    sendCount: 0,
    recvCount: 0,
    prevSendCount: 0,
    awaitingFirstMessage: true,
    skippedMessageKeys: new Map<string, Uint8Array>(),
  };
}

// --- encrypt / decrypt -----------------------------------------------------------

/**
 * DH sending step: generate a fresh sending keypair, derive a new root +
 * sending chain from DH(new private, peer public), and record the
 * previous chain's length as PN. Used both after a receive-side DH step
 * and lazily for the responder's first send.
 */
async function ratchetSendStep(session: RatchetSession, peerPublicKey: Uint8Array): Promise<void> {
  const newPair = await generateX25519KeyPair();
  const dhOutput = await x25519Dh(newPair.privateKey, peerPublicKey);
  const step = await rootStep(session.rootKey, dhOutput);
  memzero(dhOutput);
  memzero(session.rootKey);
  memzero(session.ownRatchetKeyPair.privateKey);
  session.rootKey = step.rootKey;
  session.sendingChainKey = step.chainKey;
  session.ownRatchetKeyPair = newPair;
  session.prevSendCount = session.sendCount;
  session.sendCount = 0;
}

/** Encrypt one message; returns header‖nonce‖ciphertext. Advances state. */
export async function encryptMessage(session: RatchetSession, plaintext: Uint8Array): Promise<Uint8Array> {
  if (session.sendingChainKey === null) {
    // Responder's first send (after the initiator's first message has
    // been received): establish the sending chain now. Before that first
    // receive, sending would desynchronise the root keys.
    if (session.awaitingFirstMessage || session.peerRatchetPublicKey === null) {
      throw new Error('ratchet: sending chain not established (awaiting first peer message)');
    }
    await ratchetSendStep(session, session.peerRatchetPublicKey);
  }
  const previousChainKey = session.sendingChainKey;
  if (previousChainKey === null) {
    throw new Error('ratchet: sending chain not established (awaiting first peer message)');
  }
  const step = await chainStep(previousChainKey);
  session.sendingChainKey = step.nextChainKey;
  memzero(previousChainKey);

  const header: RatchetHeader = {
    dhPublicKey: session.ownRatchetKeyPair.publicKey,
    prevCount: session.prevSendCount,
    count: session.sendCount,
  };
  const headerBytes = serializeHeader(header);
  const ad = associatedData(headerBytes, session.ownDeviceId, session.peerDeviceId);
  try {
    const sealed = await seal(plaintext, step.messageKey, ad);
    session.sendCount += 1;
    return concatBytes(headerBytes, sealed.nonce, sealed.ciphertext);
  } finally {
    memzero(step.messageKey);
  }
}

/**
 * Advance the receiving chain to message `targetCount`, storing skipped
 * message keys. Throws without deriving unbounded keys when the gap
 * exceeds the skipped-key bound.
 */
async function skipMessageKeys(session: RatchetSession, targetCount: number): Promise<void> {
  while (session.recvCount < targetCount) {
    if (targetCount - session.recvCount > MAX_SKIPPED_MESSAGE_KEYS) {
      throw new Error('ratchet: skipped message count exceeds limit');
    }
    if (session.receivingChainKey === null || session.peerRatchetPublicKey === null) {
      throw new Error('ratchet: no receiving chain for skipped messages');
    }
    const previousChainKey = session.receivingChainKey;
    const step = await chainStep(previousChainKey);
    session.receivingChainKey = step.nextChainKey;
    memzero(previousChainKey);
    storeSkippedKey(session, session.peerRatchetPublicKey, session.recvCount, step.messageKey);
    session.recvCount += 1;
  }
}

/** Decrypt one envelope (header‖nonce‖ciphertext). Advances state. */
export async function decryptMessage(session: RatchetSession, envelope: Uint8Array): Promise<Uint8Array> {
  const minLength = RATCHET_HEADER_BYTES + AEAD_NONCE_BYTES + AEAD_TAG_BYTES;
  if (envelope.length < minLength) {
    throw new Error('aead: decryption failed');
  }
  const headerBytes = envelope.subarray(0, RATCHET_HEADER_BYTES);
  const header = parseHeader(headerBytes.slice());
  const nonce = envelope.subarray(RATCHET_HEADER_BYTES, RATCHET_HEADER_BYTES + AEAD_NONCE_BYTES);
  const ciphertext = envelope.subarray(RATCHET_HEADER_BYTES + AEAD_NONCE_BYTES);
  const ad = associatedData(headerBytes, session.peerDeviceId, session.ownDeviceId);

  // 1) Skipped-key hit (out-of-order message from a current/past chain).
  const skipId = skippedKeyId(header.dhPublicKey, header.count);
  const skippedKey = session.skippedMessageKeys.get(skipId);
  if (skippedKey !== undefined) {
    session.skippedMessageKeys.delete(skipId);
    try {
      const plaintext = await open(ciphertext, nonce, skippedKey, ad);
      session.awaitingFirstMessage = false;
      return plaintext;
    } finally {
      memzero(skippedKey);
    }
  }

  // 2) New sending chain from the peer: park remaining old-chain keys up
  //    to PN, ratchet the receiving chain, then generate a fresh sending
  //    keypair and derive the sending chain (standard DH step).
  const peerChanged =
    session.peerRatchetPublicKey === null || !equalBytes(header.dhPublicKey, session.peerRatchetPublicKey);
  if (peerChanged) {
    await skipMessageKeys(session, header.prevCount);
    const dhReceive = await x25519Dh(session.ownRatchetKeyPair.privateKey, header.dhPublicKey);
    const receiveStep = await rootStep(session.rootKey, dhReceive);
    memzero(dhReceive);
    memzero(session.rootKey);
    session.rootKey = receiveStep.rootKey;
    session.receivingChainKey = receiveStep.chainKey;
    session.recvCount = 0;

    await ratchetSendStep(session, header.dhPublicKey);
    session.peerRatchetPublicKey = header.dhPublicKey.slice();
  }

  // 3) Stale/replayed header with no skipped key: reject without advancing.
  if (header.count < session.recvCount) {
    throw new Error('ratchet: replayed or stale message');
  }

  // 4) Skip to N, derive the message key, decrypt.
  await skipMessageKeys(session, header.count);
  if (session.receivingChainKey === null) {
    throw new Error('ratchet: no receiving chain established');
  }
  const previousChainKey = session.receivingChainKey;
  const step = await chainStep(previousChainKey);
  session.receivingChainKey = step.nextChainKey;
  memzero(previousChainKey);
  session.recvCount += 1;
  try {
    const plaintext = await open(ciphertext, nonce, step.messageKey, ad);
    session.awaitingFirstMessage = false;
    return plaintext;
  } finally {
    memzero(step.messageKey);
  }
}

// --- serialization -----------------------------------------------------------------

class ByteWriter {
  private parts: Uint8Array[] = [];

  bytes(value: Uint8Array): void {
    this.parts.push(value);
  }

  u8(value: number): void {
    this.parts.push(new Uint8Array([value]));
  }

  u16be(value: number): void {
    const out = new Uint8Array(2);
    new DataView(out.buffer).setUint16(0, value, false);
    this.parts.push(out);
  }

  u32be(value: number): void {
    this.parts.push(u32be(value));
  }

  flag(value: Uint8Array | null): void {
    if (value === null) {
      this.u8(0);
    } else {
      this.u8(1);
      this.bytes(value);
    }
  }

  done(): Uint8Array {
    return concatBytes(...this.parts);
  }
}

class ByteReader {
  private offset = 0;

  constructor(private readonly buf: Uint8Array) {}

  private need(count: number): void {
    if (this.buf.length - this.offset < count) {
      throw new Error('ratchet: truncated serialized session');
    }
  }

  take(count: number): Uint8Array {
    this.need(count);
    const out = this.buf.slice(this.offset, this.offset + count);
    this.offset += count;
    return out;
  }

  u8(): number {
    this.need(1);
    const value = this.buf[this.offset] ?? 0;
    this.offset += 1;
    return value;
  }

  u16be(): number {
    this.need(2);
    const value = new DataView(this.buf.buffer, this.buf.byteOffset + this.offset, 2).getUint16(0, false);
    this.offset += 2;
    return value;
  }

  u32be(): number {
    const value = readU32be(this.buf, this.offset);
    this.offset += 4;
    return value;
  }

  flagBytes(length: number): Uint8Array | null {
    const flag = this.u8();
    if (flag === 0) {
      return null;
    }
    if (flag !== 1) {
      throw new Error('ratchet: invalid serialized session flag');
    }
    return this.take(length);
  }

  finish(): void {
    if (this.offset !== this.buf.length) {
      throw new Error('ratchet: trailing bytes in serialized session');
    }
  }
}

/**
 * Serialize session state (includes private/chain keys) to a versioned
 * binary snapshot. The result MUST be encrypted before storage — prefer
 * {@link serializeSessionEncrypted}.
 */
export function serializeSession(session: RatchetSession): Uint8Array {
  const w = new ByteWriter();
  w.u8(SESSION_FORMAT_VERSION);
  w.bytes(session.ownDeviceId);
  w.bytes(session.peerDeviceId);
  w.bytes(session.rootKey);
  w.bytes(session.ownRatchetKeyPair.publicKey);
  w.bytes(session.ownRatchetKeyPair.privateKey);
  w.flag(session.peerRatchetPublicKey);
  w.flag(session.sendingChainKey);
  w.flag(session.receivingChainKey);
  w.u32be(session.sendCount);
  w.u32be(session.recvCount);
  w.u32be(session.prevSendCount);
  w.u8(session.awaitingFirstMessage ? 1 : 0);
  if (session.skippedMessageKeys.size > 0xffff) {
    throw new Error('ratchet: too many skipped keys to serialize');
  }
  w.u16be(session.skippedMessageKeys.size);
  for (const [id, key] of session.skippedMessageKeys) {
    const sep = id.lastIndexOf(':');
    const dhHex = id.slice(0, sep);
    const count = Number(id.slice(sep + 1));
    const dh = new Uint8Array(dhHex.length / 2);
    for (let i = 0; i < dh.length; i++) {
      dh[i] = Number.parseInt(dhHex.slice(i * 2, i * 2 + 2), 16);
    }
    w.bytes(dh);
    w.u32be(count);
    w.bytes(key);
  }
  return w.done();
}

/** Inverse of {@link serializeSession}; strict length/flag validation. */
export function deserializeSession(bytes: Uint8Array): RatchetSession {
  const r = new ByteReader(bytes);
  const version = r.u8();
  if (version !== SESSION_FORMAT_VERSION) {
    throw new Error('ratchet: unsupported serialized session version');
  }
  const ownDeviceId = r.take(16);
  const peerDeviceId = r.take(16);
  const rootKey = r.take(32);
  const ownPublicKey = r.take(32);
  const ownPrivateKey = r.take(32);
  const peerRatchetPublicKey = r.flagBytes(32);
  const sendingChainKey = r.flagBytes(32);
  const receivingChainKey = r.flagBytes(32);
  const sendCount = r.u32be();
  const recvCount = r.u32be();
  const prevSendCount = r.u32be();
  const awaitingFlag = r.u8();
  if (awaitingFlag !== 0 && awaitingFlag !== 1) {
    throw new Error('ratchet: invalid serialized session flag');
  }
  const awaitingFirstMessage = awaitingFlag === 1;
  const skippedCount = r.u16be();
  const skippedMessageKeys = new Map<string, Uint8Array>();
  for (let i = 0; i < skippedCount; i++) {
    const dh = r.take(32);
    const count = r.u32be();
    const key = r.take(32);
    skippedMessageKeys.set(skippedKeyId(dh, count), key);
  }
  r.finish();
  return {
    ownDeviceId,
    peerDeviceId,
    rootKey,
    ownRatchetKeyPair: { publicKey: ownPublicKey, privateKey: ownPrivateKey },
    peerRatchetPublicKey,
    sendingChainKey,
    receivingChainKey,
    sendCount,
    recvCount,
    prevSendCount,
    awaitingFirstMessage,
    skippedMessageKeys,
  };
}

/**
 * Serialize and seal session state under a 32-byte storage key with
 * domain-separated AD — the form that may be persisted (Prompt 04).
 */
export async function serializeSessionEncrypted(
  session: RatchetSession,
  storageKey: Uint8Array,
): Promise<{ nonce: Uint8Array; ciphertext: Uint8Array }> {
  await initSodium();
  assertLength(storageKey, 32, 'session storage key');
  return seal(serializeSession(session), storageKey, utf8Encode(DOMAIN_SESSION_STATE));
}

/** Inverse of {@link serializeSessionEncrypted}. */
export async function deserializeSessionEncrypted(
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  storageKey: Uint8Array,
): Promise<RatchetSession> {
  await initSodium();
  assertLength(storageKey, 32, 'session storage key');
  const plaintext = await open(ciphertext, nonce, storageKey, utf8Encode(DOMAIN_SESSION_STATE));
  try {
    return deserializeSession(plaintext);
  } finally {
    memzero(plaintext);
  }
}
