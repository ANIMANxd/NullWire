/**
 * NullWireRelay — singleton Durable Object implementing the Go relay's
 * exact semantics (docs/PROTOCOL.md) on Cloudflare Workers:
 *
 *  - WebSocket Hibernation API: idle sockets cost 0 duration; all
 *    coordination state lives in ephemeral SQLite tables inside the DO
 *    (ctx.storage.sql) because object RAM resets while hibernated.
 *  - Ephemeral state ONLY: allowlist admissions, redeemed invite hashes,
 *    PUBLIC prekey bundles, opaque E2EE ciphertext frames in the mailbox
 *    (5 MiB / 200 msgs per device, 100 MiB global oldest-first, 72h TTL,
 *    deleted on MSG_ACK), ack routes (≤4096), push subscriptions.
 *  - A DO alarm every 6h prunes expired rows.
 *  - Zero logging of IPs, keys, DeviceIDs, endpoints, or payloads.
 *
 * Wire behavior mirrors server/internal/server/routing.go dispatch:
 * sender overwrite on MSG_SEND, ACK forwarding, atomic OPK pop with
 * signed-prekey-only fallback, ephemeral RTC_SIGNAL forwarding with
 * correlated UNKNOWN_DEVICE errors, authenticated RTC_CONFIG.
 */
import { installUsage, recordRoute } from './usage';
import { DurableObject } from 'cloudflare:workers';

import {
  bytesToHex,
  hexToBytes,
  parseAllowlist,
  sha256Hex,
  verifyEd25519,
  verifyInviteToken,
} from './auth';
import type { RelayEnv } from './env';
import {
  FrameType,
  MAX_FRAME_BYTES,
  PROTOCOL_VERSION,
  ZERO_DEVICE_ID,
  decodeAuthResponsePayload,
  decodeFrame,
  decodeMsgAckPayload,
  decodeMsgSendPayload,
  decodePreKeyUploadPayload,
  decodePushRegisterPayload,
  decodeRtcConfigPayload,
  decodeRtcSignalPayload,
  encodeAuthChallengePayload,
  encodeAuthOkPayload,
  encodeErrorPayload,
  encodeFrame,
  encodeMsgAckPayload,
  encodeMsgDeliverPayload,
  encodePreKeyBundlePayload,
  encodePongPayload,
  encodeRtcConfigPayload,
  encodeRtcSignalPayload,
  type Frame,
  type PreKeyPayload,
} from './protocol';
import { pushEnabled, sendWake, type PushSubscriptionRecord } from './push';
import { fetchIceServers } from './turn';

// Error codes (docs/PROTOCOL.md §4.12 registry — same values as Go).
const ERR_UNAUTHORIZED = 0x0001;
const ERR_AUTH_REQUIRED = 0x0002;
const ERR_MALFORMED = 0x0003;
const ERR_FRAME_TOO_LARGE = 0x0004;
const ERR_UNKNOWN_DEVICE = 0x0006;
const ERR_INTERNAL = 0x0007;

const PREAUTH_MS = 5_000;
const MAILBOX_TTL_MS = 72 * 3600 * 1000;
const MAX_MAILBOX_MSGS_PER_DEVICE = 200;
const MAX_MAILBOX_BYTES_PER_DEVICE = 5 * 1024 * 1024;
const MAX_MAILBOX_BYTES_GLOBAL = 100 * 1024 * 1024;
const ACK_ROUTE_CAP = 4096;
const ALARM_INTERVAL_MS = 6 * 3600 * 1000;
const RTC_CONFIG_TTL_SECONDS = 43200;

interface SocketAttachment {
  v: 1;
  authed: boolean;
  nonceHex: string;
  expiresAt: number;
  deviceIdHex?: string;
}

type SqlRow = Record<string, unknown>;

function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function isZeroId(bytes: Uint8Array): boolean {
  return bytes.every((b) => b === 0);
}

function storedBundleToJson(p: PreKeyPayload): string {
  return JSON.stringify({
    identityEd25519PubKey: bytesToHex(p.identityEd25519PubKey),
    identityX25519PubKey: bytesToHex(p.identityX25519PubKey),
    signedPreKeyPubKey: bytesToHex(p.signedPreKeyPubKey),
    signedPreKeySignature: bytesToHex(p.signedPreKeySignature),
    oneTimePreKeys: p.oneTimePreKeys.map((k) => ({ keyId: bytesToHex(k.keyId), pubKey: bytesToHex(k.pubKey) })),
  });
}

function storedBundleFromJson(raw: string): PreKeyPayload {
  const obj = JSON.parse(raw) as {
    identityEd25519PubKey: string;
    identityX25519PubKey: string;
    signedPreKeyPubKey: string;
    signedPreKeySignature: string;
    oneTimePreKeys: Array<{ keyId: string; pubKey: string }>;
  };
  return {
    identityEd25519PubKey: hexToBytes(obj.identityEd25519PubKey),
    identityX25519PubKey: hexToBytes(obj.identityX25519PubKey),
    signedPreKeyPubKey: hexToBytes(obj.signedPreKeyPubKey),
    signedPreKeySignature: hexToBytes(obj.signedPreKeySignature),
    oneTimePreKeys: obj.oneTimePreKeys.map((k) => ({ keyId: hexToBytes(k.keyId), pubKey: hexToBytes(k.pubKey) })),
  };
}

export class NullWireRelay extends DurableObject<RelayEnv> {
  constructor(ctx: DurableObjectState, env: RelayEnv) {
    super(ctx, env);
    this.ensureSchema();
  }

  // --- schema ---------------------------------------------------------------------

  private routeCount?: number;

  private ensureSchema(): void {
    const statements = [
      `CREATE TABLE IF NOT EXISTS allowlist (pubkey_hex TEXT PRIMARY KEY, admitted_at INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS redeemed_invites (token_hash_hex TEXT PRIMARY KEY, expires_at INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS prekeys (device_id_hex TEXT PRIMARY KEY, bundle_blob TEXT NOT NULL, updated_at INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS mailbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, device_id_hex TEXT NOT NULL, msg_id_hex TEXT NOT NULL, frame_blob BLOB NOT NULL, byte_len INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL)`,
      `CREATE INDEX IF NOT EXISTS idx_mailbox_device_seq ON mailbox (device_id_hex, seq)`,
      `CREATE TABLE IF NOT EXISTS ack_routes (msg_id_hex TEXT PRIMARY KEY, sender_device_id_hex TEXT NOT NULL, created_at INTEGER NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS push_subs (device_id_hex TEXT PRIMARY KEY, endpoint TEXT NOT NULL, p256dh TEXT NOT NULL, auth TEXT NOT NULL, last_pushed_at INTEGER NOT NULL DEFAULT 0)`,
    ];
    this.ctx.storage.transactionSync(() => {
      for (const sql of statements) this.ctx.storage.sql.exec(sql);
      installUsage(this.ctx.storage.sql);
    });
  }

  private rows(sql: string, ...params: unknown[]): SqlRow[] {
    return this.ctx.storage.sql.exec(
      sql,
      ...(params as Array<string | number | ArrayBuffer | ArrayBufferView | null>),
    ).toArray() as SqlRow[];
  }

  private exec(sql: string, ...params: unknown[]): void {
    this.ctx.storage.sql.exec(
      sql,
      ...(params as Array<string | number | ArrayBuffer | ArrayBufferView | null>),
    );
  }

  // --- WebSocket upgrade ------------------------------------------------------------

  async fetch(_request: Request): Promise<Response> {
    const { client } = this.handleUpgradeNow();
    try {
      return new Response(null, { status: 101, webSocket: client } as unknown as ResponseInit);
    } catch {
      // Non-Workers runtimes (unit tests) reject status 101; the upgrade
      // side effects have already happened on the DO socket.
      return { status: 101, webSocket: client } as unknown as Response;
    }
  }

  /** Accept a WebSocket pair and start the pre-auth handshake. Exposed for tests. */
  handleUpgradeNow(): { client: WebSocket; server: WebSocket } {
    this.ensureSchema();
    const pair = new WebSocketPair() as unknown as { 0: WebSocket; 1: WebSocket };
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server, ['pending']);
    const nonce = randomBytes(32);
    const attachment: SocketAttachment = {
      v: 1,
      authed: false,
      nonceHex: bytesToHex(nonce),
      expiresAt: Date.now() + PREAUTH_MS,
    };
    server.serializeAttachment(attachment);
    const frame: Frame = {
      version: PROTOCOL_VERSION,
      type: FrameType.AuthChallenge,
      msgId: randomBytes(16),
      targetDeviceId: ZERO_DEVICE_ID.slice(),
      timestampMs: BigInt(Date.now()),
      payload: encodeAuthChallengePayload({ nonce }),
    };
    server.send(encodeFrame(frame));
    return { client, server };
  }

  // --- hibernation handlers -----------------------------------------------------------

  async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer | Uint8Array): Promise<void> {
    let data: Uint8Array;
    if (typeof message === 'string') {
      this.sendError(ws, ERR_MALFORMED, 'malformed frame');
      ws.close(1008, 'malformed frame');
      return;
    }
    data = message instanceof Uint8Array ? message : new Uint8Array(message);
    if (data.length > MAX_FRAME_BYTES) {
      this.sendError(ws, ERR_FRAME_TOO_LARGE, 'frame too large');
      ws.close(1008, 'frame too large');
      return;
    }
    let frame: Frame;
    try {
      frame = decodeFrame(data);
    } catch {
      this.sendError(ws, ERR_MALFORMED, 'malformed frame');
      ws.close(1008, 'malformed frame');
      return;
    }
    const attachment = this.attachmentOf(ws);
    if (attachment === null || !attachment.authed) {
      await this.handlePreAuth(ws, frame, attachment);
      return;
    }
    const deviceIdHex = attachment.deviceIdHex as string;
    try {
      await this.dispatchAuthed(ws, deviceIdHex, frame);
    } catch {
      // Payload-level validation failures are fatal, mirroring Go's
      // fatalMalformed (ERROR frame, then close).
      this.sendError(ws, ERR_MALFORMED, 'malformed frame', frame.msgId);
      ws.close(1008, 'malformed frame');
    }
  }

  async webSocketClose(_ws: WebSocket, _code: number, _reason: string, _wasClean: boolean): Promise<void> {
    // Nothing to clean up: coordination state lives in SQLite rows,
    // sockets are rediscovered via getWebSockets() after hibernation.
  }

  async webSocketError(ws: WebSocket): Promise<void> {
    try {
      ws.close(1011, 'websocket error');
    } catch {
      // already closed
    }
  }

  // --- pre-auth -----------------------------------------------------------------------

  private attachmentOf(ws: WebSocket): SocketAttachment | null {
    try {
      const value = ws.deserializeAttachment() as SocketAttachment | null;
      return value !== null && typeof value === 'object' ? value : null;
    } catch {
      return null;
    }
  }

  private async handlePreAuth(ws: WebSocket, frame: Frame, attachment: SocketAttachment | null): Promise<void> {
    if (frame.type !== FrameType.AuthResponse) {
      this.sendError(ws, ERR_AUTH_REQUIRED, 'authentication required', frame.msgId);
      ws.close(1008, 'authentication required');
      return;
    }
    if (attachment === null || Date.now() > attachment.expiresAt) {
      this.sendError(ws, ERR_UNAUTHORIZED, 'unauthorized', frame.msgId);
      ws.close(1008, 'unauthorized');
      return;
    }
    let auth: ReturnType<typeof decodeAuthResponsePayload>;
    try {
      auth = decodeAuthResponsePayload(frame.payload);
    } catch {
      this.sendError(ws, ERR_MALFORMED, 'malformed frame', frame.msgId);
      ws.close(1008, 'malformed frame');
      return;
    }
    const reject = (): void => {
      this.sendError(ws, ERR_UNAUTHORIZED, 'unauthorized', frame.msgId);
      ws.close(1008, 'unauthorized');
    };
    if (isZeroId(auth.deviceId) || auth.ed25519PubKey.length !== 32 || auth.signature.length !== 64) {
      reject();
      return;
    }
    const nonce = hexToBytes(attachment.nonceHex);
    const message = concatBytes(nonce, auth.deviceId);
    const signatureOk = await verifyEd25519(auth.ed25519PubKey, auth.signature, message);
    if (!signatureOk) {
      reject();
      return;
    }
    const pubkeyHex = bytesToHex(auth.ed25519PubKey);
    const deviceIdHex = bytesToHex(auth.deviceId);
    const admitted = await this.isAdmitted(pubkeyHex, auth.inviteToken);
    if (!admitted) {
      reject();
      return;
    }
    // Replace any existing connection for this device (newest wins).
    for (const other of this.ctx.getWebSockets()) {
      if (other === ws) continue;
      const otherAttachment = this.attachmentOf(other);
      if (otherAttachment?.authed === true && otherAttachment.deviceIdHex === deviceIdHex) {
        try {
          other.close(4000, 'replaced');
        } catch {
          // already closed
        }
      }
    }
    ws.serializeAttachment({ v: 1, authed: true, nonceHex: '', expiresAt: 0, deviceIdHex } satisfies SocketAttachment);
    const okFrame: Frame = {
      version: PROTOCOL_VERSION,
      type: FrameType.AuthOk,
      msgId: randomBytes(16),
      targetDeviceId: auth.deviceId.slice(),
      timestampMs: BigInt(Date.now()),
      payload: encodeAuthOkPayload({
        maxFrameBytes: MAX_FRAME_BYTES,
        maxMailboxBytes: 5 * 1024 * 1024,
        serverTimeMs: BigInt(Date.now()),
      }),
    };
    ws.send(encodeFrame(okFrame));
    // Flush queued offline frames FIFO (rows remain until MSG_ACK).
    const queued = this.rows(
      'SELECT frame_blob FROM mailbox WHERE device_id_hex = ? AND expires_at >= ? ORDER BY seq ASC',
      deviceIdHex, Date.now(),
    );
    for (const row of queued) {
      const blob = row['frame_blob'];
      const bytes = blob instanceof ArrayBuffer ? new Uint8Array(blob) : (blob as Uint8Array);
      ws.send(bytes);
    }
  }

  private async isAdmitted(pubkeyHex: string, inviteToken: Uint8Array | null): Promise<boolean> {
    if (parseAllowlist(this.env.NULLWIRE_ALLOWLIST_KEYS).has(pubkeyHex)) return true;
    const inDb = this.rows('SELECT pubkey_hex FROM allowlist WHERE pubkey_hex = ?', pubkeyHex);
    if (inDb.length > 0) return true;
    if (inviteToken === null) return false;
    const verification = await verifyInviteToken(this.env.NULLWIRE_INVITE_SECRET, inviteToken);
    if (!verification.ok) return false;
    const tokenHash = await sha256Hex(inviteToken);
    const nowSec = Math.floor(Date.now() / 1000);
    return this.ctx.storage.transactionSync(() => {
      const existing = this.rows('SELECT token_hash_hex FROM redeemed_invites WHERE token_hash_hex = ?', tokenHash);
      if (existing.length > 0) return false;
      this.exec('INSERT OR IGNORE INTO redeemed_invites (token_hash_hex, expires_at) VALUES (?, ?)', tokenHash, verification.expiresAt);
      this.exec('INSERT OR IGNORE INTO allowlist (pubkey_hex, admitted_at) VALUES (?, ?)', pubkeyHex, nowSec);
      return true;
    });
  }

  // --- authenticated dispatch ------------------------------------------------------------

  private async dispatchAuthed(ws: WebSocket, deviceIdHex: string, frame: Frame): Promise<void> {
    switch (frame.type) {
      case FrameType.Ping: {
        const pong: Frame = {
          version: PROTOCOL_VERSION,
          type: FrameType.Pong,
          msgId: frame.msgId.slice(),
          targetDeviceId: hexToBytes(deviceIdHex),
          timestampMs: BigInt(Date.now()),
          payload: encodePongPayload(),
        };
        ws.send(encodeFrame(pong));
        return;
      }
      case FrameType.MsgSend:
        await this.handleMsgSend(ws, deviceIdHex, frame);
        return;
      case FrameType.MsgAck:
        this.handleMsgAck(deviceIdHex, frame);
        return;
      case FrameType.PreKeyUpload:
        await this.handlePreKeyUpload(deviceIdHex, frame);
        return;
      case FrameType.PreKeyFetch:
        this.handlePreKeyFetch(ws, deviceIdHex, frame);
        return;
      case FrameType.RtcSignal:
        this.handleRtcSignal(ws, deviceIdHex, frame);
        return;
      case FrameType.RtcConfig:
        await this.handleRtcConfig(ws, deviceIdHex, frame);
        return;
      case FrameType.PushRegister:
        this.handlePushRegister(deviceIdHex, frame);
        return;
      case FrameType.Error:
        return; // client-reported errors are ignored
      default:
        // Server→client types and repeat AUTH_RESPONSE are violations in v1.
        this.sendError(ws, ERR_MALFORMED, 'malformed frame', frame.msgId);
        ws.close(1008, 'malformed frame');
        return;
    }
  }

  private async handleMsgSend(ws: WebSocket, deviceIdHex: string, frame: Frame): Promise<void> {
    const payload = decodeMsgSendPayload(frame.payload);
    if (isZeroId(frame.targetDeviceId)) {
      this.sendError(ws, ERR_UNKNOWN_DEVICE, 'unknown device', frame.msgId);
      return;
    }
    const targetHex = bytesToHex(frame.targetDeviceId);
    const deliverFrame: Frame = {
      version: PROTOCOL_VERSION,
      type: FrameType.MsgDeliver,
      msgId: frame.msgId.slice(),
      targetDeviceId: frame.targetDeviceId.slice(),
      timestampMs: BigInt(Date.now()),
      payload: encodeMsgDeliverPayload({
        senderDeviceId: hexToBytes(deviceIdHex), // authenticated sender wins
        envelope: payload.envelope,
      }),
    };
    const deliverBytes = encodeFrame(deliverFrame);
    const nowMs = Date.now();
    const msgIdHex = bytesToHex(frame.msgId);
    const targetSocket = this.socketForDevice(targetHex);
    let enqueued = false;
    this.routeCount = this.ctx.storage.transactionSync(() => {
      const count = recordRoute(this.ctx.storage.sql, this.routeCount, ACK_ROUTE_CAP, msgIdHex, deviceIdHex, nowMs);
      if (targetSocket === null) {
        this.enqueueMailbox(targetHex, msgIdHex, deliverBytes, nowMs);
        enqueued = true;
      }
      return count;
    });
    if (targetSocket !== null) {
      try {
        targetSocket.send(deliverBytes);
      } catch {
        // Socket died between lookup and send: fall back to the mailbox.
        this.ctx.storage.transactionSync(() => {
          this.enqueueMailbox(targetHex, msgIdHex, deliverBytes, Date.now());
        });
        enqueued = true;
      }
    }
    if (enqueued) {
      await this.scheduleAlarmIfNeeded();
      this.firePushWake(targetHex).catch(() => undefined);
    }
  }

  private enqueueMailbox(deviceIdHex: string, msgIdHex: string, frameBlob: Uint8Array, nowMs: number): void {
    this.exec('DELETE FROM mailbox WHERE expires_at < ?', nowMs);
    this.exec(
      'INSERT INTO mailbox (device_id_hex, msg_id_hex, frame_blob, byte_len, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
      deviceIdHex,
      msgIdHex,
      frameBlob,
      frameBlob.length,
      nowMs,
      nowMs + MAILBOX_TTL_MS,
    );
    // Per-device caps: evict oldest-first.
    for (;;) {
      const row = this.rows(
        'SELECT n, bytes FROM mailbox_usage WHERE device = ?',
        deviceIdHex,
      )[0] as { n: number; bytes: number } | undefined;
      if (row === undefined || (Number(row.n) <= MAX_MAILBOX_MSGS_PER_DEVICE && Number(row.bytes) <= MAX_MAILBOX_BYTES_PER_DEVICE)) break;
      this.exec('DELETE FROM mailbox WHERE seq = (SELECT MIN(seq) FROM mailbox WHERE device_id_hex = ?)', deviceIdHex);
    }
    // Global cap: evict oldest-first across all devices.
    for (;;) {
      const row = this.rows("SELECT bytes FROM mailbox_usage WHERE device = ''")[0] as { bytes: number } | undefined;
      if (row === undefined || Number(row.bytes) <= MAX_MAILBOX_BYTES_GLOBAL) break;
      this.exec('DELETE FROM mailbox WHERE seq = (SELECT MIN(seq) FROM mailbox)');
    }
  }

  private handleMsgAck(deviceIdHex: string, frame: Frame): void {
    const ack = decodeMsgAckPayload(frame.payload);
    const ackedHex = bytesToHex(ack.ackedMsgId);
    const route = this.ctx.storage.transactionSync(() => {
      this.exec('DELETE FROM mailbox WHERE device_id_hex = ? AND msg_id_hex = ?', deviceIdHex, ackedHex);
      const found = this.rows('SELECT sender_device_id_hex FROM ack_routes WHERE msg_id_hex = ?', ackedHex);
      this.exec('DELETE FROM ack_routes WHERE msg_id_hex = ?', ackedHex);
      return (found[0]?.['sender_device_id_hex'] as string | undefined) ?? null;
    });
    if (route !== null && this.routeCount !== undefined) this.routeCount--;
    if (route !== null && route !== deviceIdHex) {
      const forward: Frame = {
        version: PROTOCOL_VERSION,
        type: FrameType.MsgAck,
        msgId: frame.msgId.slice(),
        targetDeviceId: hexToBytes(route),
        timestampMs: BigInt(Date.now()),
        payload: encodeMsgAckPayload({ ackedMsgId: ack.ackedMsgId, status: ack.status }),
      };
      this.sendToDevice(route, encodeFrame(forward));
    }
  }

  private async handlePreKeyUpload(deviceIdHex: string, frame: Frame): Promise<void> {
    const payload = decodePreKeyUploadPayload(frame.payload);
    await this.storePreKeyUpload(deviceIdHex, payload, frame);
  }

  private async storePreKeyUpload(deviceIdHex: string, payload: PreKeyPayload, frame: Frame): Promise<void> {
    const valid = await verifyEd25519(
      payload.identityEd25519PubKey,
      payload.signedPreKeySignature,
      payload.signedPreKeyPubKey,
    );
    if (!valid) {
      const ws = this.socketForDevice(deviceIdHex);
      if (ws !== null) this.sendError(ws, ERR_MALFORMED, 'invalid prekey signature', frame.msgId);
      return;
    }
    this.exec(
      'INSERT INTO prekeys (device_id_hex, bundle_blob, updated_at) VALUES (?, ?, ?) ON CONFLICT(device_id_hex) DO UPDATE SET bundle_blob=excluded.bundle_blob, updated_at=excluded.updated_at WHERE bundle_blob<>excluded.bundle_blob',
      deviceIdHex,
      storedBundleToJson(payload),
      Date.now(),
    );
  }

  private handlePreKeyFetch(ws: WebSocket, deviceIdHex: string, frame: Frame): void {
    if (isZeroId(frame.targetDeviceId)) {
      this.sendError(ws, ERR_UNKNOWN_DEVICE, 'unknown device', frame.msgId);
      return;
    }
    const targetHex = bytesToHex(frame.targetDeviceId);
    const result = this.ctx.storage.transactionSync(() => {
      const found = this.rows('SELECT bundle_blob FROM prekeys WHERE device_id_hex = ?', targetHex);
      const first = found[0];
      if (first === undefined) return null;
      const stored = storedBundleFromJson(String(first['bundle_blob']));
      let popped: PreKeyPayload['oneTimePreKeys'][number] | null = null;
      if (stored.oneTimePreKeys.length > 0) {
        popped = stored.oneTimePreKeys[0] as PreKeyPayload['oneTimePreKeys'][number];
        stored.oneTimePreKeys = stored.oneTimePreKeys.slice(1);
        this.exec(
          'UPDATE prekeys SET bundle_blob = ?, updated_at = ? WHERE device_id_hex = ?',
          storedBundleToJson(stored),
          Date.now(),
          targetHex,
        );
      }
      return { stored, popped };
    });
    if (result === null) {
      this.sendError(ws, ERR_UNKNOWN_DEVICE, 'unknown device', frame.msgId);
      return;
    }
    const bundleFrame: Frame = {
      version: PROTOCOL_VERSION,
      type: FrameType.PreKeyBundle,
      msgId: frame.msgId.slice(),
      targetDeviceId: hexToBytes(deviceIdHex),
      timestampMs: BigInt(Date.now()),
      payload: encodePreKeyBundlePayload({
        identityEd25519PubKey: result.stored.identityEd25519PubKey,
        identityX25519PubKey: result.stored.identityX25519PubKey,
        signedPreKeyPubKey: result.stored.signedPreKeyPubKey,
        signedPreKeySignature: result.stored.signedPreKeySignature,
        oneTimePreKeys: result.popped !== null ? [result.popped] : [],
      }),
    };
    ws.send(encodeFrame(bundleFrame));
  }

  private handleRtcSignal(ws: WebSocket, _deviceIdHex: string, frame: Frame): void {
    const payload = decodeRtcSignalPayload(frame.payload);
    if (isZeroId(frame.targetDeviceId)) {
      this.sendError(ws, ERR_UNKNOWN_DEVICE, 'unknown device', frame.msgId);
      return;
    }
    const targetHex = bytesToHex(frame.targetDeviceId);
    const forward: Frame = {
      version: PROTOCOL_VERSION,
      type: FrameType.RtcSignal,
      msgId: frame.msgId.slice(),
      targetDeviceId: frame.targetDeviceId.slice(),
      timestampMs: BigInt(Date.now()),
      payload: encodeRtcSignalPayload({ subtype: payload.subtype, encryptedPayload: payload.encryptedPayload }),
    };
    if (!this.sendToDevice(targetHex, encodeFrame(forward))) {
      this.sendError(ws, ERR_UNKNOWN_DEVICE, 'unknown device', frame.msgId);
    }
  }

  private async handleRtcConfig(ws: WebSocket, deviceIdHex: string, frame: Frame): Promise<void> {
    const request = decodeRtcConfigPayload(frame.payload);
    if (!request.isRequest) {
      this.sendError(ws, ERR_MALFORMED, 'malformed frame', frame.msgId);
      ws.close(1008, 'malformed frame');
      return;
    }
    let servers: ReturnType<typeof fetchIceServers> extends Promise<infer T> ? T : never;
    try {
      servers = await fetchIceServers(this.env);
    } catch {
      this.sendError(ws, ERR_INTERNAL, 'internal error', frame.msgId);
      return;
    }
    const response: Frame = {
      version: PROTOCOL_VERSION,
      type: FrameType.RtcConfig,
      msgId: frame.msgId.slice(),
      targetDeviceId: hexToBytes(deviceIdHex),
      timestampMs: BigInt(Date.now()),
      payload: encodeRtcConfigPayload({
        servers: servers.map((s) => ({ url: s.url, username: s.username, credential: s.credential })),
        ttlSeconds: RTC_CONFIG_TTL_SECONDS,
        isRequest: false,
      }),
    };
    ws.send(encodeFrame(response));
  }

  private handlePushRegister(deviceIdHex: string, frame: Frame): void {
    const payload = decodePushRegisterPayload(frame.payload);
    this.exec(
      'INSERT INTO push_subs (device_id_hex, endpoint, p256dh, auth, last_pushed_at) VALUES (?, ?, ?, ?, 0) ON CONFLICT(device_id_hex) DO UPDATE SET endpoint=excluded.endpoint, p256dh=excluded.p256dh, auth=excluded.auth, last_pushed_at=0 WHERE endpoint<>excluded.endpoint OR p256dh<>excluded.p256dh OR auth<>excluded.auth',
      deviceIdHex,
      payload.endpoint,
      bytesToHex(payload.p256dh),
      bytesToHex(payload.auth),
    );
  }

  // --- push wakes ------------------------------------------------------------------------

  private async firePushWake(deviceIdHex: string): Promise<void> {
    if (!pushEnabled(this.env)) return;
    const found = this.rows('SELECT endpoint, p256dh, auth, last_pushed_at FROM push_subs WHERE device_id_hex = ?', deviceIdHex);
    const row = found[0];
    if (row === undefined) return;
    const sub: PushSubscriptionRecord = {
      deviceIdHex,
      endpoint: String(row['endpoint']),
      p256dh: String(row['p256dh']),
      auth: String(row['auth']),
      lastPushedAtMs: Number(row['last_pushed_at'] ?? 0),
    };
    const nowMs = Date.now();
    if (sub.lastPushedAtMs > 0 && nowMs - sub.lastPushedAtMs < 15_000) return;
    // Claim the debounce slot synchronously before sending.
    this.exec('UPDATE push_subs SET last_pushed_at = ? WHERE device_id_hex = ?', nowMs, deviceIdHex);
    const result = await sendWake(this.env, sub, nowMs);
    if (result === 'gone') {
      // Only delete if the row is still the subscription we sent to.
      this.exec(
        'DELETE FROM push_subs WHERE device_id_hex = ? AND endpoint = ?',
        deviceIdHex,
        sub.endpoint,
      );
    }
  }

  // --- alarm -----------------------------------------------------------------------------

  private async scheduleAlarmIfNeeded(): Promise<void> {
    try {
      const current = await this.ctx.storage.getAlarm();
      if (current === null) {
        await this.ctx.storage.setAlarm(Date.now() + ALARM_INTERVAL_MS);
      }
    } catch {
      // alarm scheduling is best-effort; enqueue-time pruning still runs
    }
  }

  async alarm(): Promise<void> {
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    this.exec('DELETE FROM mailbox WHERE expires_at < ?', nowMs);
    this.exec('DELETE FROM redeemed_invites WHERE expires_at <= ?', nowSec);
    this.routeCount = undefined;
    this.exec('DELETE FROM ack_routes WHERE created_at < ?', nowMs - MAILBOX_TTL_MS);
    const remaining = this.rows("SELECT n FROM mailbox_usage WHERE device=''")[0] as { n: number } | undefined;
    if (remaining !== undefined && Number(remaining.n) > 0) {
      await this.ctx.storage.setAlarm(nowMs + ALARM_INTERVAL_MS);
    }
  }

  // --- socket helpers ----------------------------------------------------------------------

  private socketForDevice(deviceIdHex: string): WebSocket | null {
    for (const ws of this.ctx.getWebSockets()) {
      if (ws.readyState === WebSocket.CLOSED) continue;
      const attachment = this.attachmentOf(ws);
      if (attachment?.authed === true && attachment.deviceIdHex === deviceIdHex) return ws;
    }
    return null;
  }

  private sendToDevice(deviceIdHex: string, bytes: Uint8Array): boolean {
    const ws = this.socketForDevice(deviceIdHex);
    if (ws === null) return false;
    try {
      ws.send(bytes);
      return true;
    } catch {
      return false;
    }
  }

  private sendError(ws: WebSocket, code: number, reason: string, echoMsgId?: Uint8Array): void {
    try {
      const frame: Frame = {
        version: PROTOCOL_VERSION,
        type: FrameType.Error,
        msgId: echoMsgId !== undefined && !isZeroId(echoMsgId) ? echoMsgId.slice() : randomBytes(16),
        targetDeviceId: ZERO_DEVICE_ID.slice(),
        timestampMs: BigInt(Date.now()),
        payload: encodeErrorPayload({ code, reason }),
      };
      ws.send(encodeFrame(frame));
    } catch {
      // socket already gone
    }
  }
}

