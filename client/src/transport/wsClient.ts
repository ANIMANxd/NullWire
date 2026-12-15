/**
 * Live WebSocket transport for the NullWire relay (Prompt 05).
 *
 * Responsibilities (AGENTS.md §1/§4, PROTOCOL.md):
 *  - binary frames only (`binaryType = 'arraybuffer'`), one frame per message
 *  - Ed25519 challenge-response auth: the AUTH_CHALLENGE nonce is signed
 *    inside the vault worker via {@link VaultTransport.signAuthChallenge};
 *    the private key never reaches this (main) thread
 *  - on every AUTH_OK: upload a fresh PREKEY_UPLOAD (worker replenishes
 *    one-time prekeys below 10 first), re-register the browser push
 *    subscription via PUSH_REGISTER (RAM-only server-side), then flush
 *    the encrypted outbox —
 *    entries are only removed when the recipient's forwarded MSG_ACK
 *    arrives, so a crash mid-delivery re-sends the same MsgID (the relay
 *    dedupes mailbox entries and the receiver dedupes by MsgID)
 *  - MSG_DELIVER handling: the registered `onDeliver` handler (which
 *    decrypts + persists via the worker) must resolve before the MSG_ACK
 *    is dispatched — 'delivered' → DELIVERED, 'rejected' → REJECTED,
 *    a thrown error → no ACK at all (queued copy survives for redelivery)
 *  - 40s PING heartbeat with RTT measured to the server's echoing PONG,
 *    exponential-backoff reconnect with jitter, and instant wake on
 *    `online` / `visibilitychange` (proxy through {@link WsClient.wake})
 *
 * This module never logs frame contents, keys, or endpoints — callbacks
 * receive only coarse state/RTT/error-code signals.
 */

import { bytesToHex, hexToBytes } from '../crypto/bytes';
import {
  FrameType,
  PROTOCOL_VERSION,
  ZERO_DEVICE_ID,
  decodeAuthChallengePayload,
  decodeAuthOkPayload,
  decodeErrorPayload,
  decodeFrame,
  decodeMsgAckPayload,
  decodeMsgDeliverPayload,
  decodePreKeyBundlePayload,
  decodeRtcConfigPayload,
  decodeRtcSignalPayload,
  encodeAuthResponsePayload,
  encodeFrame,
  encodeMsgAckPayload,
  encodeMsgSendPayload,
  encodePingPayload,
  encodePongPayload,
  encodePreKeyUploadPayload,
  encodePushRegisterPayload,
  encodeRtcConfigRequestPayload,
  encodeRtcSignalPayload,
  MsgAckStatus,
  RtcSignalSubtype,
  type Frame,
  type PreKeyPayload,
  type PushRegisterPayload,
  type RtcConfigPayload,
} from '../protocol';
import type { PublicIdentityBundle } from '../workers/vaultService';

/** Minimal vault surface the transport needs (all crypto stays in-worker). */
export interface VaultTransport {
  signAuthChallenge(nonceHex: string): Promise<{ signatureHex: string; deviceIdHex: string; ed25519PublicKeyHex: string }>;
  ensurePreKeys(params?: { minCount?: number; batchSize?: number }): Promise<PublicIdentityBundle>;
  listOutbox(): Promise<Array<{ id: string; frame: Uint8Array }>>;
}

export type ConnectionState = 'idle' | 'connecting' | 'authenticating' | 'connected' | 'closed';

export interface DeliverEvent {
  /** Copy of the delivered frame's MsgID (ACK correlation + receiver dedupe). */
  msgId: Uint8Array;
  senderDeviceId: Uint8Array;
  envelope: Uint8Array;
}

export type DeliverResult = 'delivered' | 'rejected';

export interface WsSocketLike {
  binaryType: string;
  readyState?: number;
  send(data: Uint8Array): void;
  close(): void;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onclose: ((event: unknown) => void) | null;
  onerror: ((event: unknown) => void) | null;
}

const DEFAULT_HEARTBEAT_MS = 40_000;
const DEFAULT_RECONNECT_BASE_MS = 500;
const DEFAULT_RECONNECT_MAX_MS = 30_000;
const DEFAULT_FETCH_TIMEOUT_MS = 10_000;
const PREKEY_FLOOR = 10;
/** Invite tokens are 32 bytes of hex (PROTOCOL.md §4.2). */
export const INVITE_TOKEN_RE = /^[0-9a-fA-F]{64}$/;

function defaultRandomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Normalise a user-typed relay address into a `ws(s)://host[:port]/ws` URL.
 * Accepts `host`, `host:port`, `http(s)://…`, with or without trailing `/ws`.
 */
export function normalizeWsUrl(input: string): string {
  const trimmed = input.trim();
  if (trimmed.length === 0) {
    throw new Error('relay URL is empty');
  }
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)
    ? trimmed
    : `${/^(localhost|127\.|0\.0\.0\.0|\[::1\])/i.test(trimmed) ? 'ws' : 'wss'}://${trimmed}`;
  let url: URL;
  try {
    url = new URL(withScheme);
  } catch {
    throw new Error('relay URL is invalid');
  }
  if (url.protocol === 'http:') url.protocol = 'ws:';
  if (url.protocol === 'https:') url.protocol = 'wss:';
  if (url.protocol !== 'ws:' && url.protocol !== 'wss:') {
    throw new Error('relay URL must be ws:// or wss://');
  }
  url.hash = '';
  url.search = '';
  if (url.pathname === '' || url.pathname === '/') {
    url.pathname = '/ws';
  } else if (!url.pathname.endsWith('/ws')) {
    url.pathname = `${url.pathname.replace(/\/$/, '')}/ws`;
  }
  return url.toString();
}

interface PendingFetch {
  resolve: (bundle: PreKeyPayload) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface PendingRtcConfig {
  resolve: (payload: RtcConfigPayload) => void;
  reject: (error: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

interface PendingPing {
  cancel: () => void;
  atMs: number;
  resolve?: (rttMs: number) => void;
}

export interface WsClientOptions {
  url: string;
  vault: VaultTransport;
  inviteTokenHex?: string | null;
  /**
   * Current browser push subscription (Prompt 08), if any. Invoked after
   * every AUTH_OK: when it resolves to a payload, a PUSH_REGISTER frame is
   * sent so the relay's RAM registry is refreshed on every (re)connect.
   * Must never prompt for permission. Null/throw → no frame is sent.
   */
  getPushSubscription?: () => Promise<PushRegisterPayload | null>;
  socketFactory?: (url: string) => WsSocketLike;
  randomBytes?: (n: number) => Uint8Array;
  random?: () => number;
  now?: () => number;
  heartbeatMs?: number;
  reconnectBaseMs?: number;
  reconnectMaxMs?: number;
  fetchTimeoutMs?: number;
  autoReconnect?: boolean;
  /** Attach window `online` / document `visibilitychange` wake listeners. */
  listenWakeEvents?: boolean;
}

export class WsClient {
  state: ConnectionState = 'idle';
  lastRttMs: number | null = null;

  onStateChange: ((state: ConnectionState) => void) | null = null;
  // Authentication permits protocol traffic. Chat also needs a completed
  // outbox pass and a round trip on this exact socket.
  onChatReady: ((ready: boolean) => void) | null = null;
  private chatReady = false;
  onRtt: ((rttMs: number) => void) | null = null;
  onDeliver: ((event: DeliverEvent) => Promise<DeliverResult>) | null = null;
  onMessageAck: ((ackedMsgId: Uint8Array, status: 'DELIVERED' | 'REJECTED') => void | Promise<void>) | null = null;
  /** Coarse, identifier-free error signal (server ERROR code/reason/MsgID echo). */
  onErrorFrame: ((code: number, reason: string, msgIdHex?: string) => void) | null = null;
  /**
   * Inbound RTC_SIGNAL (Prompt 06 file-transfer negotiation; payload stays
   * opaque here). The wire frame carries no sender field (PROTOCOL.md
   * §4.9), so receivers identify the peer from their own app-layer framing
   * inside the payload (a 16-byte sender hint + ratchet envelope).
   */
  onRtcSignal: ((event: { msgId: Uint8Array; subtype: RtcSignalSubtype; payload: Uint8Array }) => void | Promise<void>) | null = null;
  onTransportError: ((message: string) => void) | null = null;

  private url: string;
  private readonly vault: VaultTransport;
  private inviteTokenHex: string | null;
  private readonly socketFactory: (url: string) => WsSocketLike;
  private readonly randomBytes: (n: number) => Uint8Array;
  private readonly random: () => number;
  private readonly now: () => number;
  private readonly heartbeatMs: number;
  private readonly getPushSubscription: WsClientOptions['getPushSubscription'];
  private readonly reconnectBaseMs: number;
  private readonly reconnectMaxMs: number;
  private readonly fetchTimeoutMs: number;
  private readonly autoReconnect: boolean;

  private socket: WsSocketLike | null = null;
  private intentionalClose = false;
  private reconnectAttempt = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private heartbeatTimer: ReturnType<typeof setInterval> | null = null;
  private pendingFetches = new Map<string, PendingFetch>();
  private pendingRtcConfigs = new Map<string, PendingRtcConfig>();
  private pendingPings = new Map<string, PendingPing>();
  private deliverChain: Promise<void> = Promise.resolve();
  private wakeCleanup: (() => void) | null = null;

  constructor(options: WsClientOptions) {
    this.url = options.url;
    this.vault = options.vault;
    this.inviteTokenHex = options.inviteTokenHex ?? null;
    this.socketFactory = options.socketFactory ?? ((url) => new WebSocket(url) as unknown as WsSocketLike);
    this.randomBytes = options.randomBytes ?? defaultRandomBytes;
    this.random = options.random ?? Math.random;
    this.now = options.now ?? (() => Date.now());
    this.heartbeatMs = options.heartbeatMs ?? DEFAULT_HEARTBEAT_MS;
    this.getPushSubscription = options.getPushSubscription;
    this.reconnectBaseMs = options.reconnectBaseMs ?? DEFAULT_RECONNECT_BASE_MS;
    this.reconnectMaxMs = options.reconnectMaxMs ?? DEFAULT_RECONNECT_MAX_MS;
    this.fetchTimeoutMs = options.fetchTimeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
    this.autoReconnect = options.autoReconnect ?? true;
    if (options.listenWakeEvents ?? true) {
      this.attachWakeListeners();
    }
  }

  get currentUrl(): string {
    return this.url;
  }

  setUrl(url: string): void {
    this.url = url;
  }

  /** Retain an invite token until the next successful AUTH_OK, then drop it. */
  setInviteToken(tokenHex: string | null): void {
    if (tokenHex !== null && !INVITE_TOKEN_RE.test(tokenHex)) {
      throw new Error('invite token must be 64 hex characters');
    }
    this.inviteTokenHex = tokenHex;
  }

  connect(): void {
    if (this.state === 'connecting' || this.state === 'authenticating' || this.state === 'connected') {
      return;
    }
    if (this.url.length === 0) {
      return;
    }
    this.intentionalClose = false;
    this.clearReconnectTimer();
    this.setState('connecting');
    let socket: WsSocketLike;
    try {
      socket = this.socketFactory(this.url);
    } catch {
      this.setState('closed');
      if (this.autoReconnect) this.scheduleReconnect();
      return;
    }
    try {
      socket.binaryType = 'arraybuffer';
    } catch {
      // Some embeddings expose a read-only binaryType; frames are binary
      // anyway, and messages are accepted as ArrayBuffer/Uint8Array below.
    }
    this.socket = socket;
    socket.onopen = () => {
      if (this.socket !== socket) return;
      this.setState('authenticating');
    };
    socket.onmessage = (event) => {
      if (this.socket !== socket) return;
      void this.handleSocketMessage(event.data);
    };
    socket.onerror = () => {
      if (this.socket !== socket) return;
      // The close event that follows drives reconnect; no payload logging.
    };
    socket.onclose = () => this.disconnect(socket);
  }

  // Invalidate readiness immediately, even when the browser takes time
  // to finish closing a dead connection.
  private disconnect(socket: WsSocketLike): void {
    if (this.socket !== socket) return;
    this.socket = null;
    this.stopHeartbeat();
    this.failPendingFetches(new Error('connection closed'));
    this.setState('closed');
    if (!this.intentionalClose && this.autoReconnect) this.scheduleReconnect();
    if (socket.readyState !== 3) socket.close();
  }

  /** Immediate (re)connect attempt — used by online/visibility wakeups. */
  wake(): void {
    if (this.intentionalClose || this.url.length === 0) {
      return;
    }
    if (this.state === 'connected' && this.chatReady && this.socket) {
      this.chatReady = false;
      this.onChatReady?.(false);
      void this.checkRelay(this.socket, true);
      return;
    }
    if (this.state === 'connected' || this.state === 'authenticating') {
      return;
    }
    if (this.state === 'connecting' && this.socket !== null && (this.socket.readyState ?? 0) === 0) {
      return; // CONNECTING already in flight
    }
    this.clearReconnectTimer();
    this.reconnectAttempt = 0;
    this.socket = null;
    this.setState('idle');
    this.connect();
  }

  /** Tear down the current socket and reconnect immediately (URL change). */
  restart(): void {
    this.clearReconnectTimer();
    this.stopHeartbeat();
    this.failPendingFetches(new Error('transport restarting'));
    const socket = this.socket;
    this.socket = null;
    try {
      socket?.close();
    } catch {
      // already closed
    }
    if (this.wakeCleanup === null) {
      this.attachWakeListeners();
    }
    this.intentionalClose = false;
    this.reconnectAttempt = 0;
    this.setState('idle');
    this.connect();
  }

  close(): void {
    this.intentionalClose = true;
    this.clearReconnectTimer();
    this.stopHeartbeat();
    this.failPendingFetches(new Error('transport closed'));
    const socket = this.socket;
    this.socket = null;
    this.wakeCleanup?.();
    this.wakeCleanup = null;
    try {
      socket?.close();
    } catch {
      // already closed
    }
    this.setState('closed');
  }

  /** Send already-encoded frame bytes. Returns false when not connected. */
  sendFrameBytes(bytes: Uint8Array): boolean {
    if (this.state !== 'connected' || this.socket === null) {
      return false;
    }
    try {
      if (this.socket.readyState !== undefined && this.socket.readyState !== 1) return false;
      this.socket.send(bytes);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Fetch the current browser push subscription (if the getter was
   * provided) and send it as PUSH_REGISTER. Called on every AUTH_OK so
   * the relay's RAM-only registry survives reconnects, and by the
   * Settings toggle right after enabling notifications. Best-effort:
   * any failure (unsupported browser, no subscription, invalid keys,
   * offline) resolves false and never disturbs the connection.
   */
  async registerCurrentPushSubscription(): Promise<boolean> {
    const socket = this.socket;
    if (!socket || this.getPushSubscription === undefined) return false;
    try {
      // Bounded wait: this runs inside AUTH_OK handling, so a getter
      // stuck on `serviceWorker.ready` (no SW registered, e.g. in dev)
      // must never stall the outbox flush behind it.
      const getter = this.getPushSubscription;
      const handled = Promise.resolve()
        .then(() => getter())
        .catch(() => null);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeout = new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), 2_500);
      });
      const payload = await Promise.race([handled, timeout]).finally(() => {
        if (timer !== undefined) clearTimeout(timer);
      });
      if (payload === null || socket !== this.socket) return false;
      const frame = this.makeFrame(
        FrameType.PushRegister,
        ZERO_DEVICE_ID,
        encodePushRegisterPayload(payload),
      );
      return this.sendFrameBytes(frame);
    } catch {
      return false;
    }
  }

  /** Build (but do not send) an encoded MSG_SEND frame. */
  buildMsgSendFrame(input: {
    msgId: Uint8Array;
    targetDeviceId: Uint8Array;
    senderDeviceId: Uint8Array;
    envelope: Uint8Array;
  }): Uint8Array {
    return encodeFrame({
      version: PROTOCOL_VERSION,
      type: FrameType.MsgSend,
      msgId: input.msgId.slice(),
      targetDeviceId: input.targetDeviceId.slice(),
      timestampMs: BigInt(this.now()),
      payload: encodeMsgSendPayload({
        senderDeviceId: input.senderDeviceId.slice(),
        envelope: input.envelope,
      }),
    });
  }

  /**
   * Send one RTC_SIGNAL frame. Returns the frame MsgID hex (for correlating
   * a server UNKNOWN_DEVICE error echo when the peer is offline), or null
   * when not connected.
   */
  sendRtcSignal(targetDeviceIdHex: string, subtype: RtcSignalSubtype, encryptedPayload: Uint8Array): string | null {
    const target = hexToBytes(targetDeviceIdHex);
    if (target.length !== 16) return null;
    const msgId = this.randomBytes(16);
    const frame: Frame = {
      version: PROTOCOL_VERSION,
      type: FrameType.RtcSignal,
      msgId,
      targetDeviceId: target,
      timestampMs: BigInt(this.now()),
      payload: encodeRtcSignalPayload({ subtype, encryptedPayload }),
    };
    return this.sendFrameBytes(encodeFrame(frame)) ? bytesToHex(msgId) : null;
  }

  /** Fetch a peer's prekey bundle (consumes one OPK server-side). */
  fetchPreKeyBundle(peerDeviceIdHex: string): Promise<PreKeyPayload> {
    if (this.state !== 'connected' || this.socket === null) {
      return Promise.reject(new Error('transport not connected'));
    }
    const target = hexToBytes(peerDeviceIdHex);
    if (target.length !== 16) {
      return Promise.reject(new Error('invalid peer device id'));
    }
    const msgId = this.randomBytes(16);
    const msgIdHex = bytesToHex(msgId);
    return new Promise<PreKeyPayload>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingFetches.delete(msgIdHex);
        reject(new Error('prekey fetch timed out'));
      }, this.fetchTimeoutMs);
      this.pendingFetches.set(msgIdHex, { resolve, reject, timer });
      const frame: Frame = {
        version: PROTOCOL_VERSION,
        type: FrameType.PreKeyFetch,
        msgId,
        targetDeviceId: target,
        timestampMs: BigInt(this.now()),
        payload: new Uint8Array(0),
      };
      if (!this.sendFrameBytes(encodeFrame(frame))) {
        clearTimeout(timer);
        this.pendingFetches.delete(msgIdHex);
        reject(new Error('transport not connected'));
      }
    });
  }

  /**
   * Request ICE configuration (STUN + short-lived TURN credentials) from
   * the relay (Prompt 07). Authenticated-only server-side; resolves with
   * the decoded RTC_CONFIG response correlated by MsgID echo.
   */
  requestRtcConfig(timeoutMs = 10_000): Promise<RtcConfigPayload> {
    if (this.state !== 'connected' || this.socket === null) {
      return Promise.reject(new Error('transport not connected'));
    }
    const msgId = this.randomBytes(16);
    const msgIdHex = bytesToHex(msgId);
    return new Promise<RtcConfigPayload>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingRtcConfigs.delete(msgIdHex);
        reject(new Error('rtc config request timed out'));
      }, timeoutMs);
      this.pendingRtcConfigs.set(msgIdHex, { resolve, reject, timer });
      const frame: Frame = {
        version: PROTOCOL_VERSION,
        type: FrameType.RtcConfig,
        msgId,
        targetDeviceId: ZERO_DEVICE_ID.slice(),
        timestampMs: BigInt(this.now()),
        payload: encodeRtcConfigRequestPayload(),
      };
      if (!this.sendFrameBytes(encodeFrame(frame))) {
        clearTimeout(timer);
        this.pendingRtcConfigs.delete(msgIdHex);
        reject(new Error('transport not connected'));
      }
    });
  }

  /** Send one PING now and resolve with the measured RTT on its PONG. */
  measureRtt(timeoutMs = 10_000): Promise<number> {
    if (this.state !== 'connected' || this.socket === null) {
      return Promise.reject(new Error('transport not connected'));
    }
    const msgId = this.randomBytes(16);
    const msgIdHex = bytesToHex(msgId);
    return new Promise<number>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingPings.delete(msgIdHex);
        reject(new Error('ping timed out'));
      }, timeoutMs);
      this.pendingPings.set(msgIdHex, {
        cancel: () => {
          clearTimeout(timer);
          reject(new Error('connection closed'));
        },
        atMs: this.now(),
        resolve: (rtt) => {
          clearTimeout(timer);
          resolve(rtt);
        },
      });
      const frame: Frame = {
        version: PROTOCOL_VERSION,
        type: FrameType.Ping,
        msgId,
        targetDeviceId: ZERO_DEVICE_ID.slice(),
        timestampMs: BigInt(this.now()),
        payload: encodePingPayload(),
      };
      if (!this.sendFrameBytes(encodeFrame(frame))) {
        clearTimeout(timer);
        this.pendingPings.delete(msgIdHex);
        reject(new Error('transport not connected'));
      }
    });
  }

  // --- internals ---------------------------------------------------------------

  private setState(next: ConnectionState): void {
    if (this.state === next) return;
    if (next !== 'connected') {
      this.chatReady = false;
      this.lastRttMs = null;
    }
    this.state = next;
    this.onStateChange?.(next);
  }

  private attachWakeListeners(): void {
    const scope = globalThis as unknown as {
      addEventListener?: (type: string, cb: () => void) => void;
      removeEventListener?: (type: string, cb: () => void) => void;
      document?: { visibilityState?: string; addEventListener?: (t: string, cb: () => void) => void; removeEventListener?: (t: string, cb: () => void) => void };
    };
    if (typeof scope.addEventListener !== 'function') {
      return;
    }
    const onOffline = (): void => {
      if (this.socket) this.disconnect(this.socket);
    };
    const onOnline = (): void => this.wake();
    const onVisibility = (): void => {
      if (scope.document?.visibilityState === 'visible') {
        this.wake();
      }
    };
    scope.addEventListener('offline', onOffline);
    scope.addEventListener('online', onOnline);
    scope.document?.addEventListener?.('visibilitychange', onVisibility);
    this.wakeCleanup = () => {
      scope.removeEventListener?.('offline', onOffline);
      scope.removeEventListener?.('online', onOnline);
      scope.document?.removeEventListener?.('visibilitychange', onVisibility);
    };
  }

  private clearReconnectTimer(): void {
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private scheduleReconnect(): void {
    this.clearReconnectTimer();
    const capped = Math.min(this.reconnectMaxMs, this.reconnectBaseMs * 2 ** this.reconnectAttempt);
    const delay = capped * (0.75 + this.random() * 0.5);
    this.reconnectAttempt += 1;
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      this.setState('idle');
      this.connect();
    }, delay);
  }

  private async checkRelay(socket: WsSocketLike, announce: boolean): Promise<void> {
    try {
      await this.measureRtt();
    } catch {
      // A suspended mobile socket can look open long after it stopped working.
      this.disconnect(socket);
      return;
    }
    if (socket !== this.socket || this.state !== 'connected' || !announce) return;
    this.reconnectAttempt = 0;
    this.chatReady = true;
    this.onChatReady?.(true);
  }

  private startHeartbeat(): void {
    this.stopHeartbeat();
    this.heartbeatTimer = setInterval(() => {
      if (this.chatReady && this.socket) void this.checkRelay(this.socket, false);
    }, this.heartbeatMs);
  }

  private stopHeartbeat(): void {
    if (this.heartbeatTimer !== null) {
      clearInterval(this.heartbeatTimer);
      this.heartbeatTimer = null;
    }
  }

  private failPendingFetches(error: Error): void {
    for (const pending of this.pendingFetches.values()) {
      clearTimeout(pending.timer);
      pending.reject(error);
    }
    this.pendingFetches.clear();
    for (const pending of this.pendingRtcConfigs.values()) {
      clearTimeout(pending.timer);
      pending.reject(error);
    }
    this.pendingRtcConfigs.clear();
    for (const ping of this.pendingPings.values()) ping.cancel();
    this.pendingPings.clear();
  }

  private makeFrame(type: FrameType, targetDeviceId: Uint8Array, payload: Uint8Array, msgId?: Uint8Array): Uint8Array {
    return encodeFrame({
      version: PROTOCOL_VERSION,
      type,
      msgId: msgId !== undefined ? msgId.slice() : this.randomBytes(16),
      targetDeviceId: targetDeviceId.slice(),
      timestampMs: BigInt(this.now()),
      payload,
    });
  }

  private async handleSocketMessage(data: unknown): Promise<void> {
    let bytes: Uint8Array;
    if (data instanceof ArrayBuffer) {
      bytes = new Uint8Array(data);
    } else if (data instanceof Uint8Array) {
      bytes = data;
    } else if (typeof Blob !== 'undefined' && data instanceof Blob) {
      bytes = new Uint8Array(await data.arrayBuffer());
    } else {
      return; // text frames are not part of the protocol
    }
    let frame: Frame;
    try {
      frame = decodeFrame(bytes);
    } catch {
      this.onTransportError?.('malformed frame from relay');
      return;
    }
    switch (frame.type) {
      case FrameType.AuthChallenge: {
        await this.handleAuthChallenge(frame);
        return;
      }
      case FrameType.AuthOk: {
        try {
          decodeAuthOkPayload(frame.payload);
        } catch {
          return;
        }
        await this.handleAuthOk();
        return;
      }
      case FrameType.PreKeyBundle: {
        const key = bytesToHex(frame.msgId);
        const pending = this.pendingFetches.get(key);
        if (pending === undefined) return;
        this.pendingFetches.delete(key);
        clearTimeout(pending.timer);
        try {
          pending.resolve(decodePreKeyBundlePayload(frame.payload));
        } catch {
          pending.reject(new Error('invalid prekey bundle from relay'));
        }
        return;
      }
      case FrameType.MsgDeliver: {
        // Serialize deliveries: ratchet state advances must not interleave.
        this.deliverChain = this.deliverChain.then(() => this.handleDeliver(frame));
        return;
      }
      case FrameType.MsgAck: {
        this.deliverChain = this.deliverChain.then(async () => {
          try {
            const ack = decodeMsgAckPayload(frame.payload);
            await this.onMessageAck?.(
              ack.ackedMsgId.slice(),
              ack.status === MsgAckStatus.Delivered ? 'DELIVERED' : 'REJECTED',
            );
          } catch {
            // malformed forwarded ACK: ignore (outbox entry retained)
          }
        });
        return;
      }
      case FrameType.Ping: {
        this.sendFrameBytes(this.makeFrame(FrameType.Pong, ZERO_DEVICE_ID, encodePongPayload(), frame.msgId));
        return;
      }
      case FrameType.Pong: {
        const key = bytesToHex(frame.msgId);
        const pending = this.pendingPings.get(key);
        if (pending !== undefined) {
          this.pendingPings.delete(key);
          const rtt = Math.max(0, this.now() - pending.atMs);
          this.lastRttMs = rtt;
          this.onRtt?.(rtt);
          pending.resolve?.(rtt);
        }
        return;
      }
      case FrameType.Error: {
        let code = 0;
        let reason = 'relay error';
        try {
          const decoded = decodeErrorPayload(frame.payload);
          code = decoded.code;
          reason = decoded.reason;
        } catch {
          // keep generic values
        }
        const key = bytesToHex(frame.msgId);
        const pendingFetch = this.pendingFetches.get(key);
        if (pendingFetch !== undefined) {
          this.pendingFetches.delete(key);
          clearTimeout(pendingFetch.timer);
          pendingFetch.reject(new Error(reason));
        }
        this.onErrorFrame?.(code, reason, key);
        return;
      }
      case FrameType.RtcConfig: {
        const key = bytesToHex(frame.msgId);
        const pending = this.pendingRtcConfigs.get(key);
        if (pending === undefined) return;
        this.pendingRtcConfigs.delete(key);
        clearTimeout(pending.timer);
        try {
          const decoded = decodeRtcConfigPayload(frame.payload);
          if (decoded.isRequest) {
            pending.reject(new Error('invalid RTC_CONFIG response'));
          } else {
            pending.resolve(decoded);
          }
        } catch {
          pending.reject(new Error('invalid RTC_CONFIG response'));
        }
        return;
      }
      case FrameType.RtcSignal: {
        try {
          const decoded = decodeRtcSignalPayload(frame.payload);
          void Promise.resolve(
            this.onRtcSignal?.({
              msgId: frame.msgId.slice(),
              subtype: decoded.subtype,
              payload: decoded.encryptedPayload.slice(),
            }),
          ).catch(() => undefined);
        } catch {
          // malformed signal payload: drop silently
        }
        return;
      }
      default:
        return;
    }
  }

  private async handleAuthChallenge(frame: Frame): Promise<void> {
    const socket = this.socket;
    let nonce: Uint8Array;
    try {
      nonce = decodeAuthChallengePayload(frame.payload).nonce;
    } catch {
      this.socket?.close();
      return;
    }
    let signed: { signatureHex: string; deviceIdHex: string; ed25519PublicKeyHex: string };
    try {
      signed = await this.vault.signAuthChallenge(bytesToHex(nonce));
    } catch {
      if (socket !== this.socket) return;
      this.onTransportError?.('unlock the vault to connect');
      this.socket?.close();
      return;
    }
    if (socket !== this.socket) return;
    const invite = this.inviteTokenHex !== null && INVITE_TOKEN_RE.test(this.inviteTokenHex)
      ? hexToBytes(this.inviteTokenHex)
      : null;
    const payload = encodeAuthResponsePayload({
      deviceId: hexToBytes(signed.deviceIdHex),
      ed25519PubKey: hexToBytes(signed.ed25519PublicKeyHex),
      signature: hexToBytes(signed.signatureHex),
      inviteToken: invite,
    });
    // Direct socket send: state is still 'authenticating', so
    // sendFrameBytes (which requires 'connected') must not gate this.
    try {
      this.socket?.send(encodeFrame({
        version: PROTOCOL_VERSION,
        type: FrameType.AuthResponse,
        msgId: this.randomBytes(16),
        targetDeviceId: ZERO_DEVICE_ID.slice(),
        timestampMs: BigInt(this.now()),
        payload,
      }));
    } catch {
      this.socket?.close();
    }
  }

  private async handleAuthOk(): Promise<void> {
    const socket = this.socket;
    if (!socket || this.state !== 'authenticating') return;
    this.inviteTokenHex = null; // single-use: admitted server-side (RAM)
    this.setState('connected');
    this.startHeartbeat();
    // Fresh prekey upload on every (re)connect (worker replenishes < 10).
    try {
      const bundle = await this.vault.ensurePreKeys({ minCount: PREKEY_FLOOR });
      const payload = encodePreKeyUploadPayload({
        identityEd25519PubKey: hexToBytes(bundle.ed25519PublicKeyHex),
        identityX25519PubKey: hexToBytes(bundle.x25519PublicKeyHex),
        signedPreKeyPubKey: hexToBytes(bundle.signedPreKeyPublicKeyHex),
        signedPreKeySignature: hexToBytes(bundle.signedPreKeySignatureHex),
        oneTimePreKeys: bundle.oneTimePreKeys.slice(0, 100).map((opk) => ({
          keyId: hexToBytes(opk.keyIdHex),
          pubKey: hexToBytes(opk.publicKeyHex),
        })),
      });
      if (socket !== this.socket) return;
      if (!this.sendFrameBytes(this.makeFrame(FrameType.PreKeyUpload, ZERO_DEVICE_ID, payload))) {
        this.disconnect(socket);
        return;
      }
    } catch {
      this.disconnect(socket);
      return;
    }
    // Re-register the browser push subscription on every authentication
    // (the relay keeps subscriptions in RAM only, so a restart — or this
    // reconnect — is when they are refreshed). Never prompts.
    void this.registerCurrentPushSubscription();
    // Flush the encrypted outbox (frames stay queued until ACK).
    try {
      const outbox = await this.vault.listOutbox();
      if (socket !== this.socket) return;
      for (const entry of outbox) {
        if (!this.sendFrameBytes(entry.frame)) {
          this.disconnect(socket);
          return;
        }
      }
    } catch {
      this.disconnect(socket);
      return;
    }
    await this.checkRelay(socket, true);
  }

  private async handleDeliver(frame: Frame): Promise<void> {
    let senderDeviceId: Uint8Array;
    let envelope: Uint8Array;
    try {
      const decoded = decodeMsgDeliverPayload(frame.payload);
      senderDeviceId = decoded.senderDeviceId.slice();
      envelope = decoded.envelope.slice();
    } catch {
      return;
    }
    if (this.onDeliver === null) {
      return; // no persistence handler registered: never ACK blind
    }
    let result: DeliverResult;
    try {
      result = await this.onDeliver({
        msgId: frame.msgId.slice(),
        senderDeviceId,
        envelope,
      });
    } catch {
      // Persistence/decryption failed transiently: no ACK, so a queued
      // mailbox copy is redelivered on the next reconnect.
      return;
    }
    const payload = encodeMsgAckPayload({
      ackedMsgId: frame.msgId.slice(),
      status: result === 'delivered' ? MsgAckStatus.Delivered : MsgAckStatus.Rejected,
    });
    this.sendFrameBytes(this.makeFrame(FrameType.MsgAck, ZERO_DEVICE_ID, payload));
  }
}
