/**
 * 1-to-1 E2EE voice/video call engine (Prompt 07).
 *
 * All SDP/ICE signaling is ratchet-encrypted end-to-end (via the existing
 * Double Ratchet session, MessagingService.encryptOuter/decryptOuter)
 * before being wrapped in RTC_SIGNAL frames — the relay only ever sees
 * opaque ciphertext plus its own routing metadata. A 1-byte routing tag
 * after the 16-byte sender hint separates call signals from file-transfer
 * signals so exactly one manager decrypts (ratchet keys are single-use).
 *
 * Low-end optimizations: 640×480@24fps on phones (1280×720 on desktop),
 * video sender capped at 600 kbps via setParameters, stats polling every
 * 2s for RTT/relay detection, and deterministic DeviceID glare resolution.
 * All MediaStreamTracks are stopped on hangup/error so camera/mic LEDs
 * turn off immediately (AGENTS.md §1.3 main-thread rule: crypto stays in
 * the vault worker; this module only orchestrates WebRTC objects).
 */

import { bytesToHex, concatBytes, hexToBytes, utf8Encode } from '../crypto/bytes';
import { RtcSignalSubtype, type RtcConfigPayload } from '../protocol';
import { SIGNAL_ROUTE_CALL } from './fileTransfer';

export type CallUiState = 'idle' | 'outgoing-ringing' | 'incoming-ringing' | 'connecting' | 'active' | 'ended';
export type CallQuality = 'excellent' | 'good' | 'poor' | null;

export interface CallSnapshot {
  callId: string;
  peerHex: string;
  peerName: string;
  direction: 'out' | 'in';
  video: boolean;
  state: CallUiState;
  startedAt: number | null;
  endedAt: number | null;
  endReason: string | null;
  muted: boolean;
  cameraOff: boolean;
  facing: 'user' | 'environment';
  connectionState: string;
  iceState: string;
  usingTurn: boolean | null;
  rttMs: number | null;
  quality: CallQuality;
  audioOutputId: string;
  /** Human-readable failure reason when state is 'ended' (Fix 1). */
  failureReason?: string;
}

/** Map a call-setup/ICE failure to a concise non-secret human reason (Fix 1). */
export function describeCallFailure(error: unknown): string {
  const name = error instanceof Error ? error.name : '';
  const message = error instanceof Error ? error.message : String(error ?? '');
  if (name === 'NotAllowedError' || /permission denied|not allowed/i.test(message)) {
    return 'Camera/mic permission denied';
  }
  if (name === 'NotFoundError' || /no camera|no microphone|requested device not found|devices not found/i.test(message)) {
    return 'No camera or microphone found';
  }
  if (name === 'NotReadableError' || /could not be read|device.*busy/i.test(message)) {
    return 'Camera/mic is busy';
  }
  if (/transport not connected|not connected|socket.*closed/i.test(message)) {
    return 'Relay not connected';
  }
  if (/unknown device|prekey fetch|invalid prekey bundle|no session|session not found|unable to unlock/i.test(message)) {
    return 'Peer offline';
  }
  if (/ice|RTCPeerConnection|createOffer|setLocalDescription|setRemoteDescription/i.test(message)) {
    return 'NAT/ICE connection failed — configure TURN';
  }
  return 'Call could not be set up';
}

export interface MediaTrackLike {
  kind: string;
  enabled: boolean;
  readyState: string;
  stop(): void;
  label?: string;
}

export interface MediaStreamLike {
  getTracks(): MediaTrackLike[];
  getAudioTracks(): MediaTrackLike[];
  getVideoTracks(): MediaTrackLike[];
  addTrack(track: MediaTrackLike): void;
  removeTrack?(track: MediaTrackLike): void;
}

export interface RtpSenderLike {
  track: MediaTrackLike | null;
  setParameters(parameters: unknown): Promise<void> | void;
  replaceTrack(track: MediaTrackLike | null): Promise<void>;
}

export interface CallPeerConnectionLike {
  createOffer(options?: { iceRestart?: boolean }): Promise<unknown>;
  createAnswer(): Promise<unknown>;
  setLocalDescription(description?: unknown): Promise<void>;
  setRemoteDescription(description: unknown): Promise<void>;
  addIceCandidate?(candidate: unknown): Promise<void>;
  addTrack(track: MediaTrackLike, stream: MediaStreamLike): RtpSenderLike;
  getSenders(): RtpSenderLike[];
  localDescription: unknown;
  restartIce?(): void;
  getStats?(): Promise<Map<string, Record<string, unknown>>>;
  close(): void;
  connectionState?: string;
  iceConnectionState?: string;
  onicecandidate: ((event: { candidate: unknown }) => void) | null;
  ontrack: ((event: { track: MediaTrackLike; streams?: MediaStreamLike[] }) => void) | null;
  onconnectionstatechange: ((event: unknown) => void) | null;
  oniceconnectionstatechange: ((event: unknown) => void) | null;
}

export interface CallSignalingLike {
  encryptSignal(peerHex: string, plaintext: Uint8Array): Promise<Uint8Array>;
  decryptSignal(peerHex: string, outer: Uint8Array): Promise<Uint8Array>;
}

export interface CallTransportLike {
  sendRtcSignal(peerHex: string, subtype: RtcSignalSubtype, payload: Uint8Array): string | null;
  requestRtcConfig(): Promise<RtcConfigPayload>;
}

export interface AudioOutputDevice {
  deviceId: string;
  label: string;
  kind: string;
}

export interface CallMediaDevicesLike {
  getUserMedia(constraints: unknown): Promise<MediaStreamLike>;
  enumerateDevices?(): Promise<AudioOutputDevice[]>;
}

export interface CallManagerCallbacks {
  onChange: (snapshot: CallSnapshot) => void;
  onLocalStream: (stream: MediaStreamLike | null) => void;
  onRemoteStream: (stream: MediaStreamLike | null) => void;
}

export interface CallManagerDeps {
  signaling: CallSignalingLike;
  transport: CallTransportLike;
  ownDeviceIdHex: string;
  callbacks: CallManagerCallbacks;
  peerConnectionFactory?: (iceServers: RTCIceServer[]) => CallPeerConnectionLike;
  mediaDevices?: CallMediaDevicesLike;
  randomBytes?: (n: number) => Uint8Array;
  now?: () => number;
  userAgent?: string;
  screenWidth?: number;
  ringTimeoutMs?: number;
  connectTimeoutMs?: number;
}

export const RING_TIMEOUT_MS = 45_000;
export const CONNECT_TIMEOUT_MS = 30_000;
export const VIDEO_MAX_BITRATE_BPS = 600_000;
export const AUDIO_MAX_BITRATE_BPS = 32_000;

export const DEFAULT_CALL_ICE_SERVERS: RTCIceServer[] = [
  { urls: 'stun:stun.cloudflare.com:3478' },
  { urls: 'stun:stun.l.google.com:19302' },
];

/** Desktop-class heuristic for the 720p tier (phones stay at 480p). */
export function isDesktopLike(userAgent: string, screenWidth: number): boolean {
  if (/android|iphone|ipad|ipod|mobile/i.test(userAgent)) return false;
  return screenWidth >= 768;
}

export function videoConstraintsFor(desktop: boolean): Record<string, unknown> {
  return desktop
    ? { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 24, max: 24 } }
    : { width: { ideal: 640 }, height: { ideal: 480 }, frameRate: { ideal: 24, max: 24 } };
}

type CallSignalMessage =
  | { action: 'call-offer'; callId: string; video: boolean; sdp: unknown; update?: boolean; iceRestart?: boolean }
  | { action: 'call-answer'; callId: string; sdp: unknown }
  | { action: 'call-ice'; callId: string; candidate: unknown }
  | { action: 'call-hangup'; callId: string; reason?: string };

interface ActiveCall {
  snapshot: CallSnapshot;
  pc?: CallPeerConnectionLike;
  localStream?: MediaStreamLike;
  remoteStream?: MediaStreamLike;
  pendingOfferSdp?: unknown;
  ringTimer?: ReturnType<typeof setTimeout>;
  connectTimer?: ReturnType<typeof setTimeout>;
  statsTimer?: ReturnType<typeof setInterval>;
  restartingIce: boolean;
  ended: boolean;
  // ICE candidate plumbing (real browsers reject/discard candidates that
  // arrive before a remote description exists, and trickle gathered
  // during setLocalDescription can overtake the offer/answer signal):
  remoteDescriptionSet: boolean;
  /** Inbound candidates waiting for pc + remote description. */
  pendingIceCandidates: unknown[];
  /** Outbound candidates held until the initial offer/answer is sent. */
  outboundIceQueue: unknown[];
  /** True once the initial offer/answer signal has been sent. */
  signalingReady: boolean;
  /** MsgID hex of the in-flight offer signal (relay UNKNOWN_DEVICE correlation). */
  offerSignalId: string | null;
}

function defaultRandomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

function serializeCandidate(candidate: unknown): unknown {
  if (candidate === null || candidate === undefined) return null;
  const record = candidate as Record<string, unknown>;
  if (typeof record['toJSON'] === 'function') {
    return (record['toJSON'] as () => unknown).call(candidate);
  }
  return {
    candidate: record['candidate'] ?? '',
    sdpMid: record['sdpMid'] ?? null,
    sdpMLineIndex: record['sdpMLineIndex'] ?? null,
    usernameFragment: record['usernameFragment'] ?? null,
  };
}

export class CallManager {
  private current: ActiveCall | null = null;
  private lastSnapshot: CallSnapshot | null = null;
  private iceServersCache: RTCIceServer[] | null = null;
  private readonly ownDeviceId: Uint8Array;

  constructor(private readonly deps: CallManagerDeps) {
    this.ownDeviceId = hexToBytes(deps.ownDeviceIdHex);
  }

  get snapshot(): CallSnapshot | null {
    return this.current !== null ? { ...this.current.snapshot } : this.lastSnapshot;
  }

  get state(): CallUiState {
    return this.current?.snapshot.state ?? 'idle';
  }

  private mediaDevices(): CallMediaDevicesLike {
    if (this.deps.mediaDevices !== undefined) return this.deps.mediaDevices;
    return navigator.mediaDevices as unknown as CallMediaDevicesLike;
  }

  private randomBytes(n: number): Uint8Array {
    return (this.deps.randomBytes ?? defaultRandomBytes)(n);
  }

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  private desktop(): boolean {
    const ua = this.deps.userAgent ?? (typeof navigator !== 'undefined' ? navigator.userAgent : '');
    const width = this.deps.screenWidth ?? (typeof screen !== 'undefined' ? screen.width : 0);
    return isDesktopLike(ua, width);
  }

  private emit(call: ActiveCall): void {
    this.lastSnapshot = { ...call.snapshot };
    this.deps.callbacks.onChange({ ...call.snapshot });
  }

  private setState(call: ActiveCall, state: CallUiState): void {
    call.snapshot.state = state;
    this.emit(call);
  }

  private async fetchIceServers(): Promise<RTCIceServer[]> {
    if (this.iceServersCache !== null) return this.iceServersCache;
    try {
      const config = await this.deps.transport.requestRtcConfig();
      const servers: RTCIceServer[] = config.servers.map((s) => ({
        urls: s.url,
        ...(s.username.length > 0 ? { username: s.username } : {}),
        ...(s.credential.length > 0 ? { credential: s.credential } : {}),
      }));
      this.iceServersCache = servers.length > 0 ? servers : DEFAULT_CALL_ICE_SERVERS;
    } catch {
      this.iceServersCache = DEFAULT_CALL_ICE_SERVERS;
    }
    return this.iceServersCache;
  }

  private createPeerConnection(iceServers: RTCIceServer[]): CallPeerConnectionLike {
    if (this.deps.peerConnectionFactory !== undefined) {
      return this.deps.peerConnectionFactory(iceServers);
    }
    return new RTCPeerConnection({ iceServers }) as unknown as CallPeerConnectionLike;
  }

  private async sendSignal(peerHex: string, message: CallSignalMessage, subtype: RtcSignalSubtype): Promise<string | null> {
    const outer = await this.deps.signaling.encryptSignal(peerHex, utf8Encode(JSON.stringify(message)));
    const wire = concatBytes(this.ownDeviceId, new Uint8Array([SIGNAL_ROUTE_CALL]), outer);
    return this.deps.transport.sendRtcSignal(peerHex, subtype, wire);
  }

  // --- ICE candidate plumbing -------------------------------------------------
  // Real RTCPeerConnections throw InvalidStateError from addIceCandidate
  // before a remote description is set, and candidates gathered during
  // setLocalDescription can be encrypted/sent BEFORE the offer/answer
  // that must precede them. Both directions are therefore queued and
  // flushed in order at the right moment (Bug: stuck "connecting").

  private queueOrSendIce(call: ActiveCall, candidate: unknown): void {
    if (candidate === null || candidate === undefined || call.ended) return;
    if (!call.signalingReady) {
      if (call.outboundIceQueue.length < 128) call.outboundIceQueue.push(candidate);
      return;
    }
    void this.sendSignal(
      call.snapshot.peerHex,
      { action: 'call-ice', callId: call.snapshot.callId, candidate },
      RtcSignalSubtype.IceCandidate,
    ).catch(() => undefined);
  }

  /** Open the outbound gate (initial offer/answer sent) and flush held candidates in order. */
  private flushOutboundIce(call: ActiveCall): void {
    call.signalingReady = true;
    const queued = call.outboundIceQueue.splice(0, call.outboundIceQueue.length);
    for (const candidate of queued) {
      void this.sendSignal(
        call.snapshot.peerHex,
        { action: 'call-ice', callId: call.snapshot.callId, candidate },
        RtcSignalSubtype.IceCandidate,
      ).catch(() => undefined);
    }
  }

  private async addRemoteIce(call: ActiveCall, candidate: unknown): Promise<void> {
    if (candidate === null || candidate === undefined || call.ended) return;
    if (call.pc === undefined || !call.remoteDescriptionSet) {
      if (call.pendingIceCandidates.length < 128) call.pendingIceCandidates.push(candidate);
      return;
    }
    await call.pc.addIceCandidate?.(candidate).catch(() => undefined);
  }

  private async flushPendingIce(call: ActiveCall): Promise<void> {
    if (call.pc === undefined || !call.remoteDescriptionSet) return;
    const queued = call.pendingIceCandidates.splice(0, call.pendingIceCandidates.length);
    for (const candidate of queued) {
      await call.pc.addIceCandidate?.(candidate).catch(() => undefined);
    }
  }

  /** Watchdog: a call stuck in `connecting` (no ICE connectivity) ends as failed instead of spinning forever. */
  private startConnectTimer(call: ActiveCall): void {
    this.clearConnectTimer(call);
    const timeoutMs = this.deps.connectTimeoutMs ?? CONNECT_TIMEOUT_MS;
    call.connectTimer = setTimeout(() => {
      call.connectTimer = undefined;
      if (!call.ended && call.snapshot.state === 'connecting' && this.current === call) {
        this.endCall('failed', { notify: true, failureReason: 'NAT/ICE connection failed — configure TURN' });
      }
    }, timeoutMs);
  }

  private clearConnectTimer(call: ActiveCall): void {
    if (call.connectTimer !== undefined) {
      clearTimeout(call.connectTimer);
      call.connectTimer = undefined;
    }
  }

  private applySenderBitrates(pc: CallPeerConnectionLike, stream: MediaStreamLike): void {
    for (const track of stream.getTracks()) {
      const sender = pc.getSenders().find((s) => s.track === track);
      if (sender === undefined) continue;
      try {
        if (track.kind === 'video') {
          void Promise.resolve(
            sender.setParameters({ encodings: [{ maxBitrate: VIDEO_MAX_BITRATE_BPS, maxFramerate: 24 }] }),
          ).catch(() => undefined);
        } else if (track.kind === 'audio') {
          void Promise.resolve(
            sender.setParameters({ encodings: [{ maxBitrate: AUDIO_MAX_BITRATE_BPS }] }),
          ).catch(() => undefined);
        }
      } catch {
        // setParameters unsupported on this embedding: defaults apply
      }
    }
  }

  private addLocalTracks(pc: CallPeerConnectionLike, stream: MediaStreamLike): void {
    for (const track of stream.getTracks()) {
      pc.addTrack(track, stream);
    }
    this.applySenderBitrates(pc, stream);
  }

  private wirePeerConnection(call: ActiveCall, pc: CallPeerConnectionLike): void {
    pc.onicecandidate = (event) => {
      // Queue until the initial offer/answer has been sent so candidates
      // gathered during setLocalDescription cannot overtake it on the wire.
      this.queueOrSendIce(call, serializeCandidate(event.candidate));
    };
    pc.ontrack = (event) => {
      const stream = event.streams?.[0] ?? call.remoteStream;
      if (stream !== undefined && stream !== null) {
        call.remoteStream = stream;
        this.deps.callbacks.onRemoteStream(stream);
      }
    };
    pc.onconnectionstatechange = () => {
      const connState = pc.connectionState ?? '';
      call.snapshot.connectionState = connState;
      if (connState === 'connected' && !call.ended) {
        if (call.snapshot.state !== 'active') {
          call.snapshot.startedAt = call.snapshot.startedAt ?? this.now();
          this.clearRingTimer(call);
          this.clearConnectTimer(call);
          this.setState(call, 'active');
          this.startStatsPolling(call);
        } else {
          this.emit(call);
        }
      } else if (connState === 'failed' && !call.ended) {
        void this.handleIceFailure(call);
      } else {
        this.emit(call);
      }
    };
    pc.oniceconnectionstatechange = () => {
      const iceState = pc.iceConnectionState ?? '';
      call.snapshot.iceState = iceState;
      if (iceState === 'failed' && !call.ended) {
        void this.handleIceFailure(call);
        return;
      }
      this.emit(call);
    };
  }

  private async handleIceFailure(call: ActiveCall): Promise<void> {
    if (call.ended || call.restartingIce || call.pc === undefined) return;
    const state = call.snapshot.state;
    if (state !== 'active' && state !== 'connecting' && state !== 'outgoing-ringing') return;
    call.restartingIce = true;
    // Hold candidates gathered by the restart until its offer is sent.
    call.signalingReady = false;
    try {
      call.pc.restartIce?.();
      const offer = await call.pc.createOffer({ iceRestart: true });
      await call.pc.setLocalDescription(offer);
      call.offerSignalId = await this.sendSignal(
        call.snapshot.peerHex,
        { action: 'call-offer', callId: call.snapshot.callId, video: call.snapshot.video, sdp: call.pc.localDescription, update: true, iceRestart: true },
        RtcSignalSubtype.Offer,
      );
      this.flushOutboundIce(call);
      if (call.snapshot.state === 'connecting') this.startConnectTimer(call);
    } catch {
      this.endCall('failed', { notify: true, failureReason: 'NAT/ICE connection failed — configure TURN' });
    } finally {
      call.restartingIce = false;
    }
  }

  private clearRingTimer(call: ActiveCall): void {
    if (call.ringTimer !== undefined) {
      clearTimeout(call.ringTimer);
      call.ringTimer = undefined;
    }
  }

  private startRingTimer(call: ActiveCall): void {
    this.clearRingTimer(call);
    const timeoutMs = this.deps.ringTimeoutMs ?? RING_TIMEOUT_MS;
    call.ringTimer = setTimeout(() => {
      if (call.ended) return;
      this.endCall(call.snapshot.state === 'incoming-ringing' ? 'missed' : 'timeout', { notify: true });
    }, timeoutMs);
  }

  private startStatsPolling(call: ActiveCall): void {
    this.stopStatsPolling(call);
    call.statsTimer = setInterval(() => {
      void this.pollStats(call);
    }, 2000);
  }

  private stopStatsPolling(call: ActiveCall): void {
    if (call.statsTimer !== undefined) {
      clearInterval(call.statsTimer);
      call.statsTimer = undefined;
    }
  }

  private async pollStats(call: ActiveCall): Promise<void> {
    const pc = call.pc;
    if (pc === undefined || typeof pc.getStats !== 'function' || call.ended) return;
    let stats: Map<string, Record<string, unknown>>;
    try {
      stats = await pc.getStats();
    } catch {
      return;
    }
    const byId = new Map<string, Record<string, unknown>>();
    let pair: Record<string, unknown> | null = null;
    for (const [id, entry] of stats.entries()) {
      byId.set(id, entry);
      if (entry['type'] === 'candidate-pair' && entry['state'] === 'succeeded') {
        pair = entry;
      }
    }
    if (pair === null) return;
    const local = byId.get(String(pair['localCandidateId'] ?? ''));
    const remote = byId.get(String(pair['remoteCandidateId'] ?? ''));
    call.snapshot.usingTurn = local?.['candidateType'] === 'relay' || remote?.['candidateType'] === 'relay';
    const rttSec = typeof pair['currentRoundTripTime'] === 'number'
      ? (pair['currentRoundTripTime'] as number)
      : null;
    call.snapshot.rttMs = rttSec !== null ? Math.round(rttSec * 1000) : null;
    call.snapshot.quality = call.snapshot.rttMs === null
      ? null
      : call.snapshot.rttMs < 150
        ? 'excellent'
        : call.snapshot.rttMs < 400
          ? 'good'
          : 'poor';
    this.emit(call);
  }

  private newSnapshot(input: {
    callId: string;
    peerHex: string;
    peerName: string;
    direction: 'out' | 'in';
    video: boolean;
    state: CallUiState;
  }): CallSnapshot {
    return {
      ...input,
      startedAt: null,
      endedAt: null,
      endReason: null,
      muted: false,
      cameraOff: !input.video,
      facing: 'user',
      connectionState: 'new',
      iceState: 'new',
      usingTurn: null,
      rttMs: null,
      quality: null,
      audioOutputId: '',
    };
  }

  private stopAllTracks(stream: MediaStreamLike | undefined): void {
    if (stream === undefined) return;
    for (const track of stream.getTracks()) {
      try {
        track.enabled = false;
        track.stop();
      } catch {
        // already stopped
      }
    }
  }

  private cleanupCall(call: ActiveCall): void {
    this.clearRingTimer(call);
    this.clearConnectTimer(call);
    call.pendingIceCandidates.length = 0;
    call.outboundIceQueue.length = 0;
    this.stopStatsPolling(call);
    this.stopAllTracks(call.localStream);
    this.stopAllTracks(call.remoteStream);
    try {
      call.pc?.close();
    } catch {
      // already closed
    }
    call.pc = undefined;
    call.localStream = undefined;
    call.remoteStream = undefined;
    this.deps.callbacks.onLocalStream(null);
    this.deps.callbacks.onRemoteStream(null);
  }

  /** End the current call (or no-op when idle). Emits an 'ended' snapshot. */
  endCall(reason: string = 'hangup', options: { notify?: boolean; failureReason?: string } = {}): void {
    const call = this.current;
    if (call === null || call.ended) return;
    call.ended = true;
    call.snapshot.endedAt = this.now();
    call.snapshot.endReason = reason;
    if (options.failureReason !== undefined) call.snapshot.failureReason = options.failureReason;
    call.snapshot.state = 'ended';
    if (options.notify !== false) {
      void this.sendSignal(
        call.snapshot.peerHex,
        { action: 'call-hangup', callId: call.snapshot.callId, reason },
        RtcSignalSubtype.Hangup,
      ).catch(() => undefined);
    }
    this.emit(call);
    this.cleanupCall(call);
    this.current = null;
  }

  /** Start an outgoing call. Throws when a call is already in progress. */
  async startCall(peerHex: string, options: { video: boolean; peerName?: string }): Promise<CallSnapshot> {
    if (this.current !== null) {
      throw new Error('call already in progress');
    }
    const callId = bytesToHex(this.randomBytes(16));
    const iceServers = await this.fetchIceServers();
    const stream = await this.mediaDevices().getUserMedia({
      audio: true,
      video: options.video ? videoConstraintsFor(this.desktop()) : false,
    });
    const call: ActiveCall = {
      snapshot: this.newSnapshot({
        callId,
        peerHex,
        peerName: options.peerName ?? peerHex,
        direction: 'out',
        video: options.video,
        state: 'connecting',
      }),
      localStream: stream,
      restartingIce: false,
      ended: false,
      remoteDescriptionSet: false,
      pendingIceCandidates: [],
      outboundIceQueue: [],
      signalingReady: false,
      offerSignalId: null,
    };
    this.current = call;
    this.deps.callbacks.onLocalStream(stream);
    const pc = this.createPeerConnection(iceServers);
    call.pc = pc;
    this.wirePeerConnection(call, pc);
    this.addLocalTracks(pc, stream);
    try {
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      const msgId = await this.sendSignal(
        peerHex,
        { action: 'call-offer', callId, video: options.video, sdp: pc.localDescription },
        RtcSignalSubtype.Offer,
      );
      if (msgId === null) {
        throw new Error('transport not connected');
      }
      call.offerSignalId = msgId;
      // Offer is on the wire first; candidates gathered during
      // setLocalDescription were held and now flush in order.
      this.flushOutboundIce(call);
    } catch (error) {
      this.endCall('failed', { notify: false, failureReason: describeCallFailure(error) });
      throw error;
    }
    this.setState(call, 'outgoing-ringing');
    this.startRingTimer(call);
    return { ...call.snapshot };
  }

  /** Accept a ringing incoming call (voice or video). */
  async acceptCall(video: boolean): Promise<void> {
    const call = this.current;
    if (call === null || call.snapshot.state !== 'incoming-ringing' || call.pendingOfferSdp === undefined) {
      throw new Error('callManager: no incoming call to accept');
    }
    this.clearRingTimer(call);
    const iceServers = await this.fetchIceServers();
    // Reuse an existing local stream (glare-yield path) when it has what we need.
    let stream = call.localStream;
    const needsAudio = stream === undefined || stream.getAudioTracks().length === 0;
    const needsVideo = video && (stream === undefined || stream.getVideoTracks().length === 0);
    if (needsAudio || needsVideo) {
      const fresh = await this.mediaDevices().getUserMedia({
        audio: needsAudio ? true : false,
        video: needsVideo ? videoConstraintsFor(this.desktop()) : false,
      });
      if (call.ended || this.current !== call) {
        // Hangup landed while getUserMedia was in flight: stop the fresh
        // tracks immediately so camera/mic LEDs turn off.
        for (const track of fresh.getTracks()) {
          try { track.stop(); } catch { /* already stopped */ }
        }
        return;
      }
      if (stream === undefined) {
        stream = fresh;
        call.localStream = stream;
        this.deps.callbacks.onLocalStream(stream);
      } else {
        for (const track of fresh.getTracks()) stream.addTrack(track);
      }
    }
    call.snapshot.video = video;
    call.snapshot.cameraOff = !video;
    const pc = this.createPeerConnection(iceServers);
    call.pc = pc;
    this.wirePeerConnection(call, pc);
    this.addLocalTracks(pc, stream as MediaStreamLike);
    this.setState(call, 'connecting');
    this.startConnectTimer(call);
    try {
      await pc.setRemoteDescription(call.pendingOfferSdp);
      call.remoteDescriptionSet = true;
      // Candidates that arrived while ringing were queued: apply them now
      // that a remote description exists (real browsers reject earlier).
      await this.flushPendingIce(call);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      await this.sendSignal(
        call.snapshot.peerHex,
        { action: 'call-answer', callId: call.snapshot.callId, sdp: pc.localDescription },
        RtcSignalSubtype.Answer,
      );
      this.flushOutboundIce(call);
    } catch (error) {
      // Never leave the UI stuck on "connecting" after a failed accept:
      // end (and log) the call as failed, then surface the error.
      this.endCall('failed', { notify: true, failureReason: describeCallFailure(error) });
      throw error;
    }
  }

  /** Decline a ringing incoming call. */
  declineCall(): void {
    this.endCall('declined', { notify: true });
  }

  toggleMute(): void {
    const call = this.current;
    if (call?.localStream === undefined) return;
    const audioTracks = call.localStream.getAudioTracks();
    if (audioTracks.length === 0) return;
    const target = !(audioTracks[0]?.enabled ?? true);
    for (const track of audioTracks) track.enabled = target;
    call.snapshot.muted = !target;
    this.emit(call);
  }

  /** Toggle camera; enabling on a voice call upgrades with renegotiation. */
  async toggleCamera(): Promise<void> {
    const call = this.current;
    if (call === null || call.localStream === undefined || call.pc === undefined) return;
    const videoTracks = call.localStream.getVideoTracks();
    if (videoTracks.length > 0) {
      const target = !(videoTracks[0]?.enabled ?? true);
      for (const track of videoTracks) track.enabled = target;
      call.snapshot.cameraOff = !target;
      this.emit(call);
      return;
    }
    // No video track yet: acquire one and renegotiate (upgrade).
    const stream = await this.mediaDevices().getUserMedia({
      audio: false,
      video: videoConstraintsFor(this.desktop()),
    });
    if (call.ended || this.current !== call) {
      for (const track of stream.getTracks()) {
        try { track.stop(); } catch { /* already stopped */ }
      }
      return;
    }
    for (const track of stream.getTracks()) {
      call.localStream.addTrack(track);
      call.pc.addTrack(track, call.localStream);
    }
    this.applySenderBitrates(call.pc, call.localStream);
    call.snapshot.video = true;
    call.snapshot.cameraOff = false;
    const offer = await call.pc.createOffer();
    await call.pc.setLocalDescription(offer);
    await this.sendSignal(
      call.snapshot.peerHex,
      { action: 'call-offer', callId: call.snapshot.callId, video: true, sdp: call.pc.localDescription, update: true },
      RtcSignalSubtype.Offer,
    );
    this.emit(call);
  }

  /** Flip front/back camera via replaceTrack (no renegotiation needed). */
  async switchCamera(): Promise<void> {
    const call = this.current;
    if (call === null || call.localStream === undefined || call.pc === undefined) return;
    const current = call.localStream.getVideoTracks()[0];
    if (current === undefined) return;
    const facing = call.snapshot.facing === 'user' ? 'environment' : 'user';
    const stream = await this.mediaDevices().getUserMedia({
      audio: false,
      video: { ...videoConstraintsFor(this.desktop()), facingMode: { exact: facing } },
    });
    if (call.ended || this.current !== call) {
      for (const track of stream.getTracks()) {
        try { track.stop(); } catch { /* already stopped */ }
      }
      return;
    }
    const next = stream.getVideoTracks()[0];
    if (next === undefined) return;
    const sender = call.pc.getSenders().find((s) => s.track?.kind === 'video');
    if (sender !== undefined) {
      await sender.replaceTrack(next).catch(() => undefined);
    }
    call.localStream.removeTrack?.(current);
    call.localStream.addTrack(next);
    try {
      current.stop();
    } catch {
      // already stopped
    }
    call.snapshot.facing = facing;
    this.emit(call);
  }

  async listAudioOutputs(): Promise<AudioOutputDevice[]> {
    const enumerate = this.mediaDevices().enumerateDevices;
    if (enumerate === undefined) return [];
    try {
      const devices = await enumerate.call(this.mediaDevices());
      return devices.filter((d) => d.kind === 'audiooutput');
    } catch {
      return [];
    }
  }

  setAudioOutput(deviceId: string): void {
    const call = this.current;
    if (call === null) return;
    call.snapshot.audioOutputId = deviceId;
    this.emit(call);
  }

  /**
   * Correlate a relay ERROR frame (UNKNOWN_DEVICE) with our in-flight
   * offer: the target device is not currently reachable, so fail the
   * call fast with a human reason instead of ringing to timeout.
   * Returns true when the error belonged to this call.
   */
  handleSignalError(msgIdHex: string): boolean {
    const call = this.current;
    if (call === null || call.ended || call.offerSignalId === null) return false;
    if (call.offerSignalId.toLowerCase() !== msgIdHex.toLowerCase()) return false;
    call.offerSignalId = null;
    this.endCall('failed', { notify: false, failureReason: 'Peer offline' });
    return true;
  }

  /** Route an inbound RTC_SIGNAL payload (sender16 ‖ route ‖ outer). */
  async handleSignal(payloadWire: Uint8Array): Promise<void> {
    if (payloadWire.length <= 17) return;
    if ((payloadWire[16] ?? 0) !== SIGNAL_ROUTE_CALL) return;
    const senderHex = bytesToHex(payloadWire.subarray(0, 16));
    const outer = payloadWire.subarray(17);
    let plaintext: Uint8Array;
    try {
      plaintext = await this.deps.signaling.decryptSignal(senderHex, outer);
    } catch {
      return;
    }
    let message: CallSignalMessage;
    try {
      message = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext)) as CallSignalMessage;
    } catch {
      return;
    }
    switch (message.action) {
      case 'call-offer':
        await this.handleOffer(senderHex, message);
        return;
      case 'call-answer': {
        const call = this.current;
        if (call !== null && call.snapshot.callId === message.callId && call.pc !== undefined) {
          if (call.remoteDescriptionSet) return; // duplicate answer: ignore
          try {
            await call.pc.setRemoteDescription(message.sdp);
          } catch (error) {
            this.endCall('failed', { notify: true, failureReason: describeCallFailure(error) });
            return;
          }
          call.offerSignalId = null;
          call.remoteDescriptionSet = true;
          await this.flushPendingIce(call);
          if (call.snapshot.state === 'outgoing-ringing') {
            this.setState(call, 'connecting');
            this.startConnectTimer(call);
          }
        }
        return;
      }
      case 'call-ice': {
        const call = this.current;
        if (call !== null && call.snapshot.callId === message.callId) {
          // Queue until a PC + remote description exist (candidates
          // trickling in while ringing / before the answer were
          // previously discarded by real browsers — stuck "connecting").
          await this.addRemoteIce(call, message.candidate);
        }
        return;
      }
      case 'call-hangup': {
        const call = this.current;
        if (call !== null && call.snapshot.callId === message.callId) {
          this.endCall(message.reason ?? 'remote', { notify: false });
        }
        return;
      }
      default:
        return;
    }
  }

  private async handleOffer(
    senderHex: string,
    message: Extract<CallSignalMessage, { action: 'call-offer' }>,
  ): Promise<void> {
    const call = this.current;
    if (
      call !== null &&
      (call.snapshot.state === 'active' || call.snapshot.state === 'connecting') &&
      call.snapshot.callId === message.callId &&
      message.update === true
    ) {
      // Mid-call renegotiation (video upgrade / ICE restart). Also valid
      // while still `connecting` (ICE restart before first connect) —
      // previously ignored, which stranded the restarting side.
      if (call.pc !== undefined) {
        try {
          await call.pc.setRemoteDescription(message.sdp);
          call.remoteDescriptionSet = true;
          await this.flushPendingIce(call);
          const answer = await call.pc.createAnswer();
          await call.pc.setLocalDescription(answer);
          call.snapshot.video = message.video;
          await this.sendSignal(
            senderHex,
            { action: 'call-answer', callId: message.callId, sdp: call.pc.localDescription },
            RtcSignalSubtype.Answer,
          );
          this.flushOutboundIce(call);
        } catch {
          // Renegotiation failed; keep the existing call alive if it was
          // established, the connect watchdog ends it if it never connects.
        }
      }
      return;
    }
    if (call !== null && call.snapshot.peerHex !== senderHex && call.snapshot.state !== 'ended') {
      // Busy with someone else.
      void this.sendSignal(
        senderHex,
        { action: 'call-hangup', callId: message.callId, reason: 'busy' },
        RtcSignalSubtype.Hangup,
      ).catch(() => undefined);
      return;
    }
    if (call !== null && call.snapshot.state === 'outgoing-ringing' && call.snapshot.peerHex === senderHex) {
      // Glare: deterministic tie-break on DeviceID — the lexicographically
      // smaller DeviceID's offer wins; the larger side yields and answers.
      const ownHex = this.deps.ownDeviceIdHex.toLowerCase();
      if (ownHex < senderHex.toLowerCase()) {
        return; // we win: ignore their offer, ours is already out
      }
      // Yield: drop our peer connection (keep local tracks for accept()).
      this.clearRingTimer(call);
      try {
        call.pc?.close();
      } catch {
        // already closed
      }
      call.pc = undefined;
      this.current = null;
      this.lastSnapshot = { ...call.snapshot, state: 'idle' };
    }
    if (this.current !== null) {
      return; // already ringing/connecting with this peer: ignore duplicates
    }
    const incoming: ActiveCall = {
      snapshot: this.newSnapshot({
        callId: message.callId,
        peerHex: senderHex,
        peerName: senderHex,
        direction: 'in',
        video: message.video === true,
        state: 'incoming-ringing',
      }),
      pendingOfferSdp: message.sdp,
      restartingIce: false,
      ended: false,
      remoteDescriptionSet: false,
      pendingIceCandidates: [],
      outboundIceQueue: [],
      signalingReady: false,
      offerSignalId: null,
    };
    this.current = incoming;
    this.emit(incoming);
    this.startRingTimer(incoming);
  }

  close(): void {
    if (this.current !== null) {
      this.endCall('hangup', { notify: false });
    }
  }
}
