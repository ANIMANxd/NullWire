import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { bytesToHex, concatBytes, hexToBytes, utf8Encode } from '../../crypto/bytes';
import { RtcSignalSubtype, type RtcConfigPayload } from '../../protocol';
import {
  CallManager,
  isDesktopLike,
  videoConstraintsFor,
  type CallPeerConnectionLike,
  type CallSnapshot,
  type MediaStreamLike,
  type MediaTrackLike,
  type RtpSenderLike,
} from '../callManager';
import { SIGNAL_ROUTE_CALL } from '../fileTransfer';

class FakeTrack implements MediaTrackLike {
  enabled = true;
  readyState = 'live';
  stop = vi.fn(() => {
    this.readyState = 'ended';
  });
  constructor(
    readonly kind: string,
    readonly label = `${kind}-track`,
  ) {}
}

class FakeStream implements MediaStreamLike {
  constructor(public tracks: FakeTrack[] = []) {}
  getTracks(): MediaTrackLike[] {
    return [...this.tracks];
  }
  getAudioTracks(): MediaTrackLike[] {
    return this.tracks.filter((t) => t.kind === 'audio');
  }
  getVideoTracks(): MediaTrackLike[] {
    return this.tracks.filter((t) => t.kind === 'video');
  }
  addTrack(track: MediaTrackLike): void {
    this.tracks.push(track as FakeTrack);
  }
  removeTrack(track: MediaTrackLike): void {
    this.tracks = this.tracks.filter((t) => t !== track);
  }
}

class FakeSender implements RtpSenderLike {
  parameters: unknown = null;
  replacedWith: MediaTrackLike | null = null;
  constructor(public track: MediaTrackLike | null) {}
  setParameters(params: unknown): void {
    this.parameters = params;
  }
  async replaceTrack(track: MediaTrackLike | null): Promise<void> {
    this.replacedWith = track;
    this.track = track;
  }
}

class FakePC implements CallPeerConnectionLike {
  senders: FakeSender[] = [];
  localDescription: unknown = null;
  connectionState = 'new';
  iceConnectionState = 'new';
  closed = false;
  lastOfferOptions: unknown = null;
  remoteDescriptionSet: unknown = null;
  restartIce = vi.fn(() => undefined);
  addIceCandidate = vi.fn(async () => undefined);
  onicecandidate: ((event: { candidate: unknown }) => void) | null = null;
  ontrack: ((event: { track: MediaTrackLike; streams?: MediaStreamLike[] }) => void) | null = null;
  onconnectionstatechange: ((event: unknown) => void) | null = null;
  oniceconnectionstatechange: ((event: unknown) => void) | null = null;

  async createOffer(options?: { iceRestart?: boolean }): Promise<unknown> {
    this.lastOfferOptions = options ?? null;
    return { type: 'offer', sdp: 'fake-offer' };
  }
  async createAnswer(): Promise<unknown> {
    return { type: 'answer', sdp: 'fake-answer' };
  }
  async setLocalDescription(description?: unknown): Promise<void> {
    this.localDescription = description ?? { type: 'offer', sdp: 'fake-offer' };
  }
  async setRemoteDescription(description: unknown): Promise<void> {
    this.remoteDescriptionSet = description;
  }
  addTrack(track: MediaTrackLike): RtpSenderLike {
    const sender = new FakeSender(track);
    this.senders.push(sender);
    return sender;
  }
  getSenders(): RtpSenderLike[] {
    return this.senders;
  }
  async getStats(): Promise<Map<string, Record<string, unknown>>> {
    return new Map([
      ['pair1', { type: 'candidate-pair', state: 'succeeded', nominated: true, localCandidateId: 'l1', remoteCandidateId: 'r1', currentRoundTripTime: 0.042 }],
      ['l1', { type: 'local-candidate', candidateType: 'host' }],
      ['r1', { type: 'remote-candidate', candidateType: 'srflx' }],
    ]);
  }
  close(): void {
    this.closed = true;
  }
  fireConnected(): void {
    this.connectionState = 'connected';
    this.onconnectionstatechange?.({});
  }
  fireIceFailed(): void {
    this.iceConnectionState = 'failed';
    this.oniceconnectionstatechange?.({});
  }
}

interface SentSignal {
  peerHex: string;
  subtype: RtcSignalSubtype;
  message: Record<string, unknown>;
}

function makeHarness(
  ownHex = 'aa'.repeat(16),
  gumOverride?: (constraints: unknown) => Promise<FakeStream>,
) {
  const pcs: FakePC[] = [];
  const sent: SentSignal[] = [];
  const snapshots: CallSnapshot[] = [];
  const gumCalls: unknown[] = [];
  const localStreams: Array<MediaStreamLike | null> = [];
  const remoteStreams: Array<MediaStreamLike | null> = [];
  let capturedIce: RTCIceServer[] = [];

  const manager = new CallManager({
    ownDeviceIdHex: ownHex,
    userAgent: 'Mozilla Android Mobile',
    screenWidth: 400,
    signaling: {
      encryptSignal: async (_peer, pt) => pt.slice(),
      decryptSignal: async (_peer, outer) => outer.slice(),
    },
    transport: {
      sendRtcSignal: (peerHex, subtype, payload) => {
        const message = JSON.parse(new TextDecoder().decode(payload.subarray(17))) as Record<string, unknown>;
        sent.push({ peerHex, subtype, message });
        return '42'.repeat(16);
      },
      requestRtcConfig: async (): Promise<RtcConfigPayload> => ({
        servers: [
          { url: 'stun:stun.l.google.com:19302', username: '', credential: '' },
          { url: 'turn:relay.example.com:3478?transport=udp', username: '1735723200:device', credential: 'secret-cred' },
        ],
        ttlSeconds: 43200,
        isRequest: false,
      }),
    },
    mediaDevices: {
      getUserMedia: async (constraints) => {
        gumCalls.push(constraints);
        if (gumOverride !== undefined) {
          return gumOverride(constraints);
        }
        const c = constraints as { audio?: unknown; video?: unknown };
        const tracks: FakeTrack[] = [];
        if (c.audio) tracks.push(new FakeTrack('audio'));
        if (c.video) tracks.push(new FakeTrack('video'));
        return new FakeStream(tracks);
      },
      enumerateDevices: async () => [
        { deviceId: 'spk1', label: 'Speaker', kind: 'audiooutput' },
        { deviceId: 'mic1', label: 'Mic', kind: 'audioinput' },
      ],
    },
    peerConnectionFactory: (iceServers) => {
      capturedIce = iceServers;
      const pc = new FakePC();
      pcs.push(pc);
      return pc;
    },
    callbacks: {
      onChange: (snap) => snapshots.push(snap),
      onLocalStream: (s) => localStreams.push(s),
      onRemoteStream: (s) => remoteStreams.push(s),
    },
  });
  return { manager, pcs, sent, snapshots, gumCalls, localStreams, remoteStreams, getIce: () => capturedIce };
}

function incomingWire(peerHex: string, message: Record<string, unknown>): Uint8Array {
  return concatBytes(hexToBytes(peerHex), new Uint8Array([SIGNAL_ROUTE_CALL]), utf8Encode(JSON.stringify(message)));
}

const PEER_BB = 'bb'.repeat(16);
const CALL_ID = 'cd'.repeat(16);

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

async function flush(): Promise<void> {
  for (let i = 0; i < 12; i++) await Promise.resolve();
}

describe('call constraints (low-end tiers)', () => {
  it('desktop gets 720p, phones get 480p, both 24fps', () => {
    expect(videoConstraintsFor(true)).toMatchObject({ width: { ideal: 1280 }, height: { ideal: 720 } });
    expect(videoConstraintsFor(false)).toMatchObject({ width: { ideal: 640 }, height: { ideal: 480 } });
    expect(isDesktopLike('Mozilla/5.0 (X11; Linux x86_64)', 1920)).toBe(true);
    expect(isDesktopLike('Mozilla/5.0 (iPhone; CPU iPhone OS)', 1920)).toBe(false);
  });
});

describe('CallManager outgoing flow', () => {
  it('rings, answers, activates on connect, cleans tracks on hangup', async () => {
    const h = makeHarness();
    const snap = await h.manager.startCall(PEER_BB, { video: true, peerName: 'Bee' });
    await flush();
    expect(snap.state).toBe('outgoing-ringing');
    expect(h.pcs).toHaveLength(1);
    expect(h.getIce().some((s) => String(s.urls).startsWith('turn:'))).toBe(true);
    const pc = h.pcs[0] as FakePC;
    const videoSender = pc.senders.find((s) => s.track?.kind === 'video');
    expect(videoSender?.parameters).toMatchObject({ encodings: [{ maxBitrate: 600_000 }] });
    expect(h.sent.some((s) => s.message['action'] === 'call-offer')).toBe(true);

    await h.manager.handleSignal(incomingWire(PEER_BB, { action: 'call-answer', callId: snap.callId, sdp: { type: 'answer', sdp: 'remote' } }));
    expect(pc.remoteDescriptionSet).toMatchObject({ sdp: 'remote' });
    expect(h.manager.state).toBe('connecting');

    pc.fireConnected();
    expect(h.manager.state).toBe('active');
    expect(h.manager.snapshot?.startedAt).not.toBeNull();

    // Remote track arrives.
    const remoteStream = new FakeStream([new FakeTrack('video', 'remote-video'), new FakeTrack('audio', 'remote-audio')]);
    pc.ontrack?.({ track: remoteStream.getTracks()[0] as MediaTrackLike, streams: [remoteStream] });
    expect(h.remoteStreams[h.remoteStreams.length - 1]).toBe(remoteStream);

    h.manager.endCall('hangup');
    expect(pc.closed).toBe(true);
    for (const local of h.localStreams[0]?.getTracks() ?? []) {
      expect((local as FakeTrack).stop).toHaveBeenCalled();
      expect(local.readyState).toBe('ended');
    }
    for (const remote of remoteStream.getTracks()) {
      expect((remote as FakeTrack).stop).toHaveBeenCalled();
    }
    expect(h.manager.state).toBe('idle');
    expect(h.snapshots.some((s) => s.state === 'ended' && s.endReason === 'hangup')).toBe(true);
    expect(h.remoteStreams[h.remoteStreams.length - 1]).toBeNull();
  });

  it('45s ring timeout ends the call and stops tracks', async () => {
    const h = makeHarness();
    await h.manager.startCall(PEER_BB, { video: false });
    await flush();
    expect(h.manager.state).toBe('outgoing-ringing');
    await vi.advanceTimersByTimeAsync(45_000);
    expect(h.manager.state).toBe('idle');
    expect(h.snapshots.some((s) => s.state === 'ended' && s.endReason === 'timeout')).toBe(true);
    const pc = h.pcs[0] as FakePC;
    expect(pc.closed).toBe(true);
  });
});

describe('CallManager incoming + glare', () => {
  it('incoming offer rings; accept answers and activates', async () => {
    const h = makeHarness();
    await h.manager.handleSignal(incomingWire(PEER_BB, {
      action: 'call-offer', callId: CALL_ID, video: true, sdp: { type: 'offer', sdp: 'remote-offer' },
    }));
    expect(h.manager.state).toBe('incoming-ringing');
    await h.manager.acceptCall(true);
    await flush();
    expect(h.sent.some((s) => s.message['action'] === 'call-answer')).toBe(true);
    expect(h.manager.state).toBe('connecting');
    h.pcs[0]?.fireConnected();
    expect(h.manager.state).toBe('active');
    // Phone tier constraints requested on accept.
    const firstVideo = (h.gumCalls[0] as { video?: { width?: { ideal?: number } } } | undefined)?.video;
    expect(firstVideo?.width?.ideal).toBe(640);
  });

  it('decline sends hangup(declined) and cleans up', async () => {
    const h = makeHarness();
    await h.manager.handleSignal(incomingWire(PEER_BB, {
      action: 'call-offer', callId: CALL_ID, video: false, sdp: { type: 'offer', sdp: 'x' },
    }));
    h.manager.declineCall();
    await flush();
    expect(h.manager.state).toBe('idle');
    expect(h.sent.some((s) => s.message['action'] === 'call-hangup' && s.message['reason'] === 'declined')).toBe(true);
  });

  it('glare: smaller DeviceID wins (own aa vs peer bb ignores incoming)', async () => {
    const h = makeHarness('aa'.repeat(16));
    await h.manager.startCall(PEER_BB, { video: false });
    await flush();
    expect(h.manager.state).toBe('outgoing-ringing');
    await h.manager.handleSignal(incomingWire(PEER_BB, {
      action: 'call-offer', callId: 'ef'.repeat(16), video: false, sdp: { type: 'offer', sdp: 'theirs' },
    }));
    expect(h.manager.state).toBe('outgoing-ringing');
    expect(h.pcs).toHaveLength(1);
    expect(h.pcs[0]?.closed).toBe(false);
  });

  it('glare: larger DeviceID yields (own bb vs peer aa becomes incoming)', async () => {
    const h = makeHarness('bb'.repeat(16));
    const peerAA = 'aa'.repeat(16);
    await h.manager.startCall(peerAA, { video: false });
    await flush();
    const firstPc = h.pcs[0] as FakePC;
    await h.manager.handleSignal(incomingWire(peerAA, {
      action: 'call-offer', callId: 'ef'.repeat(16), video: false, sdp: { type: 'offer', sdp: 'theirs' },
    }));
    expect(firstPc.closed).toBe(true);
    expect(h.manager.state).toBe('incoming-ringing');
    expect(h.manager.snapshot?.callId).toBe('ef'.repeat(16));
  });

  it('busy: offer from a third peer while active gets hangup(busy)', async () => {
    const h = makeHarness();
    await h.manager.handleSignal(incomingWire(PEER_BB, {
      action: 'call-offer', callId: CALL_ID, video: false, sdp: { type: 'offer', sdp: 'x' },
    }));
    await h.manager.acceptCall(false);
    h.pcs[0]?.fireConnected();
    expect(h.manager.state).toBe('active');
    const third = 'cc'.repeat(16);
    await h.manager.handleSignal(incomingWire(third, {
      action: 'call-offer', callId: 'dd'.repeat(16), video: false, sdp: { type: 'offer', sdp: 'y' },
    }));
    expect(h.sent.some((s) => s.peerHex === third && s.message['reason'] === 'busy')).toBe(true);
    expect(h.manager.state).toBe('active');
  });
});

describe('CallManager ICE restart + toggles', () => {
  it('ICE failure triggers restartIce + renegotiation offer', async () => {
    const h = makeHarness();
    await h.manager.handleSignal(incomingWire(PEER_BB, {
      action: 'call-offer', callId: CALL_ID, video: true, sdp: { type: 'offer', sdp: 'x' },
    }));
    await h.manager.acceptCall(true);
    const pc = h.pcs[0] as FakePC;
    pc.fireConnected();
    expect(h.manager.state).toBe('active');
    h.sent.length = 0;
    pc.fireIceFailed();
    await flush();
    expect(pc.restartIce).toHaveBeenCalled();
    expect(pc.lastOfferOptions).toMatchObject({ iceRestart: true });
    expect(h.sent.some((s) => s.message['action'] === 'call-offer' && s.message['iceRestart'] === true)).toBe(true);
  });

  it('mute flips audio track enabled; camera upgrade renegotiates', async () => {
    const h = makeHarness();
    await h.manager.startCall(PEER_BB, { video: false });
    await flush();
    await h.manager.handleSignal(incomingWire(PEER_BB, {
      action: 'call-answer', callId: h.manager.snapshot?.callId ?? '', sdp: { type: 'answer', sdp: 'r' },
    }));
    h.pcs[0]?.fireConnected();

    h.manager.toggleMute();
    expect(h.manager.snapshot?.muted).toBe(true);
    h.manager.toggleMute();
    expect(h.manager.snapshot?.muted).toBe(false);

    h.sent.length = 0;
    await h.manager.toggleCamera();
    await flush();
    expect(h.manager.snapshot?.video).toBe(true);
    expect(h.manager.snapshot?.cameraOff).toBe(false);
    expect(h.sent.some((s) => s.message['action'] === 'call-offer' && s.message['update'] === true)).toBe(true);
  });

  it('camera acquired during hangup is stopped immediately (no leaked track)', async () => {
    const videoControl: { resolve?: (stream: FakeStream) => void } = {};
    const deferred = new Promise<FakeStream>((res) => {
      videoControl.resolve = res;
    });
    let gumCallCount = 0;
    const h = makeHarness('aa'.repeat(16), async () => {
      gumCallCount += 1;
      if (gumCallCount === 1) {
        return new FakeStream([new FakeTrack('audio')]);
      }
      return deferred;
    });
    await h.manager.startCall(PEER_BB, { video: false });
    await flush();
    await h.manager.handleSignal(incomingWire(PEER_BB, {
      action: 'call-answer', callId: h.manager.snapshot?.callId ?? '', sdp: { type: 'answer', sdp: 'r' },
    }));
    h.pcs[0]?.fireConnected();
    expect(h.manager.state).toBe('active');

    const togglePromise = h.manager.toggleCamera();
    await flush();
    h.manager.endCall('hangup');
    const lateVideo = new FakeTrack('video');
    videoControl.resolve?.(new FakeStream([lateVideo]));
    await togglePromise;
    expect(lateVideo.stop).toHaveBeenCalled();
    expect(lateVideo.readyState).toBe('ended');
    // No upgrade offer may be sent after hangup.
    expect(h.sent.filter((s) => s.message['action'] === 'call-offer' && s.message['update'] === true)).toHaveLength(0);
  });

  it('stats polling reports direct P2P + RTT quality', async () => {
    const h = makeHarness();
    await h.manager.handleSignal(incomingWire(PEER_BB, {
      action: 'call-offer', callId: CALL_ID, video: false, sdp: { type: 'offer', sdp: 'x' },
    }));
    await h.manager.acceptCall(false);
    h.pcs[0]?.fireConnected();
    await vi.advanceTimersByTimeAsync(2_000);
    await flush();
    expect(h.manager.snapshot?.usingTurn).toBe(false);
    expect(h.manager.snapshot?.rttMs).toBe(42);
    expect(h.manager.snapshot?.quality).toBe('excellent');
  });
});

describe('signal routing hygiene', () => {
  it('ignores payloads without the call route byte', async () => {
    const h = makeHarness();
    const wire = concatBytes(hexToBytes(PEER_BB), new Uint8Array([0x01]), utf8Encode(JSON.stringify({
      action: 'call-offer', callId: CALL_ID, video: false, sdp: {},
    })));
    await h.manager.handleSignal(wire);
    expect(h.manager.state).toBe('idle');
    expect(bytesToHex(new Uint8Array([1]))).toBe('01');
  });
});
