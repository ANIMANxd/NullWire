/**
 * Prompt 09 mandatory mesh test: 3 users, 5 devices (Alice phone+laptop,
 * Bob phone+laptop, Carol phone) over a fake relay bus that plays the
 * real relay's frame routing (auth challenge → AUTH_OK, PREKEY_UPLOAD
 * storage + PREKEY_FETCH bundle replies with OPK pop, MSG_SEND →
 * MSG_DELIVER to the target device, MSG_ACK forwarding to the sender).
 * Every client is the production stack (VaultService + WsClient +
 * MessagingService), so this exercises X3DH/Double Ratchet session
 * bootstrapping per device pair, client-side fan-out, self-sync, group
 * control distribution, and removal semantics exactly as composed.
 */
import { describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes, utf8Encode } from '../../crypto/bytes';
import { buildEnvelope } from '../../transport/envelope';
import {
  FrameType,
  PROTOCOL_VERSION,
  ZERO_DEVICE_ID,
  decodeFrame,
  decodeMsgAckPayload,
  decodeMsgSendPayload,
  decodePreKeyFetchPayload,
  decodePreKeyUploadPayload,
  encodeAuthChallengePayload,
  encodeAuthOkPayload,
  encodeFrame,
  encodeMsgDeliverPayload,
  encodePongPayload,
  encodePreKeyBundlePayload,
  type Frame,
  type PreKeyPayload,
} from '../../protocol';
import { MemoryBackend } from '../../storage/backend';
import { MemoryMediaBackend } from '../../storage/mediaStore';
import { WsClient, type WsSocketLike } from '../../transport/wsClient';
import { VaultClient, type VaultPort } from '../../workers/vaultClient';
import { VaultService } from '../../workers/vaultService';
import { MessagingService } from '../messaging';

class ServicePort implements VaultPort {
  private listener: ((event: { data: unknown }) => void) | null = null;
  constructor(private readonly service: VaultService) {}
  postMessage(message: unknown): void {
    const request = message as { id: number; method: string; params: unknown };
    queueMicrotask(() => {
      void (async () => {
        try {
          const result = await this.service.handle(request.method, request.params ?? {});
          this.listener?.({ data: { id: request.id, ok: true, result } });
        } catch (error) {
          this.listener?.({ data: { id: request.id, ok: false, error: error instanceof Error ? error.message : 'failed' } });
        }
      })();
    });
  }
  addEventListener(_type: 'message', listener: (event: { data: unknown }) => void): void {
    this.listener = listener;
  }
  removeEventListener(): void {
    this.listener = null;
  }
}

function random16(fill: number): Uint8Array {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = (fill + i * 7) & 0xff;
  return out;
}

class BusSocket implements WsSocketLike {
  binaryType = '';
  readyState = 0;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: unknown) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  constructor(
    readonly ownerHex: string,
    private readonly bus: Bus,
  ) {}
  send(data: Uint8Array): void {
    this.bus.handleFrom(this.ownerHex, data.slice());
  }
  close(): void {
    this.readyState = 3;
    this.onclose?.({});
  }
  emit(bytes: Uint8Array): void {
    this.onmessage?.({ data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) });
  }
  emitOpen(): void {
    this.readyState = 1;
    this.onopen?.({});
  }
}

interface StoredBundle {
  payload: PreKeyPayload;
  opks: Array<PreKeyPayload['oneTimePreKeys'][number]>;
}

class Bus {
  sockets = new Map<string, BusSocket>();
  bundles = new Map<string, StoredBundle>();
  /** frame MsgID hex → target device hex */
  deliveredTo = new Map<string, string>();
  sentLog: Array<{ from: string; to: string; type: FrameType }> = [];
  private counter = 0;

  createSocket(ownerHex: string): BusSocket {
    const socket = new BusSocket(ownerHex, this);
    this.sockets.set(ownerHex, socket);
    queueMicrotask(() => {
      socket.emitOpen();
      const nonce = new Uint8Array(32);
      for (let i = 0; i < 32; i++) nonce[i] = (0x40 + this.counter + i * 3) & 0xff;
      this.counter += 1;
      socket.emit(encodeFrame({
        version: PROTOCOL_VERSION,
        type: FrameType.AuthChallenge,
        msgId: random16(0x50 + this.counter),
        targetDeviceId: ZERO_DEVICE_ID.slice(),
        timestampMs: 1_700_000_000_000n,
        payload: encodeAuthChallengePayload({ nonce }),
      }));
    });
    return socket;
  }

  private frameTo(ownerHex: string, frame: Frame): void {
    this.sockets.get(ownerHex)?.emit(encodeFrame(frame));
  }

  handleFrom(ownerHex: string, bytes: Uint8Array): void {
    let frame: Frame;
    try {
      frame = decodeFrame(bytes);
    } catch {
      return;
    }
    switch (frame.type) {
      case FrameType.AuthResponse: {
        this.frameTo(ownerHex, {
          version: PROTOCOL_VERSION,
          type: FrameType.AuthOk,
          msgId: random16(0x60 + (this.counter += 1)),
          targetDeviceId: hexToBytes(ownerHex),
          timestampMs: 1_700_000_000_000n,
          payload: encodeAuthOkPayload({
            maxFrameBytes: 2_200_046,
            maxMailboxBytes: 5_242_880,
            serverTimeMs: 1_700_000_000_000n,
          }),
        });
        break;
      }
      case FrameType.PreKeyUpload: {
        try {
          const payload = decodePreKeyUploadPayload(frame.payload);
          this.bundles.set(ownerHex, { payload, opks: [...payload.oneTimePreKeys] });
        } catch { /* ignore malformed */ }
        break;
      }
      case FrameType.PreKeyFetch: {
        try {
          decodePreKeyFetchPayload(frame.payload);
        } catch {
          break;
        }
        const targetHex = bytesToHex(frame.targetDeviceId);
        const stored = this.bundles.get(targetHex);
        if (stored === undefined) break;
        const opk = stored.opks.shift();
        this.frameTo(ownerHex, {
          version: PROTOCOL_VERSION,
          type: FrameType.PreKeyBundle,
          msgId: frame.msgId.slice(),
          targetDeviceId: hexToBytes(ownerHex),
          timestampMs: 1_700_000_000_000n,
          payload: encodePreKeyBundlePayload({
            identityEd25519PubKey: stored.payload.identityEd25519PubKey,
            identityX25519PubKey: stored.payload.identityX25519PubKey,
            signedPreKeyPubKey: stored.payload.signedPreKeyPubKey,
            signedPreKeySignature: stored.payload.signedPreKeySignature,
            oneTimePreKeys: opk !== undefined ? [opk] : [],
          }),
        });
        break;
      }
      case FrameType.MsgSend: {
        const targetHex = bytesToHex(frame.targetDeviceId);
        let envelope: Uint8Array;
        try {
          envelope = decodeMsgSendPayload(frame.payload).envelope;
        } catch {
          break;
        }
        this.sentLog.push({ from: ownerHex, to: targetHex, type: FrameType.MsgSend });
        this.deliveredTo.set(bytesToHex(frame.msgId), ownerHex);
        queueMicrotask(() => {
          this.frameTo(targetHex, {
            version: PROTOCOL_VERSION,
            type: FrameType.MsgDeliver,
            msgId: frame.msgId.slice(),
            targetDeviceId: frame.targetDeviceId.slice(),
            timestampMs: 1_700_000_000_000n,
            payload: encodeMsgDeliverPayload({
              senderDeviceId: hexToBytes(ownerHex),
              envelope: envelope.slice(),
            }),
          });
        });
        break;
      }
      case FrameType.MsgAck: {
        let senderHex: string | undefined;
        try {
          const ack = decodeMsgAckPayload(frame.payload);
          senderHex = this.deliveredTo.get(bytesToHex(ack.ackedMsgId));
        } catch {
          break;
        }
        if (senderHex === undefined) break;
        queueMicrotask(() => {
          this.frameTo(senderHex as string, {
            version: PROTOCOL_VERSION,
            type: FrameType.MsgAck,
            msgId: frame.msgId.slice(),
            targetDeviceId: hexToBytes(senderHex as string),
            timestampMs: 1_700_000_000_000n,
            payload: frame.payload.slice(),
          });
        });
        break;
      }
      case FrameType.Ping: {
        this.frameTo(ownerHex, {
          version: PROTOCOL_VERSION,
          type: FrameType.Pong,
          msgId: frame.msgId.slice(),
          targetDeviceId: ZERO_DEVICE_ID.slice(),
          timestampMs: 1_700_000_000_000n,
          payload: encodePongPayload(),
        });
        break;
      }
      default:
        break;
    }
  }
}

interface TestDevice {
  name: string;
  service: VaultService;
  client: VaultClient;
  ws: WsClient;
  messaging: MessagingService;
  deviceIdHex: string;
  edPubHex: string;
  xPubHex: string;
}

async function makeDevice(
  name: string,
  masterKeyHex: string,
  bus: Bus,
): Promise<TestDevice> {
  const service = await VaultService.openFromMasterKey(hexToBytes(masterKeyHex), {
    backend: new MemoryBackend(),
    mediaBackend: new MemoryMediaBackend(),
    lockManager: null,
  });
  const client = new VaultClient(new ServicePort(service));
  const bundle = await client.generateIdentity();
  const ws = new WsClient({
    url: 'ws://bus/ws',
    vault: client,
    socketFactory: () => bus.createSocket(bundle.deviceIdHex),
    listenWakeEvents: false,
    heartbeatMs: 60_000,
  });
  const messaging = new MessagingService(client, ws);
  ws.onDeliver = (event) => messaging.handleDeliver(event);
  ws.onMessageAck = async (id, status) => {
    await messaging.handleAck(id, status);
  };
  return {
    name,
    service,
    client,
    ws,
    messaging,
    deviceIdHex: bundle.deviceIdHex,
    edPubHex: bundle.ed25519PublicKeyHex,
    xPubHex: bundle.x25519PublicKeyHex,
  };
}

async function connectDevice(device: TestDevice, bus: Bus): Promise<void> {
  device.ws.connect();
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    if (device.ws.state === 'connected' && bus.bundles.has(device.deviceIdHex)) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error(`${device.name} did not connect to the bus`);
}

async function pollUntil(what: string, fn: () => Promise<boolean>): Promise<void> {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (await fn()) return;
    await new Promise((r) => setTimeout(r, 15));
  }
  throw new Error(`timed out waiting for ${what}`);
}

async function groupTexts(device: TestDevice, groupIdHex: string): Promise<string[]> {
  const page = await device.client.getMessagesPage(groupIdHex, null, 30);
  return page
    .map((m) => (m.payload as { text?: string })?.text)
    .filter((t): t is string => typeof t === 'string')
    .reverse();
}

describe('Prompt 09: 3-user × 5-device group mesh', () => {
  it('includes an inbound direct contact without a directory and keeps routing after learning its user ID', async () => {
    const bus = new Bus();
    const host = await makeDevice('Host', 'a1'.repeat(32), bus);
    const phone = await makeDevice('Phone', 'b2'.repeat(32), bus);
    const laptop = await makeDevice('Laptop', 'c3'.repeat(32), bus);
    const all = [host, phone, laptop];
    try {
      for (const d of all) {
        await d.messaging.init();
        await connectDevice(d, bus);
      }
      // Only the creator knows the phone's signed card. The laptop initiated
      // a direct chat, so the creator has a session but no device directory.
      const dir = await phone.client.getDeviceDirectory();
      const user = dir.users.find((entry) => entry.userIdHex === dir.ownUserIdHex)!;
      await host.client.importUserDevices({
        userIdHex: user.userIdHex,
        userEd25519PublicKeyHex: user.userEd25519PublicKeyHex,
        certificates: user.devices.map((d) => d.certificate),
        revocations: [],
      });
      await laptop.messaging.sendText({ peerDeviceIdHex: host.deviceIdHex, text: 'direct hello' });
      await pollUntil('learn direct contact', async () => !!await host.client.getContact(laptop.deviceIdHex));
      expect((await host.client.getDeviceDirectory()).users).toHaveLength(2);
      bus.sentLog.length = 0;
      const meta = await host.messaging.createGroup({
        name: 'Three',
        members: [
          { userIdHex: user.userIdHex, displayName: 'Phone' },
          { userIdHex: laptop.deviceIdHex, displayName: 'Laptop' },
        ],
      });
      const groupIdHex = meta.groupIdHex;
      expect(bus.sentLog.filter((e) => e.to === phone.deviceIdHex)).toHaveLength(1);
      expect(bus.sentLog.filter((e) => e.to === laptop.deviceIdHex)).toHaveLength(1);
      for (const d of [phone, laptop]) {
        await pollUntil('group in chat list', async () => (await d.client.listConversations()).some((c) => c.id === groupIdHex));
      }
      await host.messaging.sendGroupText({ groupIdHex, meta, text: 'welcome' });
      for (const d of [phone, laptop]) {
        await pollUntil('creator message', async () => (await groupTexts(d, groupIdHex)).includes('welcome'));
      }
      // Emulate a group saved by a previous client that skipped the laptop.
      const old = await host.client.createGroup({
        name: 'Existing', members: [{ userIdHex: laptop.deviceIdHex, displayName: 'Laptop' }],
      });
      expect(await laptop.client.getGroup(old.groupIdHex)).toBeNull();
      expect(await host.messaging.resendGroupInvites(old.groupIdHex, true)).toBe(0);
      await pollUntil('repaired group', async () => !!await laptop.client.getGroup(old.groupIdHex));
      expect(await laptop.client.getGroup(old.groupIdHex)).toEqual(old);
      await expect(laptop.messaging.resendGroupInvites(old.groupIdHex)).rejects.toThrow('creator');
      expect(await host.messaging.resendGroupInvites(groupIdHex)).toBe(0);
      await laptop.messaging.announceOwnDevicesTo(host.deviceIdHex);
      await pollUntil('directory learned', async () => (await host.client.getDeviceDirectory()).users.length === 3);
      await laptop.messaging.sendGroupText({ groupIdHex, meta, text: 'laptop reply' });
      for (const d of [phone, host]) {
        await pollUntil('laptop reply', async () => (await groupTexts(d, groupIdHex)).includes('laptop reply'));
      }
      await host.messaging.sendGroupText({ groupIdHex, meta, text: 'after directory' });
      await pollUntil('device alias retained', async () => (await groupTexts(laptop, groupIdHex)).includes('after directory'));
    } finally {
      for (const d of all) {
        d.ws.close();
        await d.service.close();
      }
    }
  }, 30_000);

  it('fan-out decrypts identically everywhere, self-sync works, removal stops delivery', async () => {
    const bus = new Bus();
    const alicePhone = await makeDevice('Alice Phone', 'a1'.repeat(32), bus);
    const aliceLaptop = await makeDevice('Alice Laptop', 'a2'.repeat(32), bus);
    const bobPhone = await makeDevice('Bob Phone', 'b2'.repeat(32), bus);
    const bobLaptop = await makeDevice('Bob Laptop', 'b3'.repeat(32), bus);
    const carolPhone = await makeDevice('Carol Phone', 'c4'.repeat(32), bus);
    const all = [alicePhone, aliceLaptop, bobPhone, bobLaptop, carolPhone];

    try {
      // Primary devices establish their UserIdentity (self-certified).
      for (const d of [alicePhone, bobPhone, carolPhone]) {
        await d.messaging.init();
      }
      const aliceUser = (await alicePhone.client.ensureUserIdentity()).userIdHex;
      const bobUser = (await bobPhone.client.ensureUserIdentity()).userIdHex;
      const carolUser = (await carolPhone.client.ensureUserIdentity()).userIdHex;

      // Contacts on the primaries (primaries are the conversation keys).
      const primaries: Array<{ device: TestDevice; userIdHex: string; displayName: string }> = [
        { device: alicePhone, userIdHex: aliceUser, displayName: 'Alice' },
        { device: bobPhone, userIdHex: bobUser, displayName: 'Bob' },
        { device: carolPhone, userIdHex: carolUser, displayName: 'Carol' },
      ];
      for (const { device, displayName } of primaries) {
        await device.client.putContact({ peerUserId: device.deviceIdHex, displayName });
        for (const other of primaries) {
          if (other.device === device) continue;
          await device.client.putContact({ peerUserId: other.device.deviceIdHex, displayName: other.displayName });
          await device.client.upsertConversation({ id: other.device.deviceIdHex, kind: 'direct', title: other.displayName });
        }
      }

      // Link both laptops via encrypted transfer from their phones.
      for (const [phone, laptop] of [
        [alicePhone, aliceLaptop],
        [bobPhone, bobLaptop],
      ] as const) {
        const { requestText } = await laptop.client.createLinkRequest('Laptop');
        const { transferText } = await phone.client.createLinkTransfer({ requestText });
        const installed = await laptop.client.installLinkTransfer(transferText);
        const phoneUser = (await phone.client.ensureUserIdentity()).userIdHex;
        expect(installed.userIdHex).toBe(phoneUser);
        await laptop.messaging.init();
      }

      // Distribute each user's complete certified directory to every device.
      for (const issuer of [alicePhone, bobPhone, carolPhone]) {
        const dir = await issuer.client.getDeviceDirectory();
        const own = dir.users.find((u) => u.userIdHex === dir.ownUserIdHex);
        if (own === undefined) throw new Error('missing own directory entry');
        for (const target of all) {
          if (target === issuer) continue;
          await target.client.importUserDevices({
            userIdHex: own.userIdHex,
            userEd25519PublicKeyHex: own.userEd25519PublicKeyHex,
            certificates: own.devices.map((d) => d.certificate),
            revocations: own.revocations,
          });
        }
      }
      // Laptops imported contacts via transfer; primaries already have them.

      for (const device of all) {
        await connectDevice(device, bus);
      }

      // Create the group on Alice's phone; control fans out to all 5 devices.
      const meta = await alicePhone.messaging.createGroup({
        name: 'Weekend Crew',
        members: [
          { userIdHex: aliceUser, displayName: 'Alice' },
          { userIdHex: bobUser, displayName: 'Bob' },
          { userIdHex: carolUser, displayName: 'Carol' },
        ],
      });
      const groupIdHex = meta.groupIdHex;
      for (const device of all) {
        await pollUntil(`${device.name} learns the group`, async () =>
          (await device.client.getGroup(groupIdHex)) !== null);
      }

      // Message 1 from Alice phone → identical decryption on the other 4 devices.
      await alicePhone.messaging.sendGroupText({
        groupIdHex,
        meta,
        text: 'first group hello',
        idHex: '11'.repeat(16),
      });
      for (const device of [aliceLaptop, bobPhone, bobLaptop, carolPhone]) {
        await pollUntil(`${device.name} decrypts group message 1`, async () =>
          (await groupTexts(device, groupIdHex)).includes('first group hello'));
      }
      const bobLaptopCopy = (await bobLaptop.client.getMessagesPage(groupIdHex, null, 30))
        .find((m) => (m.payload as { text?: string })?.text === 'first group hello');
      expect((bobLaptopCopy?.payload as { senderUserIdHex?: string })?.senderUserIdHex).toBe(aliceUser);
      expect(bobLaptopCopy?.senderDeviceId).toBe(alicePhone.deviceIdHex);

      // Message 2 from Bob phone → everyone (incl. Bob laptop self-sync) decrypts.
      const bobMeta = (await bobPhone.client.getGroup(groupIdHex)) as never;
      await bobPhone.messaging.sendGroupText({
        groupIdHex,
        meta: bobMeta,
        text: 'bob checking in',
        idHex: '22'.repeat(16),
      });
      for (const device of [alicePhone, aliceLaptop, bobLaptop, carolPhone]) {
        await pollUntil(`${device.name} decrypts group message 2`, async () =>
          (await groupTexts(device, groupIdHex)).includes('bob checking in'));
      }

      // Remove Carol (epoch 2). Future fan-out must reach nobody of hers.
      const meta2 = await alicePhone.messaging.updateGroupMembership({
        groupIdHex,
        action: 'remove',
        userIdHex: carolUser,
      });
      expect(meta2.epoch).toBe(2);
      await pollUntil('Carol learns epoch 2', async () =>
        (await carolPhone.client.getGroup(groupIdHex))?.epoch === 2);

      bus.sentLog.length = 0;
      await alicePhone.messaging.sendGroupText({
        groupIdHex,
        meta: meta2,
        text: 'after removal hello',
        idHex: '33'.repeat(16),
      });
      for (const device of [aliceLaptop, bobPhone, bobLaptop]) {
        await pollUntil(`${device.name} decrypts group message 3`, async () =>
          (await groupTexts(device, groupIdHex)).includes('after removal hello'));
      }
      // Carol received nothing new: no frame targeted her device in phase 3,
      // and her vault still holds exactly the two pre-removal messages.
      expect(bus.sentLog.filter((e) => e.to === carolPhone.deviceIdHex)).toHaveLength(0);
      await new Promise((r) => setTimeout(r, 150));
      expect(await groupTexts(carolPhone, groupIdHex)).toEqual([
        'first group hello',
        'bob checking in',
      ]);

      // 1-to-1 self-sync: Alice phone → Bob user (both Bob devices decrypt,
      // Alice laptop gets her own copy in the Bob conversation).
      await alicePhone.messaging.sendText({
        peerDeviceIdHex: bobPhone.deviceIdHex,
        conversationId: bobPhone.deviceIdHex,
        text: 'private bob hello',
        idHex: '44'.repeat(16),
      });
      for (const [device, convId] of [
        [bobPhone, alicePhone.deviceIdHex],
        [bobLaptop, alicePhone.deviceIdHex],
        [aliceLaptop, bobPhone.deviceIdHex],
      ] as const) {
        await pollUntil(`${device.name} has the 1-to-1 message`, async () => {
          const page = await device.client.getMessagesPage(convId, null, 30);
          return page.some((m) => (m.payload as { text?: string })?.text === 'private bob hello');
        });
      }
      const laptopCopy = (await aliceLaptop.client.getMessagesPage(bobPhone.deviceIdHex, null, 30))
        .find((m) => (m.payload as { text?: string })?.text === 'private bob hello');
      expect((laptopCopy?.payload as { senderUserIdHex?: string })?.senderUserIdHex).toBe(aliceUser);
      expect(laptopCopy?.senderDeviceId).toBe(alicePhone.deviceIdHex);

      await pollUntil('Alice phone sees delivered ACK', async () => {
        const msg = await alicePhone.client.getMessage('44'.repeat(16));
        return msg?.status === 'delivered';
      });
    } finally {
      for (const device of all) {
        device.ws.close();
        await device.service.close();
      }
    }
  }, 60_000);

  it('simultaneous-open heal: announcements never initiate; crossed sessions recover', async () => {
    const bus = new Bus();
    const x = await makeDevice('X Phone', 'd1'.repeat(32), bus);
    const y = await makeDevice('Y Phone', 'd2'.repeat(32), bus);
    try {
      await x.messaging.init();
      await y.messaging.init();
      await connectDevice(x, bus);
      await connectDevice(y, bus);

      // Directory announcements must NOT open a session (regression: eager
      // announce-on-connect from both sides cross-overwrote ratchet
      // sessions on real devices, rejecting every later message).
      expect(await x.messaging.announceOwnDevicesTo(y.deviceIdHex)).toBe(false);
      expect(await x.messaging.hasSession(y.deviceIdHex)).toBe(false);
      expect(bus.sentLog.filter((e) => e.to === y.deviceIdHex)).toHaveLength(0);

      // Manually cross the sessions: BOTH sides initiate X3DH to each other
      // (the legacy simultaneous-open state stuck real devices in).
      const bundleY = await y.client.ensurePreKeys();
      const initiatedByX = await x.client.initiateSession({
        peerDeviceIdHex: y.deviceIdHex,
        peerBundle: {
          identityEd25519PublicKeyHex: bundleY.ed25519PublicKeyHex,
          identityX25519PublicKeyHex: bundleY.x25519PublicKeyHex,
          signedPreKeyPublicKeyHex: bundleY.signedPreKeyPublicKeyHex,
          signedPreKeySignatureHex: bundleY.signedPreKeySignatureHex,
          oneTimePreKey: bundleY.oneTimePreKeys[0] ?? null,
        },
      });
      const bundleX = await x.client.ensurePreKeys();
      await y.client.initiateSession({
        peerDeviceIdHex: x.deviceIdHex,
        peerBundle: {
          identityEd25519PublicKeyHex: bundleX.ed25519PublicKeyHex,
          identityX25519PublicKeyHex: bundleX.x25519PublicKeyHex,
          signedPreKeyPublicKeyHex: bundleX.signedPreKeyPublicKeyHex,
          signedPreKeySignatureHex: bundleX.signedPreKeySignatureHex,
          oneTimePreKey: bundleX.oneTimePreKeys[0] ?? null,
        },
      });

      // X sends on its initiator session; Y's crossed initiator session
      // cannot decrypt it directly — the bootstrap heal must recover it.
      const envX = await x.client.encryptMessage(y.deviceIdHex, utf8Encode('crossed hello'));
      const outerX = buildEnvelope({
        ephemeralPublicKey: hexToBytes(initiatedByX.ephemeralPublicKeyHex),
        initiatorX25519PublicKey: hexToBytes(bundleX.x25519PublicKeyHex),
        initiatorEd25519PublicKey: hexToBytes(bundleX.ed25519PublicKeyHex),
        oneTimePreKeyId: initiatedByX.usedOneTimePreKeyIdHex === null ? null : hexToBytes(initiatedByX.usedOneTimePreKeyIdHex),
      }, envX);
      const frameX = x.ws.buildMsgSendFrame({
        msgId: random16(0x71),
        targetDeviceId: hexToBytes(y.deviceIdHex),
        senderDeviceId: hexToBytes(x.deviceIdHex),
        envelope: outerX,
      });
      expect(x.ws.sendFrameBytes(frameX)).toBe(true);
      await pollUntil('Y heals crossed session and decrypts', async () => {
        const page = await y.client.getMessagesPage(x.deviceIdHex, null, 30);
        return page.some((m) => (m.payload as { text?: string })?.text === 'crossed hello');
      });

      // Y replies on the healed responder session; X decrypts on its
      // initiator receiving chain.
      await y.messaging.sendText({
        peerDeviceIdHex: x.deviceIdHex,
        conversationId: x.deviceIdHex,
        text: 'crossed reply',
        idHex: '55'.repeat(16),
      });
      await pollUntil('X decrypts the reply on the healed session', async () => {
        const page = await x.client.getMessagesPage(y.deviceIdHex, null, 30);
        return page.some((m) => (m.payload as { text?: string })?.text === 'crossed reply');
      });

      // resetSession (the REJECTED-ack self-heal primitive) clears state.
      await x.client.resetSession(y.deviceIdHex);
      expect(await x.messaging.hasSession(y.deviceIdHex)).toBe(false);
    } finally {
      x.ws.close();
      y.ws.close();
      await x.service.close();
      await y.service.close();
    }
  }, 60_000);
});
