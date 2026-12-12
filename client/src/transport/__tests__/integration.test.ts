/**
 * End-to-end integration test (Prompt 05): builds and spawns the real Go
 * relay (`nullwire-relay serve`), connects two simulated clients (Alice &
 * Bob) each backed by a real VaultService (in-memory backend standing in
 * for the worker), exchanges Contact Cards, and verifies:
 *   1. online E2EE text delivery + decryption + sender `delivered` status
 *      (via the relay-forwarded MSG_ACK),
 *   2. a reply in the opposite ratchet direction,
 *   3. offline delivery: Bob disconnected while Alice sends, Bob
 *      reconnects, the RAM mailbox flush decrypts and ACKs, and a further
 *      reconnect produces no redelivery.
 * Server-side `mailbox.Len(...) == 0` after ACK is asserted directly in
 * the Go suite (server/internal/server/e2ee_integration_test.go).
 */
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { hexToBytes } from '../../crypto/bytes';
import { MemoryBackend } from '../../storage/backend';
import { MemoryMediaBackend } from '../../storage/mediaStore';
import { MessagingService } from '../../state/messaging';
import { encodeContactCard, parseContactCard } from '../../state/contactCard';
import { VaultClient, type VaultPort } from '../../workers/vaultClient';
import { VaultService, type PublicIdentityBundle } from '../../workers/vaultService';
import { WsClient, type WsSocketLike } from '../wsClient';

const execFileP = promisify(execFile);
const SECRET = 'prompt05-integration-secret';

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
          this.listener?.({
            data: { id: request.id, ok: false, error: error instanceof Error ? error.message : 'failed' },
          });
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

interface SimClient {
  service: VaultService;
  vault: VaultClient;
  transport: WsClient;
  messaging: MessagingService;
  bundle: PublicIdentityBundle;
}

async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (addr === null || typeof addr === 'string') {
        reject(new Error('could not allocate a port'));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function pollUntil(what: string, cond: () => boolean | Promise<boolean>, timeoutMs = 15_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  let lastError: unknown = null;
  while (Date.now() < deadline) {
    try {
      if (await cond()) return;
    } catch (error) {
      lastError = error;
    }
    await sleep(25);
  }
  throw new Error(`timed out waiting for ${what}${lastError instanceof Error ? `: ${lastError.message}` : ''}`);
}

function messageTexts(record: { payload: unknown } | null): string {
  if (record === null || typeof record.payload !== 'object' || record.payload === null) return '';
  const text = (record.payload as { text?: unknown }).text;
  return typeof text === 'string' ? text : '';
}

async function conversationTexts(vault: VaultClient, conversationId: string): Promise<string[]> {
  const page = await vault.getMessagesPage(conversationId, null, 100);
  return page.map((r) => messageTexts(r));
}

let relayProc: ChildProcess | null = null;
let relayBin = '';
let relayTmp = '';
let wsUrl = '';

async function mintInvite(): Promise<string> {
  const { stdout } = await execFileP(relayBin, ['invite', '--ttl', '1h'], {
    env: { ...process.env, NULLWIRE_INVITE_SECRET: SECRET },
  }) as unknown as { stdout: string };
  return stdout.trim();
}

async function makeSimClient(masterKeyHex: string, inviteTokenHex: string): Promise<SimClient> {
  const service = await VaultService.openFromMasterKey(hexToBytes(masterKeyHex), {
    backend: new MemoryBackend(),
    mediaBackend: new MemoryMediaBackend(),
    lockManager: null,
  });
  const vault = new VaultClient(new ServicePort(service));
  const bundle = await vault.generateIdentity();
  const transport = new WsClient({
    url: wsUrl,
    vault,
    inviteTokenHex,
    listenWakeEvents: false,
    heartbeatMs: 60_000,
    socketFactory: (url) => new WebSocket(url) as unknown as WsSocketLike,
  });
  const messaging = new MessagingService(vault, transport);
  await messaging.init();
  transport.onDeliver = (event) => messaging.handleDeliver(event);
  transport.onMessageAck = async (ackedMsgId, status) => {
    await messaging.handleAck(ackedMsgId, status);
  };
  return { service, vault, transport, messaging, bundle };
}

async function connectAndSync(sim: SimClient): Promise<void> {
  sim.transport.connect();
  await pollUntil('transport connected', () => sim.transport.state === 'connected');
  // A successful PONG proves the server has processed everything sent on
  // this socket before the ping (notably the PREKEY_UPLOAD on AUTH_OK).
  await sim.transport.measureRtt(10_000);
}

beforeAll(async () => {
  relayTmp = await mkdtemp(path.join(tmpdir(), 'nullwire-e2e-'));
  relayBin = path.join(relayTmp, process.platform === 'win32' ? 'nullwire-relay.exe' : 'nullwire-relay');
  const serverDir = path.resolve(process.cwd(), '..', 'server');
  await execFileP('go', ['build', '-o', relayBin, './cmd/nullwire-relay'], { cwd: serverDir });
  const port = await freePort();
  wsUrl = `ws://127.0.0.1:${port}/ws`;
  relayProc = spawn(relayBin, ['serve', '--addr', `127.0.0.1:${port}`], {
    env: { ...process.env, NULLWIRE_INVITE_SECRET: SECRET },
    stdio: ['ignore', 'ignore', 'pipe'],
  });
  relayProc.stderr?.on('data', () => undefined);
  await pollUntil('relay /healthz', async () => {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/healthz`);
      return res.ok && (await res.text()) === '{"ok":true}';
    } catch {
      return false;
    }
  });
}, 180_000);

afterAll(async () => {
  if (relayProc !== null) {
    relayProc.kill('SIGTERM');
    await Promise.race([
      new Promise((resolve) => relayProc?.once('exit', resolve)),
      sleep(5_000).then(() => relayProc?.kill('SIGKILL')),
    ]);
    relayProc = null;
  }
  if (relayTmp.length > 0) {
    await rm(relayTmp, { recursive: true, force: true }).catch(() => undefined);
  }
});

describe('E2EE online + offline messaging through the real Go relay', () => {
  it('Alice ↔ Bob: contact exchange, online delivery, offline mailbox flush, ACK', async () => {
    const alice = await makeSimClient('a1'.repeat(32), await mintInvite());
    const bob = await makeSimClient('b2'.repeat(32), await mintInvite());
    let carolSim: SimClient | null = null;
    try {
      await connectAndSync(alice);
      await connectAndSync(bob);

      // Contact exchange via QR-card payloads (encode → parse → add).
      const aliceCard = parseContactCard(encodeContactCard({
        version: 1,
        userId: alice.bundle.deviceIdHex,
        deviceIdHex: alice.bundle.deviceIdHex,
        ed25519PublicKeyHex: alice.bundle.ed25519PublicKeyHex,
        x25519PublicKeyHex: alice.bundle.x25519PublicKeyHex,
        displayName: 'Alice',
      }));
      const bobCard = parseContactCard(encodeContactCard({
        version: 1,
        userId: bob.bundle.deviceIdHex,
        deviceIdHex: bob.bundle.deviceIdHex,
        ed25519PublicKeyHex: bob.bundle.ed25519PublicKeyHex,
        x25519PublicKeyHex: bob.bundle.x25519PublicKeyHex,
        displayName: 'Bob',
      }));
      await alice.messaging.addContactFromCard(bobCard);
      await bob.messaging.addContactFromCard(aliceCard);

      // 1) Online: Alice → Bob.
      const online = await alice.messaging.sendText({
        peerDeviceIdHex: bob.bundle.deviceIdHex,
        text: 'hello bob, online',
      });
      await pollUntil('bob decrypts online message', async () => {
        const texts = await conversationTexts(bob.vault, alice.bundle.deviceIdHex);
        return texts.includes('hello bob, online');
      });
      await pollUntil('alice sees delivered (forwarded ACK)', async () => {
        const record = await alice.vault.getMessage(online.idHex);
        return record?.status === 'delivered';
      });

      // 2) Online reply: Bob → Alice (responder turns initiator chain).
      const reply = await bob.messaging.sendText({
        peerDeviceIdHex: alice.bundle.deviceIdHex,
        text: 'hi alice, received',
      });
      await pollUntil('alice decrypts reply', async () => {
        const texts = await conversationTexts(alice.vault, bob.bundle.deviceIdHex);
        return texts.includes('hi alice, received');
      });
      await pollUntil('bob sees reply delivered', async () => {
        const record = await bob.vault.getMessage(reply.idHex);
        return record?.status === 'delivered';
      });

      // 2a) Reply quote: Bob replies to Alice's first message; the encrypted
      // inner payload carries replyToId with zero wire-protocol changes.
      const quoted = await bob.messaging.sendText({
        peerDeviceIdHex: alice.bundle.deviceIdHex,
        text: 'replying to your first message',
        replyToId: online.idHex,
      });
      await pollUntil('alice decrypts quoted reply with replyToId persisted', async () => {
        const record = await alice.vault.getMessage(quoted.idHex);
        const payload = record?.payload as { replyToId?: string } | undefined;
        return payload?.replyToId === online.idHex;
      });

      // 2b) Small media lane (Prompt 06): image + voice note via relay.
      const imageBytes = new Uint8Array(200_000);
      for (let i = 0; i < imageBytes.length; i++) imageBytes[i] = (i * 7) % 251;
      const thumbBytes = new Uint8Array(420).fill(0x9e);
      const imageResult = await alice.messaging.sendMedia({
        peerDeviceIdHex: bob.bundle.deviceIdHex,
        data: imageBytes,
        thumbnail: thumbBytes,
        meta: {
          kind: 'image', filename: 'photo.webp', contentType: 'image/webp',
          width: 1600, height: 1200, durationMs: 0, peaks: [],
        },
      });
      await pollUntil('bob decrypts image media', async () => {
        const page = await bob.vault.getMessagesPage(alice.bundle.deviceIdHex, null, 100);
        return page.some((r) => r.kind === 'image');
      });
      {
        const page = await bob.vault.getMessagesPage(alice.bundle.deviceIdHex, null, 100);
        const record = page.find((r) => r.kind === 'image');
        const payload = record?.payload as { mediaHash?: string; placeholderHash?: string } | undefined;
        expect(payload?.mediaHash).toBe(imageResult.mediaHash);
        const received = await bob.vault.mediaGet(payload?.mediaHash as string);
        expect(received).toEqual(imageBytes);
        const receivedThumb = await bob.vault.mediaGet(payload?.placeholderHash as string);
        expect(receivedThumb).toEqual(thumbBytes);
      }
      await pollUntil('alice image delivered', async () => {
        const record = await alice.vault.getMessage(imageResult.idHex);
        return record?.status === 'delivered';
      });

      const voiceBytes = new Uint8Array(60_000);
      for (let i = 0; i < voiceBytes.length; i++) voiceBytes[i] = (i * 13) % 241;
      const voiceResult = await alice.messaging.sendMedia({
        peerDeviceIdHex: bob.bundle.deviceIdHex,
        data: voiceBytes,
        meta: {
          kind: 'voice', filename: 'voice-note', contentType: 'audio/webm;codecs=opus',
          width: 0, height: 0, durationMs: 24_000, peaks: [0.1, 0.5, 0.9, 0.3],
        },
      });
      await pollUntil('bob decrypts voice note', async () => {
        const page = await bob.vault.getMessagesPage(alice.bundle.deviceIdHex, null, 100);
        return page.some((r) => r.kind === 'voice');
      });
      {
        const page = await bob.vault.getMessagesPage(alice.bundle.deviceIdHex, null, 100);
        const record = page.find((r) => r.kind === 'voice');
        const payload = record?.payload as { mediaHash?: string; durationMs?: number } | undefined;
        expect(payload?.durationMs).toBe(24_000);
        const received = await bob.vault.mediaGet(payload?.mediaHash as string);
        expect(received).toEqual(voiceBytes);
      }
      await pollUntil('alice voice delivered', async () => {
        const record = await alice.vault.getMessage(voiceResult.idHex);
        return record?.status === 'delivered';
      });

      // 3) Offline: Bob disconnects, Alice sends, Bob reconnects.
      bob.transport.close();
      await sleep(1_000); // let the relay observe Bob offline
      const offline = await alice.messaging.sendText({
        peerDeviceIdHex: bob.bundle.deviceIdHex,
        text: 'while you were away',
      });
      await sleep(500); // let the relay mailbox the frame

      await connectAndSync(bob);
      await pollUntil('bob decrypts offline message after reconnect', async () => {
        const texts = await conversationTexts(bob.vault, alice.bundle.deviceIdHex);
        return texts.includes('while you were away');
      });
      await pollUntil('alice sees offline message delivered', async () => {
        const record = await alice.vault.getMessage(offline.idHex);
        return record?.status === 'delivered';
      });
      // Outbox drained on the sender after the forwarded ACK.
      await pollUntil('alice outbox entry removed', async () => {
        const outbox = await alice.vault.listOutbox();
        return outbox.every((e) => e.id !== offline.idHex);
      });

      // 4) Mailbox is empty (ACK wiped it): a further reconnect must not
      // redeliver the offline message.
      bob.transport.close();
      await sleep(300);
      await connectAndSync(bob);
      await sleep(600);
      const bobTexts = await conversationTexts(bob.vault, alice.bundle.deviceIdHex);
      expect(bobTexts.filter((t) => t === 'while you were away')).toHaveLength(1);
      expect(bobTexts.filter((t) => t === 'hello bob, online')).toHaveLength(1);

      // 5) First-contact display-name propagation: Carol never scans Alice's
      // QR card, but the name inside Alice's encrypted envelope names the
      // learned contact. A local rename is then never overwritten by the
      // peer's claimed name.
      carolSim = await makeSimClient('c3'.repeat(32), await mintInvite());
      await connectAndSync(carolSim);
      const carolCard = parseContactCard(encodeContactCard({
        version: 1,
        userId: carolSim.bundle.deviceIdHex,
        deviceIdHex: carolSim.bundle.deviceIdHex,
        ed25519PublicKeyHex: carolSim.bundle.ed25519PublicKeyHex,
        x25519PublicKeyHex: carolSim.bundle.x25519PublicKeyHex,
        displayName: 'Carol',
      }));
      await alice.messaging.addContactFromCard(carolCard);
      const firstToCarol = await alice.messaging.sendText({
        peerDeviceIdHex: carolSim.bundle.deviceIdHex,
        text: 'hello from Alice, no QR needed',
        senderDisplayName: 'Alice A',
      });
      await pollUntil('carol decrypts first-contact message', async () => {
        const texts = await conversationTexts(carolSim!.vault, alice.bundle.deviceIdHex);
        return texts.includes('hello from Alice, no QR needed');
      });
      await pollUntil('carol learns alice display name from envelope', async () => {
        const contact = await carolSim!.vault.getContact(alice.bundle.deviceIdHex);
        return contact?.displayName === 'Alice A';
      });
      void firstToCarol;
      await carolSim.messaging.renameContact(alice.bundle.deviceIdHex, 'Bestie');
      const secondToCarol = await alice.messaging.sendText({
        peerDeviceIdHex: carolSim.bundle.deviceIdHex,
        text: 'second note',
        senderDisplayName: 'Alice A',
      });
      await pollUntil('carol decrypts second message after rename', async () => {
        const record = await carolSim!.vault.getMessage(secondToCarol.idHex);
        return record !== null;
      });
      const renamed = await carolSim.vault.getContact(alice.bundle.deviceIdHex);
      expect(renamed?.displayName).toBe('Bestie');
    } finally {
      alice.transport.close();
      bob.transport.close();
      carolSim?.transport.close();
      await alice.service.close();
      await bob.service.close();
      if (carolSim !== null) await carolSim.service.close();
    }
  }, 90_000);
});
