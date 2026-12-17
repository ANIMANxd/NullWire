import { describe, expect, it } from 'vitest';

import { hexToBytes } from '../../crypto/bytes';
import { MemoryBackend } from '../../storage/backend';
import { MemoryMediaBackend } from '../../storage/mediaStore';
import type { WsSocketLike } from '../../transport/wsClient';
import { VaultClient, type VaultPort } from '../../workers/vaultClient';
import { VaultService } from '../../workers/vaultService';
import { ChatStore, mapCallOutcome, vaultErrorCodeFor } from '../chatStore.svelte';
import { compactContactQr, contactLink, encodeContactCard, parseContactCard } from '../contactCard';

/** Direct VaultService port (no real Worker needed in Node tests). */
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

class FakeSocket implements WsSocketLike {
  binaryType = '';
  readyState = 0;
  onopen: ((event: unknown) => void) | null = null;
  onmessage: ((event: { data: unknown }) => void) | null = null;
  onclose: ((event: unknown) => void) | null = null;
  onerror: ((event: unknown) => void) | null = null;
  send(): void {}
  close(): void {}
}

async function makeVaultClient(masterKeyHex: string): Promise<{ client: VaultClient; service: VaultService }> {
  const service = await VaultService.openFromMasterKey(hexToBytes(masterKeyHex), {
    backend: new MemoryBackend(),
    mediaBackend: new MemoryMediaBackend(),
    lockManager: null,
  });
  // VaultService is already open (host-level `init` is not needed here).
  const client = new VaultClient(new ServicePort(service));
  return { client, service };
}

describe('ChatStore onboarding + pagination', () => {
  it('first run: generates identity, onboarding completes, connects to normalised URL', async () => {
    const { client, service } = await makeVaultClient('a1'.repeat(32));
    const socketUrls: string[] = [];
    const store = new ChatStore({
      vault: client,
      vaultInitialized: true,
      listenWakeEvents: false,
      socketFactory: (url) => {
        socketUrls.push(url);
        return new FakeSocket();
      },
    });
    await store.boot();
    expect(store.phase).toBe('onboarding');
    expect(store.own?.deviceIdHex).toHaveLength(32);

    await store.completeOnboarding({
      displayName: 'Alice',
      serverUrl: '127.0.0.1:9999',
      inviteTokenHex: '77'.repeat(32),
    });
    expect(store.phase).toBe('ready');
    expect(store.serverUrl).toBe('ws://127.0.0.1:9999/ws');
    expect(socketUrls).toContain('ws://127.0.0.1:9999/ws');
    expect((await client.getContact(store.own?.deviceIdHex as string))?.displayName).toBe('Alice');

    // Contact card for self is a v2 multi-device card (Prompt 09) carrying
    // the user identity + certified device list + name.
    const ownCard = store.ownContactCard();
    const parsedCard = parseContactCard(ownCard);
    expect(parsedCard.version).toBe(2);
    expect(parsedCard.deviceIdHex).toBe(store.own?.deviceIdHex as string);
    expect(parsedCard.ed25519PublicKeyHex).toBe(store.own?.ed25519PublicKeyHex as string);
    expect(parsedCard.userId).toBe(store.ownUserIdHex as string);
    expect(parsedCard.devices?.some((d) => d.deviceIdHex === store.own?.deviceIdHex)).toBe(true);
    expect(parsedCard.displayName).toBe('Alice');

    store.close();
    await service.close();
  });

  it('adds a signed shared contact and reopens it without resetting a local name or trust', async () => {
    const alice = await makeVaultClient('a1'.repeat(32));
    const bob = await makeVaultClient('b2'.repeat(32));
    const setup = async (vault: VaultClient, displayName: string) => {
      const store = new ChatStore({ vault, vaultInitialized: true, listenWakeEvents: false, socketFactory: () => new FakeSocket() });
      await store.boot();
      await store.completeOnboarding({ displayName, serverUrl: '127.0.0.1:9999', inviteTokenHex: '' });
      return store;
    };
    const sender = await setup(alice.client, 'Alice');
    const recipient = await setup(bob.client, 'Bob');
    try {
      const link = contactLink(sender.ownContactCard(), 'https://example.test');
      const qr = compactContactQr(sender.ownContactCard());
      expect(qr.length).toBeLessThan(sender.ownContactCard().length / 3);
      expect(parseContactCard(qr)).toEqual(parseContactCard(link));
      await expect(sender.openContactLink(link)).rejects.toThrow('own contact');
      const bad = parseContactCard(link);
      bad.devices![0]!.signatureHex = '00'.repeat(64);
      await expect(recipient.openContactLink(contactLink(encodeContactCard(bad), 'https://example.test'))).rejects.toThrow();
      expect(recipient.conversations).toHaveLength(0);
      await expect(recipient.addContactFromText(compactContactQr(encodeContactCard(bad)))).rejects.toThrow();
      expect(await recipient.addContactFromText(qr)).toBe(sender.own?.deviceIdHex);
      await recipient.openContactLink(link);
      expect(recipient.activeConversation?.title).toBe('Alice');
      expect(recipient.activeConversation?.verified).toBe(false);
      await recipient.renameActiveContact('Ali');
      await recipient.setActiveVerified(true);
      recipient.backToList();
      await recipient.openContactLink(link);
      expect(recipient.conversations).toHaveLength(1);
      expect(recipient.activeConversation?.title).toBe('Ali');
      expect(recipient.activeConversation?.verified).toBe(true);
      expect(recipient.messages).toHaveLength(0);
    } finally {
      sender.close();
      recipient.close();
      await alice.service.close();
      await bob.service.close();
    }
  });

  it('cursor pagination: 65 messages load 30 + 30 + 5 with no duplicates', async () => {
    const { client, service } = await makeVaultClient('a1'.repeat(32));
    const bob = await makeVaultClient('b2'.repeat(32));
    const bobBundle = await bob.client.generateIdentity();

    const store = new ChatStore({
      vault: client,
      vaultInitialized: true,
      listenWakeEvents: false,
      socketFactory: () => new FakeSocket(),
    });
    await store.boot();
    await store.completeOnboarding({
      displayName: 'Alice',
      serverUrl: 'ws://127.0.0.1:9999/ws',
      inviteTokenHex: '',
    });

    const peerId = await store.addContactFromText(encodeContactCard({
      version: 1,
      userId: bobBundle.deviceIdHex,
      deviceIdHex: bobBundle.deviceIdHex,
      ed25519PublicKeyHex: bobBundle.ed25519PublicKeyHex,
      x25519PublicKeyHex: bobBundle.x25519PublicKeyHex,
      displayName: 'Bob',
    }));
    expect(store.conversations.some((c) => c.id === peerId && c.title === 'Bob')).toBe(true);
    expect(store.conversations.find((c) => c.id === peerId)?.safetyNumber).toMatch(/^\d{60}$/);

    for (let i = 0; i < 65; i++) {
      await client.putMessage({
        id: `seed-${i}`,
        conversationId: peerId,
        senderDeviceIdHex: peerId,
        createdAt: 1000 + i,
        status: 'delivered',
        kind: 'text',
        payload: { text: `msg-${i}` },
      });
    }

    await store.selectConversation(peerId);
    expect(store.messages).toHaveLength(30);
    expect(store.messages[0]?.text).toBe('msg-35');
    expect(store.messages[29]?.text).toBe('msg-64');

    // The socket is still connecting. No failed optimistic bubble or
    // queued delivery should be created for an unsubmitted draft.
    expect(store.isConnected).toBe(false);
    await store.sendText('still typing');
    expect(store.messages).toHaveLength(30);
    expect(await client.listOutbox()).toHaveLength(0);
    expect(store.hasMoreOlder).toBe(true);

    await store.loadOlder();
    expect(store.messages).toHaveLength(60);
    expect(store.messages[0]?.text).toBe('msg-5');

    await store.loadOlder();
    expect(store.messages).toHaveLength(65);
    expect(store.messages[0]?.text).toBe('msg-0');
    expect(store.hasMoreOlder).toBe(false);
    expect(new Set(store.messages.map((m) => m.id)).size).toBe(65);

    const pending = store.selectConversation(peerId);
    store.backToList();
    await pending;
    expect(store.activeConversationId).toBeNull();
    expect(store.messages).toHaveLength(0);
    expect(store.activeSafetyDigits).toBeNull();

    store.close();
    await service.close();
    await bob.service.close();
  });
});

describe('Bug 1/4 pure helpers', () => {
  it('vaultErrorCodeFor maps failures to safe diagnostic codes', () => {
    expect(vaultErrorCodeFor('vault: already open in another tab')).toBe('ERR_LOCK_BUSY');
    expect(vaultErrorCodeFor('vault: backend busy — OPFS access handle unavailable')).toBe('ERR_OPFS_HANDLE');
    expect(vaultErrorCodeFor('vault: migration failed (Error)')).toBe('ERR_MIGRATION');
    expect(vaultErrorCodeFor('vault: unable to unlock (passwordless unlock failed)')).toBe('ERR_KEY_MISMATCH');
    expect(vaultErrorCodeFor('vault: unable to unlock with the provided master key')).toBe('ERR_KEY_MISMATCH');
    expect(vaultErrorCodeFor('something else entirely')).toBe('ERR_VAULT_OPEN');
  });

  it('mapCallOutcome covers completed/missed/declined/failed', () => {
    const started = 1_000;
    expect(mapCallOutcome({ direction: 'out', endReason: 'hangup', startedAt: started })).toBe('completed');
    expect(mapCallOutcome({ direction: 'in', endReason: 'remote', startedAt: started })).toBe('completed');
    expect(mapCallOutcome({ direction: 'in', endReason: 'missed', startedAt: null })).toBe('missed');
    expect(mapCallOutcome({ direction: 'in', endReason: 'timeout', startedAt: null })).toBe('missed');
    expect(mapCallOutcome({ direction: 'out', endReason: 'timeout', startedAt: null })).toBe('failed');
    expect(mapCallOutcome({ direction: 'in', endReason: 'declined', startedAt: null })).toBe('declined');
    expect(mapCallOutcome({ direction: 'out', endReason: 'declined', startedAt: null })).toBe('declined');
    expect(mapCallOutcome({ direction: 'out', endReason: 'failed', startedAt: started })).toBe('failed');
    expect(mapCallOutcome({ direction: 'out', endReason: 'hangup', startedAt: null })).toBe('failed');
  });
});
