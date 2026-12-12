import { beforeAll, describe, expect, it, vi } from 'vitest';

import { bytesToHex, hexToBytes, utf8Encode } from '../../crypto/bytes';
import { initSodium } from '../../crypto/sodium';
import { MemoryBackend } from '../../storage/backend';
import { MemoryMediaBackend } from '../../storage/mediaStore';
import { VaultClient, type VaultPort } from '../../workers/vaultClient';
import { VaultService } from '../../workers/vaultService';
import type { BackupAdapter } from '../types';
import { KEYCHECK_PATH, logPath, mediaPath, parseLogPath } from '../types';
import { OffAdapter } from '../offAdapter';
import { LocalVaultAdapter } from '../localVaultAdapter';
import { GoogleDriveAdapter, GOOGLE_DRIVE_SCOPE } from '../googleDriveAdapter';
import { BackupSyncEngine } from '../syncEngine';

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
  addEventListener(_type: 'message', l: (e: { data: unknown }) => void): void {
    this.listener = l;
  }
  removeEventListener(): void {
    this.listener = null;
  }
}

class MemoryAdapter implements BackupAdapter {
  files = new Map<string, Uint8Array>();
  async init(): Promise<void> {}
  async list(prefix: string): Promise<string[]> {
    return [...this.files.keys()].filter((p) => p.startsWith(prefix)).sort();
  }
  async upload(path: string, bytes: Uint8Array): Promise<void> {
    this.files.set(path, bytes.slice());
  }
  async download(path: string): Promise<Uint8Array | null> {
    return this.files.get(path)?.slice() ?? null;
  }
  async remove(path: string): Promise<void> {
    this.files.delete(path);
  }
  allBytes(): Uint8Array {
    const parts = [...this.files.values()];
    const total = parts.reduce((n, b) => n + b.length, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  }
}

interface Device {
  service: VaultService;
  client: VaultClient;
  deviceIdHex: string;
}

async function makeDevice(masterKeyHex: string): Promise<Device> {
  const service = await VaultService.openFromMasterKey(hexToBytes(masterKeyHex), {
    backend: new MemoryBackend(),
    mediaBackend: new MemoryMediaBackend(),
    lockManager: null,
  });
  const client = new VaultClient(new ServicePort(service));
  const bundle = await client.generateIdentity();
  return { service, client, deviceIdHex: bundle.deviceIdHex };
}

const CANARY_A = 'CANARY_A_SECRET_TEXT_99182';
const CANARY_B = 'CANARY_B_SECRET_TEXT_77341';
const CANARY_NAME = 'CANARY_NAME_55110';
const CANARY_MEDIA = 'CANARY_MEDIA_BYTES_31415';
const BOB_DEVICE = 'cd'.repeat(16);

beforeAll(async () => {
  await initSodium();
});

describe('backup sync/restore (Prompt 10)', () => {
  it('same-account phone+laptop: key adoption, concurrent per-device logs, fresh restore, wrong passphrase, no leaks', async () => {
    const phone = await makeDevice('a1'.repeat(32));
    const laptop = await makeDevice('a2'.repeat(32));
    const adapter = new MemoryAdapter();
    const settings = { mode: 'local' as const, wifiOnly: false, includeMedia: true };

    // Phone creates the account backup key (passphrase mode).
    await phone.client.backupCreate({ mode: 'passphrase', passphrase: 'correct horse battery staple' });

    // Seed the phone: contact + conversation + canary messages + one media file.
    await phone.client.putContact({ peerUserId: BOB_DEVICE, displayName: CANARY_NAME });
    await phone.client.upsertConversation({ id: BOB_DEVICE, kind: 'direct', title: CANARY_NAME });
    const media = utf8Encode(`media-payload-${CANARY_MEDIA}`);
    const { hashHex: mediaHash } = await phone.client.mediaPut(media);
    await phone.client.putMessage({
      id: 'msg-a1', conversationId: BOB_DEVICE, senderDeviceIdHex: phone.deviceIdHex,
      createdAt: 1000, status: 'delivered', kind: 'text', payload: { text: CANARY_A },
    });
    await phone.client.putMessage({
      id: 'msg-apic', conversationId: BOB_DEVICE, senderDeviceIdHex: phone.deviceIdHex,
      createdAt: 1001, status: 'delivered', kind: 'image',
      payload: { mediaHash, filename: 'photo.webp', contentType: 'image/webp', sizeBytes: media.length },
    });

    // First phone sync creates keycheck + its first log.
    const enginePhone = new BackupSyncEngine({
      vault: phone.client, adapter, deviceIdHex: phone.deviceIdHex, settings,
    });
    const first = await enginePhone.syncNow();
    expect(first.uploadedLogs).toBe(1);
    expect(first.keycheckUploaded).toBe(true);

    // Laptop adopts the SAME backup key via the keycheck (passphrase).
    const keycheck = await adapter.download(KEYCHECK_PATH);
    expect(keycheck).not.toBeNull();
    await laptop.client.backupVerifyKeyCheck({
      keycheckBytes: keycheck as Uint8Array,
      passphrase: 'correct horse battery staple',
    });
    await laptop.client.putContact({ peerUserId: BOB_DEVICE, displayName: CANARY_NAME });
    await laptop.client.putMessage({
      id: 'msg-l1', conversationId: BOB_DEVICE, senderDeviceIdHex: laptop.deviceIdHex,
      createdAt: 1002, status: 'delivered', kind: 'text', payload: { text: CANARY_B },
    });
    // And the phone adds one more message after the laptop adopted the key.
    await phone.client.putMessage({
      id: 'msg-a2', conversationId: BOB_DEVICE, senderDeviceIdHex: phone.deviceIdHex,
      createdAt: 1003, status: 'delivered', kind: 'text', payload: { text: 'second phone message' },
    });

    // Concurrent syncs from both devices into the same destination.
    const engineLaptop = new BackupSyncEngine({
      vault: laptop.client, adapter, deviceIdHex: laptop.deviceIdHex, settings,
    });
    const [resPhone, resLaptop] = await Promise.all([enginePhone.syncNow(), engineLaptop.syncNow()]);
    expect(resPhone.uploadedLogs).toBe(1);
    expect(resLaptop.uploadedLogs).toBe(1);

    const names = await adapter.list('');
    const phoneLogs = names.filter((p) => parseLogPath(p)?.deviceIdHex === phone.deviceIdHex);
    const laptopLogs = names.filter((p) => parseLogPath(p)?.deviceIdHex === laptop.deviceIdHex);
    expect(phoneLogs.length).toBeGreaterThanOrEqual(2);
    expect(laptopLogs).toHaveLength(1);
    expect(phoneLogs[0]).not.toBe(laptopLogs[0]); // disjoint per-device prefixes: no overwrite possible
    expect(names).toContain(KEYCHECK_PATH);
    expect(names).toContain(mediaPath(mediaHash));

    // Zero plaintext leakage anywhere in the destination.
    const dump = bytesToHex(adapter.allBytes());
    const dumpText = new TextDecoder().decode(adapter.allBytes());
    for (const canary of [CANARY_A, CANARY_B, CANARY_NAME, CANARY_MEDIA]) {
      expect(dumpText).not.toContain(canary);
      expect(dump).not.toContain(bytesToHex(utf8Encode(canary)));
    }
    expect(new TextDecoder().decode(keycheck as Uint8Array)).not.toContain('correct horse');

    // A device with a DIFFERENT backup key fails closed against this destination.
    const rogue = await makeDevice('e5'.repeat(32));
    await rogue.client.backupCreate({ mode: 'passphrase', passphrase: 'a different passphrase here' });
    await expect(new BackupSyncEngine({
      vault: rogue.client, adapter, deviceIdHex: rogue.deviceIdHex, settings,
    }).syncNow()).rejects.toThrowError(/backup key mismatch/);
    await rogue.service.close();

    // Second sync with no new messages uploads no new log (cursor advanced).
    const resPhone2 = await enginePhone.syncNow();
    expect(resPhone2.uploadedLogs).toBe(0);

    // Restore into a brand-new empty vault (fresh identity) with the passphrase.
    const fresh = await makeDevice('f9'.repeat(32));
    await expect(fresh.client.backupVerifyKeyCheck({
      keycheckBytes: keycheck as Uint8Array,
      passphrase: 'definitely the wrong passphrase',
    })).rejects.toThrowError(/incorrect passphrase/);
    await fresh.client.backupVerifyKeyCheck({
      keycheckBytes: keycheck as Uint8Array,
      passphrase: 'correct horse battery staple',
    });
    const restored = await new BackupSyncEngine({
      vault: fresh.client, adapter, deviceIdHex: fresh.deviceIdHex, settings,
    }).restore();
    expect(restored.messages).toBeGreaterThanOrEqual(4);
    expect(restored.mediaImported).toBe(1);
    expect(restored.identityRestored).toBe(false); // logs do not carry device identity

    const page = await fresh.client.getMessagesPage(BOB_DEVICE, null, 30);
    const texts = page.map((m) => (m.payload as { text?: string })?.text);
    expect(texts).toContain(CANARY_A);
    expect(texts).toContain(CANARY_B);
    expect(texts).toContain('second phone message');
    const contact = await fresh.client.getContact(BOB_DEVICE);
    expect(contact?.displayName).toBe(CANARY_NAME);
    const restoredMedia = await fresh.client.mediaGet(mediaHash);
    expect(new TextDecoder().decode(restoredMedia)).toContain(CANARY_MEDIA);
    expect((await fresh.client.loadIdentityPublic())?.deviceIdHex).toBe(fresh.deviceIdHex);

    await phone.service.close();
    await laptop.service.close();
    await fresh.service.close();
  });

  it('phrase mode: snapshot compaction + full identity restore; wrong phrase rejected', async () => {
    const alice = await makeDevice('a5'.repeat(32));
    const adapter = new MemoryAdapter();
    const created = await alice.client.backupCreate({ mode: 'phrase' });
    const mnemonic = created.mnemonic as string;
    expect(mnemonic.trim().split(/\s+/)).toHaveLength(24);

    await alice.client.putContact({ peerUserId: 'cd'.repeat(16), displayName: 'Carol' });
    await alice.client.putMessage({
      id: 'snap-1', conversationId: 'cd'.repeat(16), senderDeviceIdHex: alice.deviceIdHex,
      createdAt: 5000, status: 'delivered', kind: 'text', payload: { text: 'snapshot hello' },
    });
    const engine = new BackupSyncEngine({
      vault: alice.client, adapter, deviceIdHex: alice.deviceIdHex,
      settings: { mode: 'local', wifiOnly: false, includeMedia: false },
    });
    await engine.syncNow();
    const compacted = await engine.compact();
    expect(compacted.removedLogs).toBeGreaterThanOrEqual(1);
    const afterCompact = await adapter.list('');
    expect(afterCompact.filter((p) => parseLogPath(p)?.deviceIdHex === alice.deviceIdHex)).toHaveLength(0);
    expect(afterCompact).toContain(compacted.snapshotPath);

    // Fresh vault: wrong phrase fails, right phrase restores EVERYTHING incl. identity.
    const fresh = await makeDevice('e6'.repeat(32));
    const keycheck = await adapter.download(KEYCHECK_PATH);
    const tampered = mnemonic.split(' ');
    tampered[0] = tampered[0] === 'abandon' ? 'ability' : 'abandon';
    await expect(fresh.client.backupVerifyKeyCheck({
      keycheckBytes: keycheck as Uint8Array,
      mnemonic: tampered.join(' '),
    })).rejects.toThrowError(/invalid recovery phrase|incorrect/);

    await fresh.client.backupVerifyKeyCheck({ keycheckBytes: keycheck as Uint8Array, mnemonic });
    const shown = await alice.client.backupShowMnemonic();
    expect(shown).toBe(mnemonic);

    const restored = await new BackupSyncEngine({
      vault: fresh.client, adapter, deviceIdHex: fresh.deviceIdHex,
      settings: { mode: 'local', wifiOnly: false, includeMedia: false },
    }).restore();
    expect(restored.identityRestored).toBe(true);
    expect((await fresh.client.loadIdentityPublic())?.deviceIdHex).toBe(alice.deviceIdHex);
    const page = await fresh.client.getMessagesPage('cd'.repeat(16), null, 30);
    expect(page.some((m) => (m.payload as { text?: string })?.text === 'snapshot hello')).toBe(true);

    await alice.service.close();
    await fresh.service.close();
  });

  it('OffAdapter is a true no-op and the engine refuses to sync in off mode', async () => {
    const off = new OffAdapter();
    await off.init();
    await off.upload('logs/x', new Uint8Array([1, 2, 3]));
    expect(await off.list('')).toEqual([]);
    expect(await off.download('logs/x')).toBeNull();
    await off.remove('logs/x');

    const device = await makeDevice('b7'.repeat(32));
    const engine = new BackupSyncEngine({
      vault: device.client, adapter: off, deviceIdHex: device.deviceIdHex,
      settings: { mode: 'off', wifiOnly: false, includeMedia: true },
    });
    const result = await engine.syncNow();
    expect(result.skippedReason).toBe('off');
    expect(result.uploadedLogs).toBe(0);
    await device.service.close();
  });

  it('LocalVaultAdapter archive round-trips through serialize/loadArchive', async () => {
    const adapter = new LocalVaultAdapter();
    await adapter.upload(logPath('ab'.repeat(16), 1000, 1), new Uint8Array([1, 2, 3, 4]));
    await adapter.upload(mediaPath('cd'.repeat(32)), new Uint8Array([9, 9]));
    const blob = adapter.serialize();
    const reloaded = new LocalVaultAdapter(blob);
    expect(await reloaded.list('logs/')).toEqual([logPath('ab'.repeat(16), 1000, 1)]);
    expect(await reloaded.download(mediaPath('cd'.repeat(32)))).toEqual(new Uint8Array([9, 9]));
    await reloaded.remove(logPath('ab'.repeat(16), 1000, 1));
    expect(await reloaded.list('')).toEqual([mediaPath('cd'.repeat(32))]);
    expect(() => new LocalVaultAdapter(new Uint8Array([1, 2, 3]))).toThrowError(/invalid header/);
    expect(adapter.toBlob()).toBeInstanceOf(Blob);
  });
});

describe('GoogleDriveAdapter (mocked fetch)', () => {
  function mockFetch(): { fetchFn: typeof fetch; calls: Array<{ url: string; method: string; auth: string | null }> } {
    const calls: Array<{ url: string; method: string; auth: string | null }> = [];
    const files = new Map<string, { id: string; bytes: Uint8Array }>();
    let nextId = 0;
    const fetchFn = (async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? 'GET';
      const headers = new Headers(init?.headers ?? {});
      calls.push({ url, method, auth: headers.get('Authorization') });
      if (url.includes('oauth2.googleapis.com/token')) {
        return new Response(JSON.stringify({
          access_token: 'test-access-token',
          expires_in: 3600,
          refresh_token: 'test-refresh-token',
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes('/upload/drive/v3/files')) {
        const body = new Uint8Array((init?.body as Uint8Array) ?? new Uint8Array());
        const text = new TextDecoder().decode(body);
        const nameMatch = /"name":"([^"]+)"/.exec(text);
        const name = nameMatch?.[1] ?? 'unnamed';
        const id = `file-${nextId += 1}`;
        files.set(name, { id, bytes: body });
        return new Response(JSON.stringify({ id }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.includes('/drive/v3/files') && method === 'GET' && url.includes('alt=media')) {
        const id = decodeURIComponent(url.split('/files/')[1]?.split('?')[0] ?? '');
        const found = [...files.values()].find((f) => f.id === id);
        if (found === undefined) return new Response('not found', { status: 404 });
        return new Response(found.bytes as BodyInit, { status: 200 });
      }
      if (url.includes('/drive/v3/files') && method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      if (url.includes('/drive/v3/files')) {
        return new Response(JSON.stringify({
          files: [...files.entries()].map(([name, f]) => ({ id: f.id, name })),
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      return new Response('unexpected', { status: 500 });
    }) as typeof fetch;
    return { fetchFn, calls };
  }

  it('PKCE auth URL requests ONLY the appdata scope; upload/list/download/remove flow', async () => {
    const { fetchFn, calls } = mockFetch();
    const adapter = new GoogleDriveAdapter({
      clientId: 'test-client-id',
      redirectUri: 'http://localhost:18127/',
      fetchFn,
    });
    const authUrl = await adapter.beginAuthUrl();
    const params = new URLSearchParams(authUrl.split('?')[1] ?? '');
    expect(params.get('scope')).toBe(GOOGLE_DRIVE_SCOPE);
    expect(params.get('scope')).not.toContain('drive.file');
    expect(params.get('code_challenge_method')).toBe('S256');
    expect(params.get('code_challenge')).toBeTruthy();

    await adapter.completeAuth('auth-code-123', params.get('state') as string);
    expect(adapter.isConnected()).toBe(true);

    await adapter.upload('logs/x/0000000001000_000001.enc', new Uint8Array([5, 6, 7]));
    const uploadCall = calls.find((c) => c.url.includes('/upload/drive/v3/files'));
    expect(uploadCall?.url).toContain('spaces=appDataFolder');
    expect(uploadCall?.auth).toBe('Bearer test-access-token');

    expect(await adapter.list('logs/')).toEqual(['logs/x/0000000001000_000001.enc']);
    const downloaded = await adapter.download('logs/x/0000000001000_000001.enc');
    expect(downloaded).not.toBeNull();
    await adapter.remove('logs/x/0000000001000_000001.enc');
    await adapter.init(); // still connected, no throw
    void vi;
  });

  it('init without a configured client id fails closed', async () => {
    const adapter = new GoogleDriveAdapter({
      clientId: '',
      fetchFn: (async () => new Response('x', { status: 500 })) as typeof fetch,
    });
    await expect(adapter.init()).rejects.toThrowError(/client ID is not configured/);
    await expect(adapter.beginAuthUrl()).rejects.toThrowError(/client ID is not configured/);
  });
});
