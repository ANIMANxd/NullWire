import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { render } from 'svelte/server';
import { afterEach, describe, expect, it, vi } from 'vitest';

import DemoApp from '../../ui/DemoApp.svelte';
import { DemoStore } from '../demoStore.svelte';

const clientRoot = fileURLToPath(new URL('../..', import.meta.url));

function collectFiles(dir: string, predicate: (path: string) => boolean): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...collectFiles(full, predicate));
    else if (predicate(full)) out.push(full);
  }
  return out;
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('Demo Mode backend isolation audit', () => {
  const demoFiles = [
    ...collectFiles(join(clientRoot, 'demo'), (p) => /\.(ts|svelte)$/.test(p) && !p.includes('__tests__')),
    ...collectFiles(join(clientRoot, 'ui'), (p) => /Demo[A-Za-z]+\.svelte$/.test(p)),
  ];

  it('keeps demo code free of production storage, crypto, transport and RTC imports', () => {
    expect(demoFiles.length).toBeGreaterThan(6);
    for (const file of demoFiles) {
      const source = readFileSync(file, 'utf8');
      const rel = relative(clientRoot, file);
      expect(source, rel).not.toMatch(/from\s+['"][^'"]*\/(storage|workers|transport|crypto|backup|rtc|state|protocol)\//);
      expect(source, rel).not.toMatch(/from\s+['"][^'"]*chatStore/);
      expect(source, rel).not.toMatch(/from\s+['"][^'"]*\/App\.svelte/);
    }
  });

  it('contains no network, WebSocket, WebRTC, push, storage or service-worker API calls', () => {
    const forbidden: Array<[string, RegExp]> = [
      ['fetch call', /\bfetch\s*\(/],
      ['XMLHttpRequest', /\bXMLHttpRequest\b/],
      ['WebSocket constructor', /\bnew\s+WebSocket\b/],
      ['Worker constructor', /\bnew\s+Worker\b/],
      ['RTCPeerConnection', /\bRTCPeerConnection\b/],
      ['RTCDataChannel', /\bRTCDataChannel\b/],
      ['getUserMedia', /\bgetUserMedia\b/],
      ['serviceWorker API', /\bnavigator\.serviceWorker\b/],
      ['Notification API', /\bnew\s+Notification\b|\bNotification\.requestPermission\b/],
      ['PushManager', /\bPushManager\b/],
      ['IndexedDB', /\bindexedDB\.(open|deleteDatabase)\b/],
      ['localStorage', /\blocalStorage\s*[.[]/],
      ['sessionStorage', /\bsessionStorage\s*[.[]/],
      ['Cache Storage', /\bcaches\.(open|match|delete|keys)\b/],
      ['object URL allocation', /\bURL\.createObjectURL\b/],
      ['WebCrypto subtle', /\bcrypto\.subtle\b/],
      ['libsodium', /\blibsodium\b/],
      ['STUN/TURN URL', /\b(stun|turn):\/\//i],
      ['HTTP(S) API URL', /https?:\/\/(?!www\.w3\.org\/2000\/svg)/i],
    ];
    for (const file of demoFiles) {
      const source = readFileSync(file, 'utf8');
      const rel = relative(clientRoot, file);
      for (const [label, pattern] of forbidden) {
        expect(pattern.test(source), `${rel}: ${label}`).toBe(false);
      }
    }
  });

  it('does not register the production service worker on /demo in index.html', () => {
    const html = readFileSync(join(clientRoot, '..', 'index.html'), 'utf8');
    expect(html).toContain("location.pathname !== '/demo'");
    expect(html).toContain("navigator.serviceWorker.register('/sw.js'");
    const main = readFileSync(join(clientRoot, 'main.ts'), 'utf8');
    expect(main).toContain("import('./demo/mountDemo')");
    expect(main.indexOf('isDemoPath(window.location.pathname)')).toBeLessThan(main.indexOf('mount(App'));
  });

  it('initializes and operates without any global network, storage or crypto side effects', () => {
    const fetchSpy = vi.fn(() => Promise.reject(new Error('network disabled in test')));
    const webSocketSpy = vi.fn();
    const workerSpy = vi.fn();
    const rtcSpy = vi.fn();
    const notificationSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);
    vi.stubGlobal('WebSocket', webSocketSpy);
    vi.stubGlobal('Worker', workerSpy);
    vi.stubGlobal('RTCPeerConnection', rtcSpy);
    vi.stubGlobal('Notification', notificationSpy);

    let storageTouched = false;
    const originalLocalStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
    const originalIndexedDb = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
    const touch = {
      configurable: true,
      get() {
        storageTouched = true;
        throw new Error('demo touched browser storage');
      },
    };
    try {
      Object.defineProperty(globalThis, 'localStorage', touch);
      Object.defineProperty(globalThis, 'indexedDB', touch);
    } catch {
      // Node may expose non-configurable stubs; static audit still covers these.
    }

    vi.useFakeTimers();
    const store = new DemoStore();
    store.sendText('Hello from isolated demo');
    store.toggleReaction('msg-aarav-1', '❤️');
    store.sendSampleAttachment('image');
    store.openPanel('settings');
    const lightbox = store.conversations[0]!.messages.find((m) => m.kind === 'image');
    if (lightbox?.mediaKey !== undefined) store.openImageLightbox(lightbox.mediaKey);
    vi.advanceTimersByTime(5000);
    store.reset();
    store.destroy();

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(webSocketSpy).not.toHaveBeenCalled();
    expect(workerSpy).not.toHaveBeenCalled();
    expect(rtcSpy).not.toHaveBeenCalled();
    expect(notificationSpy).not.toHaveBeenCalled();
    expect(storageTouched).toBe(false);

    if (originalLocalStorage === undefined) delete (globalThis as { localStorage?: unknown }).localStorage;
    else Object.defineProperty(globalThis, 'localStorage', originalLocalStorage);
    if (originalIndexedDb === undefined) delete (globalThis as { indexedDB?: unknown }).indexedDB;
    else Object.defineProperty(globalThis, 'indexedDB', originalIndexedDb);
  });

  it('renders the demo shell with indicator, actions and seeded chats without mounting production App', () => {
    const result = render(DemoApp);
    expect(result.body).toContain('Demo Mode — Simulated conversations');
    expect(result.body).toContain('Reset Demo');
    expect(result.body).toContain('Open Real App');
    expect(result.body).toContain('Aarav Sharma');
    expect(result.body).toContain('Weekend Trek');
    expect(result.body).toContain('simulated messages');
  });
});
