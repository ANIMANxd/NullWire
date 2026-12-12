import { describe, expect, it, vi } from 'vitest';

import {
  IOS_HOME_SCREEN_HINT,
  currentPushSubscriptionPayload,
  disablePushNotifications,
  enablePushNotifications,
  fetchPushConfig,
  getPushUiState,
  isIosDevice,
  needsHomeScreenForPush,
  relayHttpBaseUrl,
  serializePushSubscription,
  showTestNotification,
  urlBase64ToUint8Array,
  type NotificationLike,
  type PushEnvironment,
  type PushSubscriptionLike,
} from '../pushSubscription';

const VAPID = 'B' + 'A'.repeat(86); // 65 zero-ish bytes base64url-ish shape (0x04 prefix not needed here)

function b64url(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function validKeys(): { p256dh: string; auth: string } {
  const p256dh = new Uint8Array(65).fill(7);
  p256dh[0] = 0x04;
  return { p256dh: b64url(p256dh), auth: b64url(new Uint8Array(16).fill(9)) };
}

function fakeSubscription(overrides: Partial<PushSubscriptionLike> = {}): PushSubscriptionLike {
  const keys = validKeys();
  return {
    endpoint: 'https://push.example.test/sub/canary',
    options: { keys },
    toJSON: () => ({ endpoint: 'https://push.example.test/sub/canary', keys }),
    unsubscribe: vi.fn(async () => true),
    ...overrides,
  };
}

interface FakeEnvOptions {
  permission?: string;
  ua?: string;
  standalone?: boolean;
  displayStandalone?: boolean;
  subscription?: PushSubscriptionLike | null;
  subscribeResult?: PushSubscriptionLike;
}

function fakeEnv(options: FakeEnvOptions = {}): PushEnvironment & {
  notification: NotificationLike & { requestPermission: ReturnType<typeof vi.fn> };
  subscribedWith: { current: unknown };
  manager: { getSubscription: ReturnType<typeof vi.fn>; subscribe: ReturnType<typeof vi.fn> };
} {
  const subscribedWith: { current: unknown } = { current: options.subscription ?? null };
  const manager = {
    getSubscription: vi.fn(async () => subscribedWith.current as PushSubscriptionLike | null),
    subscribe: vi.fn(async (opts: unknown) => {
      subscribedWith.current = options.subscribeResult ?? fakeSubscription();
      void opts;
      return subscribedWith.current as PushSubscriptionLike;
    }),
  };
  const notification = {
    permission: options.permission ?? 'default',
    requestPermission: vi.fn(async () => {
      notification.permission = 'granted';
      return 'granted';
    }),
  } as NotificationLike & { requestPermission: ReturnType<typeof vi.fn> };
  return {
    serviceWorkerReady: Promise.resolve({ pushManager: manager }),
    notification,
    hasPushManager: true,
    userAgent: options.ua ?? 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36',
    platform: 'Linux x86_64',
    maxTouchPoints: 0,
    standalone: options.standalone ?? false,
    displayStandalone: options.displayStandalone ?? false,
    subscribedWith,
    manager,
  } as PushEnvironment & {
    notification: NotificationLike & { requestPermission: ReturnType<typeof vi.fn> };
    subscribedWith: { current: unknown };
    manager: { getSubscription: ReturnType<typeof vi.fn>; subscribe: ReturnType<typeof vi.fn> };
  };
}

describe('urlBase64ToUint8Array', () => {
  it('decodes unpadded base64url and round-trips raw bytes', () => {
    const bytes = new Uint8Array([0x04, 0xfb, 0xff, 0x00, 0x10, 0x83]);
    expect(urlBase64ToUint8Array(b64url(bytes))).toEqual(bytes);
    expect(urlBase64ToUint8Array('')).toEqual(new Uint8Array(0));
    expect(() => urlBase64ToUint8Array('!!!bad')).toThrowError('invalid base64url');
    expect(() => urlBase64ToUint8Array('abcde')).toThrowError('invalid base64url'); // len % 4 === 1
  });
});

describe('iOS Home Screen detection', () => {
  it('flags iPhone Safari tabs but not installed PWAs or desktop', () => {
    const iphoneTab = fakeEnv({ ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15' });
    expect(isIosDevice(iphoneTab)).toBe(true);
    expect(needsHomeScreenForPush(iphoneTab)).toBe(true);

    const installed = fakeEnv({
      ua: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15',
      standalone: true,
    });
    expect(needsHomeScreenForPush(installed)).toBe(false);

    const ipadOsDesktopUa = fakeEnv({ ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15' });
    ipadOsDesktopUa.platform = 'MacIntel';
    ipadOsDesktopUa.maxTouchPoints = 5;
    expect(needsHomeScreenForPush(ipadOsDesktopUa)).toBe(true);

    expect(needsHomeScreenForPush(fakeEnv())).toBe(false);
  });
});

describe('serializePushSubscription', () => {
  it('produces the §4.10 payload shape (65-byte 0x04 p256dh, 16-byte auth)', () => {
    const payload = serializePushSubscription(fakeSubscription());
    expect(payload.endpoint).toBe('https://push.example.test/sub/canary');
    expect(payload.p256dh).toHaveLength(65);
    expect(payload.p256dh[0]).toBe(0x04);
    expect(payload.auth).toHaveLength(16);
  });

  it('rejects malformed subscriptions with generic, value-free errors', () => {
    const badPrefix = fakeSubscription({
      toJSON: () => ({
        endpoint: 'https://push.example.test/sub/x',
        keys: { p256dh: b64url(new Uint8Array(65).fill(1)), auth: b64url(new Uint8Array(16)) },
      }),
    });
    expect(() => serializePushSubscription(badPrefix)).toThrowError('invalid push subscription key');
    const noEndpoint = fakeSubscription({
      endpoint: '',
      toJSON: () => ({ endpoint: '', keys: validKeys() }),
    });
    expect(() => serializePushSubscription(noEndpoint)).toThrowError('missing its keys');
  });
});

describe('enable/disable + UI state', () => {
  it('enable requests permission then subscribes with userVisibleOnly + the VAPID key', async () => {
    const env = fakeEnv();
    const payload = await enablePushNotifications(env, VAPID);
    expect(env.notification.requestPermission).toHaveBeenCalledTimes(1);
    expect(env.manager.subscribe).toHaveBeenCalledTimes(1);
    const opts = env.manager.subscribe.mock.calls[0]?.[0] as {
      userVisibleOnly: boolean;
      applicationServerKey: Uint8Array;
    };
    expect(opts.userVisibleOnly).toBe(true);
    expect(opts.applicationServerKey).toBeInstanceOf(Uint8Array);
    expect(payload.p256dh).toHaveLength(65);
    await expect(getPushUiState(env, VAPID)).resolves.toBe('on');
  });

  it('enable reuses an existing subscription bound to the same VAPID key', async () => {
    const existing = fakeSubscription();
    const env = fakeEnv({ permission: 'granted', subscription: existing });
    const payload = await enablePushNotifications(env, VAPID);
    expect(env.manager.subscribe).not.toHaveBeenCalled();
    expect(payload.endpoint).toContain('canary');
  });

  it('enable refuses in an iOS Safari tab and points at Add to Home Screen, without prompting', async () => {
    const env = fakeEnv({
      ua: 'Mozilla/5.0 (iPad; CPU OS 16_4 like Mac OS X) AppleWebKit/605.1.15',
    });
    await expect(enablePushNotifications(env, VAPID)).rejects.toThrowError(IOS_HOME_SCREEN_HINT);
    expect(env.notification.requestPermission).not.toHaveBeenCalled();
    await expect(getPushUiState(env, VAPID)).resolves.toBe('needs-home-screen');
  });

  it('state reports denied / unconfigured / unsupported without prompting', async () => {
    const denied = fakeEnv({ permission: 'denied' });
    await expect(getPushUiState(denied, VAPID)).resolves.toBe('denied');
    expect(denied.notification.requestPermission).not.toHaveBeenCalled();

    await expect(getPushUiState(fakeEnv(), '')).resolves.toBe('unconfigured');
    await expect(getPushUiState({}, VAPID)).resolves.toBe('unsupported');
    await expect(enablePushNotifications(fakeEnv(), '')).rejects.toThrowError('not configured');
  });

  it('current payload resolves null (bounded) when serviceWorker.ready never resolves', async () => {
    const env = fakeEnv();
    env.serviceWorkerReady = new Promise(() => undefined); // dev/no-SW case
    const started = Date.now();
    await expect(currentPushSubscriptionPayload(env)).resolves.toBeNull();
    expect(Date.now() - started).toBeLessThan(5_000);
  });

  it('a subscription bound to a rotated-out VAPID key reads as unsubscribed and enable re-subscribes', async () => {
    const stale = fakeSubscription({
      options: {
        keys: validKeys(),
        applicationServerKey: new Uint8Array([1, 2, 3]).buffer,
      },
    });
    const env = fakeEnv({ permission: 'granted', subscription: stale });
    await expect(currentPushSubscriptionPayload(env, VAPID)).resolves.toBeNull();
    await expect(getPushUiState(env, VAPID)).resolves.toBe('off');

    await enablePushNotifications(env, VAPID);
    expect(stale.unsubscribe).toHaveBeenCalledTimes(1);
    expect(env.manager.subscribe).toHaveBeenCalledTimes(1);
    await expect(getPushUiState(env, VAPID)).resolves.toBe('on');
  });

  it('disable unsubscribes the current subscription', async () => {
    const sub = fakeSubscription();
    const env = fakeEnv({ permission: 'granted', subscription: sub });
    await expect(disablePushNotifications(env)).resolves.toBe(true);
    expect(sub.unsubscribe).toHaveBeenCalledTimes(1);
  });
});

describe('relay push-config endpoint client (Bug 5)', () => {
  it('relayHttpBaseUrl maps ws/wss/bare hosts to http(s) origins', () => {
    expect(relayHttpBaseUrl('ws://127.0.0.1:18131/ws')).toBe('http://127.0.0.1:18131');
    expect(relayHttpBaseUrl('wss://relay.example.com/ws')).toBe('https://relay.example.com');
    expect(relayHttpBaseUrl('127.0.0.1:8080')).toBe('http://127.0.0.1:8080');
    expect(relayHttpBaseUrl('')).toBeNull();
  });

  it('fetchPushConfig returns the public key when enabled, disabled shape when not', async () => {
    const okFetch = async (url: string) => ({
      ok: true,
      json: async () => {
        expect(url).toBe('https://relay.example.com/api/push-config');
        return { enabled: true, vapidPublicKey: VAPID };
      },
    });
    await expect(fetchPushConfig('wss://relay.example.com/ws', okFetch)).resolves.toEqual({
      enabled: true,
      vapidPublicKey: VAPID,
    });

    const disabledFetch = async () => ({ ok: true, json: async () => ({ enabled: false, vapidPublicKey: '' }) });
    await expect(fetchPushConfig('ws://127.0.0.1:8080/ws', disabledFetch)).resolves.toEqual({
      enabled: false,
      vapidPublicKey: '',
    });

    const failingFetch = async () => {
      throw new Error('network down');
    };
    await expect(fetchPushConfig('ws://127.0.0.1:8080/ws', failingFetch)).resolves.toBeNull();
  });

  it('showTestNotification shows via the SW registration only when granted', async () => {
    const shown: Array<{ title: string; body?: string }> = [];
    const env = fakeEnv({ permission: 'granted' });
    const grantedEnv: PushEnvironment = {
      ...env,
      serviceWorkerReady: Promise.resolve({
        pushManager: env.manager,
        showNotification: async (title: string, options?: { body?: string }) => {
          shown.push({ title, body: options?.body });
        },
      }),
    };
    await expect(showTestNotification(grantedEnv)).resolves.toBe(true);
    expect(shown).toHaveLength(1);
    expect(shown[0]?.title).toBe('NullWire');

    await expect(showTestNotification(fakeEnv({ permission: 'default' }))).resolves.toBe(false);
  });
});
