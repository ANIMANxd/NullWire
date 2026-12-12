/**
 * Web Push subscription helpers for metadata-free wake-ups (Prompt 08).
 *
 * The browser push subscription is the only thing that ever leaves the
 * device for push: the relay stores it in RAM, sends the fixed generic
 * `{"t":"wake"}` payload, and the service worker always shows the same
 * visible notification. Subscription endpoints/keys are handled here and
 * handed to the transport as a PUSH_REGISTER payload — they are never
 * logged.
 *
 * Permission discipline (iOS 16.4+ Home Screen PWAs): `Notification.
 * requestPermission()` is called ONLY inside {@link enablePushNotifications},
 * which must be invoked synchronously from a user click handler (the
 * Settings toggle). Detection/refresh paths never prompt.
 *
 * The relay is the source of truth for the VAPID public key (Bug 5):
 * clients fetch `GET /api/push-config` (`{enabled, vapidPublicKey}` —
 * public key only) from the configured relay and subscribe with that
 * key, re-registering on every WS AUTH_OK. The build-time
 * `VITE_VAPID_PUBLIC_KEY` remains only as a fallback for when the relay
 * config endpoint is unreachable (e.g. local dev); mint relay pairs
 * with `nullwire-relay vapid-gen`.
 */

import type { PushRegisterPayload } from '../protocol';

const rawVapidKey = import.meta.env.VITE_VAPID_PUBLIC_KEY as string | undefined;

/** Build-time VAPID public key ('' when the build was not configured). */
export const VAPID_PUBLIC_KEY: string = typeof rawVapidKey === 'string' ? rawVapidKey : '';

/** Exact iOS hint shown when running in a regular Safari tab. */
export const IOS_HOME_SCREEN_HINT =
  'On iPhone/iPad: tap Share -> Add to Home Screen first to enable free notifications';

/** UI-facing push state for the Settings toggle. */
export type PushUiState =
  | 'unsupported'
  | 'needs-home-screen'
  | 'unconfigured'
  | 'denied'
  | 'off'
  | 'on';

/** Minimal structural views of the browser push APIs (test-friendly). */
export interface PushSubscriptionLike {
  endpoint: string;
  options?: {
    keys?: { p256dh?: string | null; auth?: string | null } | null;
    applicationServerKey?: ArrayBuffer | null;
  } | null;
  toJSON?: () => { endpoint?: string; keys?: { p256dh?: string; auth?: string } | null };
  unsubscribe: () => Promise<boolean>;
}

export interface PushManagerLike {
  getSubscription: () => Promise<PushSubscriptionLike | null>;
  subscribe: (options: {
    userVisibleOnly: boolean;
    applicationServerKey: Uint8Array;
  }) => Promise<PushSubscriptionLike>;
}

export interface PushRegistrationLike {
  pushManager: PushManagerLike;
  showNotification?: (title: string, options?: { body?: string; tag?: string }) => Promise<void>;
}

/** Relay push configuration from GET /api/push-config (Bug 5). */
export interface PushConfig {
  enabled: boolean;
  vapidPublicKey: string;
}

/** HTTP(S) base URL of the relay for a ws(s)/bare serverUrl, or null. */
export function relayHttpBaseUrl(serverUrl: string): string | null {
  const trimmed = serverUrl.trim();
  if (trimmed.length === 0) return null;
  try {
    const url = new URL(trimmed.includes('://') ? trimmed : `ws://${trimmed}`);
    const protocol = url.protocol === 'wss:' ? 'https:' : url.protocol === 'ws:' ? 'http:' : url.protocol;
    if (protocol !== 'http:' && protocol !== 'https:') return null;
    return `${protocol}//${url.host}`;
  } catch {
    return null;
  }
}

type PushConfigFetch = (
  input: string,
  init?: { signal?: AbortSignal; headers?: Record<string, string> },
) => Promise<{ ok: boolean; json: () => Promise<unknown> }>;

/**
 * Fetch the relay's public push config (bounded). Returns null when the
 * relay is unreachable/unparseable (callers may fall back to the
 * build-time key); a reachable relay reporting disabled returns
 * `{enabled:false, vapidPublicKey:''}` so the UI can say exactly that.
 * The response carries only the PUBLIC key — nothing secret to leak.
 */
export async function fetchPushConfig(
  serverUrl: string,
  fetchFn?: PushConfigFetch,
  timeoutMs = 3_000,
): Promise<PushConfig | null> {
  const base = relayHttpBaseUrl(serverUrl);
  const doFetch = fetchFn ?? (globalThis.fetch?.bind(globalThis) as PushConfigFetch | undefined);
  if (base === null || doFetch === undefined) return null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    if (controller !== null && timeoutMs > 0) {
      timer = setTimeout(() => controller.abort(), timeoutMs);
    }
    const response = await doFetch(`${base}/api/push-config`, {
      headers: { Accept: 'application/json' },
      ...(controller !== null ? { signal: controller.signal } : {}),
    });
    if (!response.ok) return null;
    const body = (await response.json()) as { enabled?: unknown; vapidPublicKey?: unknown };
    const key = typeof body.vapidPublicKey === 'string' ? body.vapidPublicKey.trim() : '';
    if (body.enabled === true && key.length > 0 && key.length <= 200) {
      return { enabled: true, vapidPublicKey: key };
    }
    return { enabled: false, vapidPublicKey: '' };
  } catch {
    return null;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** Show a local test notification via the SW registration (Bug 5). */
export async function showTestNotification(
  env?: PushEnvironment,
): Promise<boolean> {
  const environment = env ?? browserPushEnvironment();
  if (!isSupported(environment)) return false;
  if ((environment.notification?.permission ?? 'default') !== 'granted') return false;
  try {
    const registration = await awaitRegistration(environment, 1_500);
    if (registration?.showNotification === undefined) return false;
    await registration.showNotification('NullWire', {
      body: 'Test notification — NullWire push is working',
      tag: 'nullwire-test',
    });
    return true;
  } catch {
    return false;
  }
}

export interface NotificationLike {
  permission: string;
  requestPermission: () => Promise<string>;
}

export interface PushEnvironment {
  serviceWorkerReady?: Promise<PushRegistrationLike>;
  notification?: NotificationLike;
  hasPushManager?: boolean;
  userAgent?: string;
  platform?: string;
  maxTouchPoints?: number;
  /** iOS `navigator.standalone` (installed Home Screen app). */
  standalone?: boolean;
  /** `matchMedia('(display-mode: standalone)')`. */
  displayStandalone?: boolean;
}

function browserPushEnvironment(): PushEnvironment {
  const nav = (globalThis as { navigator?: Navigator }).navigator;
  const serviceWorker = nav?.serviceWorker as ServiceWorkerContainer | undefined;
  const notification = (globalThis as unknown as { Notification?: NotificationLike })
    .Notification;
  let displayStandalone = false;
  try {
    displayStandalone =
      typeof globalThis.matchMedia === 'function' &&
      globalThis.matchMedia('(display-mode: standalone)').matches;
  } catch {
    displayStandalone = false;
  }
  const standalone =
    nav !== undefined &&
    (nav as Navigator & { standalone?: boolean }).standalone === true;
  return {
    serviceWorkerReady: serviceWorker?.ready as Promise<PushRegistrationLike> | undefined,
    notification,
    hasPushManager: typeof (globalThis as { PushManager?: unknown }).PushManager !== 'undefined',
    userAgent: nav?.userAgent ?? '',
    platform: nav?.platform ?? '',
    maxTouchPoints: nav?.maxTouchPoints ?? 0,
    standalone,
    displayStandalone,
  };
}

function isSupported(env: PushEnvironment): boolean {
  return (
    env.notification !== undefined &&
    env.serviceWorkerReady !== undefined &&
    env.hasPushManager !== false
  );
}

/** True on iPhone/iPad-class devices (incl. iPadOS desktop-mode UA). */
export function isIosDevice(env: PushEnvironment): boolean {
  if (/iPad|iPhone|iPod/i.test(env.userAgent ?? '')) return true;
  return (env.platform ?? '') === 'MacIntel' && (env.maxTouchPoints ?? 0) > 1;
}

/** True when running as an installed app (Home Screen PWA / display-mode). */
export function isStandaloneApp(env: PushEnvironment): boolean {
  return env.standalone === true || env.displayStandalone === true;
}

/**
 * iOS Safari can only grant Web Push to an installed Home Screen PWA;
 * in a regular tab the user must add it to the Home Screen first.
 */
export function needsHomeScreenForPush(env: PushEnvironment = browserPushEnvironment()): boolean {
  return isIosDevice(env) && !isStandaloneApp(env);
}

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** Decode a base64url string (padding optional) without length caps. */
export function urlBase64ToUint8Array(input: string): Uint8Array {
  const clean = input.trim().replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (clean.length % 4 === 1 || /[^A-Za-z0-9+/]/.test(clean)) {
    throw new Error('invalid base64url value');
  }
  const out: number[] = [];
  let acc = 0;
  let accBits = 0;
  for (const ch of clean) {
    const value = BASE64_ALPHABET.indexOf(ch);
    acc = (acc << 6) | value;
    accBits += 6;
    if (accBits >= 8) {
      accBits -= 8;
      out.push((acc >> accBits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

/**
 * Validate a browser subscription and convert it to the §4.10
 * PUSH_REGISTER payload shape. Throws only generic errors (never echoes
 * endpoint or key material).
 */
export function serializePushSubscription(sub: PushSubscriptionLike): PushRegisterPayload {
  let endpoint = sub.endpoint;
  let p256dhText: string | null | undefined;
  let authText: string | null | undefined;
  try {
    const json = sub.toJSON?.();
    if (json?.endpoint) endpoint = json.endpoint;
    p256dhText = json?.keys?.p256dh;
    authText = json?.keys?.auth;
  } catch {
    // Fall through to options.keys below.
  }
  if (p256dhText === undefined || p256dhText === null) p256dhText = sub.options?.keys?.p256dh;
  if (authText === undefined || authText === null) authText = sub.options?.keys?.auth;
  if (!endpoint || endpoint.length > 4096 || !p256dhText || !authText) {
    throw new Error('push subscription is missing its keys');
  }
  const p256dh = urlBase64ToUint8Array(p256dhText);
  const auth = urlBase64ToUint8Array(authText);
  if (p256dh.length !== 65 || (p256dh[0] ?? 0) !== 0x04) {
    throw new Error('invalid push subscription key');
  }
  if (auth.length !== 16) {
    throw new Error('invalid push subscription key');
  }
  return { endpoint, p256dh, auth };
}

/**
 * Await `serviceWorker.ready` with a bound. `ready` NEVER resolves when
 * no service worker is registered (e.g. `vite dev` with SW disabled), and
 * the transport awaits this on every AUTH_OK — an unbounded wait would
 * stall the whole post-auth flow, so timeouts degrade to "no SW".
 */
async function awaitRegistration(
  env: PushEnvironment,
  timeoutMs: number,
): Promise<PushRegistrationLike | null> {
  if (env.serviceWorkerReady === undefined) return null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), timeoutMs);
  });
  try {
    return await Promise.race([env.serviceWorkerReady.catch(() => null), timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/**
 * The currently-subscribed PUSH_REGISTER payload, without prompting.
 * Returns null when unsupported or not subscribed. This is what the
 * transport sends after every successful WS authentication.
 */
export async function currentPushSubscriptionPayload(
  envInput?: PushEnvironment,
  vapidPublicKey: string = VAPID_PUBLIC_KEY,
): Promise<PushRegisterPayload | null> {
  const env = envInput ?? browserPushEnvironment();
  if (!isSupported(env)) return null;
  try {
    const registration = await awaitRegistration(env, 1_500);
    if (registration === null) return null;
    const sub = await registration.pushManager.getSubscription();
    if (sub === null) return null;
    // A subscription minted under a previous VAPID key (operator rotated
    // keys) cannot be pushed to with the current key: report "none" so
    // the transport does not register a dead subscription and the
    // Settings toggle re-subscribes cleanly.
    if (vapidPublicKey.trim().length > 0) {
      let expected: Uint8Array | null = null;
      try {
        expected = urlBase64ToUint8Array(vapidPublicKey);
      } catch {
        expected = null;
      }
      if (expected !== null && !applicationServerKeyMatches(sub, expected)) return null;
    }
    return serializePushSubscription(sub);
  } catch {
    return null;
  }
}

/** Resolve the Settings toggle state. Never requests permission. */
export async function getPushUiState(
  envInput?: PushEnvironment,
  vapidPublicKey: string = VAPID_PUBLIC_KEY,
): Promise<PushUiState> {
  const env = envInput ?? browserPushEnvironment();
  if (!isSupported(env)) return 'unsupported';
  if (needsHomeScreenForPush(env)) return 'needs-home-screen';
  if (vapidPublicKey.trim().length === 0) return 'unconfigured';
  const permission = env.notification?.permission ?? 'default';
  if (permission === 'denied') return 'denied';
  if (permission === 'granted') {
    return (await currentPushSubscriptionPayload(env, vapidPublicKey)) !== null ? 'on' : 'off';
  }
  return 'off';
}

function applicationServerKeyMatches(sub: PushSubscriptionLike, expected: Uint8Array): boolean {
  const actual = sub.options?.applicationServerKey;
  if (!actual) return true; // not observable (e.g. iOS): assume current
  const bytes = new Uint8Array(actual);
  if (bytes.length !== expected.length) return false;
  return bytes.every((b, i) => b === (expected[i] ?? 0));
}

/**
 * Enable notifications: request permission, then subscribe.
 *
 * MUST be called synchronously from a user-gesture (click/tap) handler —
 * iOS 16.4+ refuses/ignores permission prompts otherwise. This is the
 * only call site of `Notification.requestPermission()` in the app.
 */
export async function enablePushNotifications(
  envInput?: PushEnvironment,
  vapidPublicKey: string = VAPID_PUBLIC_KEY,
): Promise<PushRegisterPayload> {
  const env = envInput ?? browserPushEnvironment();
  if (!isSupported(env) || env.notification === undefined || env.serviceWorkerReady === undefined) {
    throw new Error('Push notifications are not supported in this browser.');
  }
  if (needsHomeScreenForPush(env)) {
    throw new Error(IOS_HOME_SCREEN_HINT);
  }
  if (vapidPublicKey.trim().length === 0) {
    throw new Error('Notifications are not configured in this build (missing VAPID public key).');
  }
  const permission = await env.notification.requestPermission();
  if (permission !== 'granted') {
    throw new Error('Notification permission was not granted.');
  }
  const applicationServerKey = urlBase64ToUint8Array(vapidPublicKey);
  const registration = await awaitRegistration(env, 5_000);
  if (registration === null) {
    throw new Error('Push service worker is not ready yet — reload the app and try again.');
  }
  const existing = await registration.pushManager.getSubscription().catch(() => null);
  if (existing !== null && applicationServerKeyMatches(existing, applicationServerKey)) {
    return serializePushSubscription(existing);
  }
  if (existing !== null) {
    // Subscription is bound to a previous VAPID key (operator rotated
    // keys): drop it so subscribe() creates one for the current key.
    await existing.unsubscribe().catch(() => undefined);
  }
  const sub = await registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey,
  });
  return serializePushSubscription(sub);
}

/** Disable notifications by unsubscribing in the browser. */
export async function disablePushNotifications(
  env: PushEnvironment = browserPushEnvironment(),
): Promise<boolean> {
  if (!isSupported(env)) return false;
  try {
    const registration = await awaitRegistration(env, 1_500);
    if (registration === null) return false;
    const sub = await registration.pushManager.getSubscription();
    if (sub === null) return false;
    return await sub.unsubscribe();
  } catch {
    return false;
  }
}
