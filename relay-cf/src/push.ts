/**
 * Pure WebCrypto VAPID push (RFC 8291 aes128gcm + RFC 8292 VAPID) via
 * @block65/webcrypto-web-push — works natively in Workers (no Node
 * `web-push`). The payload is ALWAYS the fixed generic {"t":"wake"}:
 * zero sender/chat metadata, debounced per device (15s), and dead
 * subscriptions (HTTP 404/410) are reported so the caller deletes them.
 */
import { buildPushPayload } from '@block65/webcrypto-web-push';

import type { RelayEnv } from './env';

/** The only bytes ever sent as a push payload. */
export const WAKE_PAYLOAD = { t: 'wake' } as const;
export const PUSH_COOLDOWN_MS = 15_000;

export interface PushSubscriptionRecord {
  deviceIdHex: string;
  endpoint: string;
  p256dh: string;
  auth: string;
  lastPushedAtMs: number;
}

export type WakeResult = 'sent' | 'debounced' | 'gone' | 'error' | 'unconfigured';

type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function hexToBase64Url(hex: string): string {
  const clean = hex.trim();
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytesToBase64Url(bytes);
}

/** Push is enabled only with a full VAPID keypair configured. */
export function pushEnabled(env: RelayEnv): boolean {
  return (
    env.NULLWIRE_VAPID_PUBLIC_KEY !== undefined && env.NULLWIRE_VAPID_PUBLIC_KEY.length > 0 &&
    env.NULLWIRE_VAPID_PRIVATE_KEY !== undefined && env.NULLWIRE_VAPID_PRIVATE_KEY.length > 0
  );
}

/** Public key for /api/push-config ("" when disabled — never secrets). */
export function pushPublicKey(env: RelayEnv): string {
  return pushEnabled(env) ? (env.NULLWIRE_VAPID_PUBLIC_KEY as string) : '';
}

/**
 * Send one generic wake to a subscription, honoring the per-device
 * debounce. The caller claims the debounce slot (updates last_pushed_at)
 * synchronously before awaiting this, then deletes the row on 'gone'.
 */
export async function sendWake(
  env: RelayEnv,
  sub: PushSubscriptionRecord,
  nowMs: number,
  fetchFn: FetchFn = (input, init) => fetch(input, init),
): Promise<WakeResult> {
  if (!pushEnabled(env)) return 'unconfigured';
  if (sub.lastPushedAtMs > 0 && nowMs - sub.lastPushedAtMs < PUSH_COOLDOWN_MS) return 'debounced';
  try {
    const payload = await buildPushPayload(
      { data: WAKE_PAYLOAD, options: { ttl: 86_400, topic: 'nullwire-wake', urgency: 'high' } },
      {
        endpoint: sub.endpoint,
        expirationTime: null,
        keys: { p256dh: hexToBase64Url(sub.p256dh), auth: hexToBase64Url(sub.auth) },
      },
      {
        subject: env.NULLWIRE_VAPID_SUBJECT ?? 'mailto:ops@nullwire.local',
        publicKey: env.NULLWIRE_VAPID_PUBLIC_KEY,
        privateKey: env.NULLWIRE_VAPID_PRIVATE_KEY,
      },
    );
    const response = await fetchFn(sub.endpoint, {
      method: payload.method,
      headers: payload.headers,
      body: payload.body as BodyInit,
    });
    if (response.status === 404 || response.status === 410) return 'gone';
    return response.ok ? 'sent' : 'error';
  } catch {
    return 'error';
  }
}

/**
 * Generate a fresh P-256 VAPID keypair (base64url, WebCrypto only) for
 * the `vapid-gen` script — raw 65-byte uncompressed public point and
 * raw 32-byte private scalar, matching `nullwire-relay vapid-gen`.
 */
export async function generateVapidKeys(): Promise<{ publicKey: string; privateKey: string }> {
  const pair = (await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const jwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
  if (typeof jwk.d !== 'string') throw new Error('vapid-gen: private key export missing');
  return { publicKey: bytesToBase64Url(publicRaw), privateKey: jwk.d };
}
