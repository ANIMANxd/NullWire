import { describe, expect, it, vi } from 'vitest';

import { bytesToHex } from '../src/auth';
import type { RelayEnv } from '../src/env';
import {
  WAKE_PAYLOAD,
  generateVapidKeys,
  pushEnabled,
  pushPublicKey,
  sendWake,
  type PushSubscriptionRecord,
} from '../src/push';

async function fakeSubscription(): Promise<PushSubscriptionRecord> {
  const ecdh = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const p256dh = new Uint8Array(await crypto.subtle.exportKey('raw', ecdh.publicKey));
  return {
    deviceIdHex: 'ab'.repeat(16),
    endpoint: 'https://push.example.test/sub/push-test',
    p256dh: bytesToHex(p256dh),
    auth: bytesToHex(new Uint8Array(16).fill(7)),
    lastPushedAtMs: 0,
  };
}

describe('VAPID push (pure WebCrypto)', () => {
  it('payload is strictly the generic wake bytes', () => {
    expect(JSON.stringify(WAKE_PAYLOAD)).toBe('{"t":"wake"}');
  });

  it('generateVapidKeys mints a usable P-256 pair (65B pub / 32B priv, base64url)', async () => {
    const keys = await generateVapidKeys();
    const decode = (s: string): Uint8Array => {
      const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
      const bin = atob(b64);
      return Uint8Array.from(bin, (c) => c.charCodeAt(0));
    };
    const pub = decode(keys.publicKey);
    const priv = decode(keys.privateKey);
    expect(pub.length).toBe(65);
    expect(pub[0]).toBe(0x04);
    expect(priv.length).toBe(32);
    // The pair actually works: import the private JWK (x/y from the raw
    // public point) and verify a signature with the public key.
    const b64url = (bytes: Uint8Array): string => {
      let bin = '';
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    };
    const jwk: JsonWebKey = {
      kty: 'EC',
      crv: 'P-256',
      d: keys.privateKey,
      x: b64url(pub.slice(1, 33)),
      y: b64url(pub.slice(33, 65)),
    };
    const privKey = await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const pubKey = await crypto.subtle.importKey('raw', pub as BufferSource, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    const sig = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privKey,
      new TextEncoder().encode('vapid-check') as BufferSource,
    );
    await expect(
      crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        pubKey,
        sig,
        new TextEncoder().encode('vapid-check') as BufferSource,
      ),
    ).resolves.toBe(true);
  });

  it('pushEnabled/pushPublicKey reflect configuration without leaking secrets', async () => {
    const keys = await generateVapidKeys();
    const env = {
      NULLWIRE_VAPID_PUBLIC_KEY: keys.publicKey,
      NULLWIRE_VAPID_PRIVATE_KEY: keys.privateKey,
    } as RelayEnv;
    expect(pushEnabled(env)).toBe(true);
    expect(pushPublicKey(env)).toBe(keys.publicKey);
    expect(pushEnabled({} as RelayEnv)).toBe(false);
    expect(pushPublicKey({} as RelayEnv)).toBe('');
    expect(pushEnabled({ NULLWIRE_VAPID_PUBLIC_KEY: keys.publicKey } as RelayEnv)).toBe(false);
  });

  it('sendWake posts VAPID-authorized encrypted payload, debounces, and reports 410 as gone', async () => {
    const keys = await generateVapidKeys();
    const env = {
      NULLWIRE_VAPID_PUBLIC_KEY: keys.publicKey,
      NULLWIRE_VAPID_PRIVATE_KEY: keys.privateKey,
      NULLWIRE_VAPID_SUBJECT: 'mailto:ops@nullwire.local',
    } as RelayEnv;
    const sub = await fakeSubscription();
    const captured: Array<{ url: string; method?: string; authorization: string; cryptoKey: string }> = [];
    const okFetch = vi.fn(async (input: string, init?: RequestInit) => {
      captured.push({
        url: String(input),
        method: init?.method,
        authorization: String(new Headers(init?.headers).get('authorization') ?? ''),
        cryptoKey: String(new Headers(init?.headers).get('crypto-key') ?? ''),
      });
      return new Response(null, { status: 201 });
    });

    await expect(sendWake(env, sub, 1_000_000, okFetch)).resolves.toBe('sent');
    expect(captured).toHaveLength(1);
    expect(captured[0]?.url).toBe(sub.endpoint);
    expect(captured[0]?.method?.toLowerCase()).toBe('post');
    expect(captured[0]?.authorization).toContain('WebPush ');
    expect(captured[0]?.cryptoKey).toContain(keys.publicKey);

    // Debounced inside the 15s window: no second POST.
    await expect(sendWake(env, { ...sub, lastPushedAtMs: 1_000_000 }, 1_005_000, okFetch)).resolves.toBe('debounced');
    expect(okFetch).toHaveBeenCalledTimes(1);

    // 410 -> gone (caller deletes the subscription row).
    const goneFetch = vi.fn(async () => new Response(null, { status: 410 }));
    await expect(sendWake(env, { ...sub, lastPushedAtMs: 0 }, 2_000_000, goneFetch)).resolves.toBe('gone');
    const notFoundFetch = vi.fn(async () => new Response(null, { status: 404 }));
    await expect(sendWake(env, { ...sub, lastPushedAtMs: 0 }, 3_000_000, notFoundFetch)).resolves.toBe('gone');
  });

  it('sendWake without VAPID config is unconfigured and never fetches', async () => {
    const fetchFn = vi.fn(async () => new Response(null, { status: 201 }));
    await expect(sendWake({} as RelayEnv, await fakeSubscription(), 1_000_000, fetchFn)).resolves.toBe('unconfigured');
    expect(fetchFn).not.toHaveBeenCalled();
  });
});
