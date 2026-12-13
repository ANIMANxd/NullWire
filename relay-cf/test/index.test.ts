import { describe, expect, it, vi } from 'vitest';

import type { RelayEnv } from '../src/env';
import worker from '../src/index';

function makeEnv(overrides: Partial<RelayEnv> = {}): RelayEnv {
  const fetchStub = vi.fn(async () => new Response('DO'));
  const env = {
    RELAY: {
      idFromName: vi.fn((name: string, opts?: { locationHint?: string }) => ({ name, opts })),
      get: vi.fn(() => ({ fetch: fetchStub })),
    },
    ASSETS: { fetch: vi.fn(async () => new Response('ASSET')) },
    ...overrides,
  } as unknown as RelayEnv;
  return env;
}

describe('worker entry', () => {
  it('GET /healthz returns exactly {"ok":true}', async () => {
    const env = makeEnv();
    const res = await worker.fetch(new Request('https://x.workers.dev/healthz'), env);
    expect(res.status).toBe(200);
    await expect(res.text()).resolves.toBe('{"ok":true}');
  });

  it('GET /api/push-config exposes only enabled + public key', async () => {
    const off = await worker.fetch(new Request('https://x.workers.dev/api/push-config'), makeEnv());
    await expect(off.json()).resolves.toEqual({ enabled: false, vapidPublicKey: '' });

    const on = await worker.fetch(
      new Request('https://x.workers.dev/api/push-config'),
      makeEnv({ NULLWIRE_VAPID_PUBLIC_KEY: 'Bpub', NULLWIRE_VAPID_PRIVATE_KEY: 'priv-secret' }),
    );
    const body = await on.text();
    expect(body).toBe('{"enabled":true,"vapidPublicKey":"Bpub"}');
    expect(body).not.toContain('priv-secret');
  });

  it('/ws without upgrade is 426; foreign origin is 403 by default', async () => {
    const env = makeEnv();
    const noUpgrade = await worker.fetch(new Request('https://x.workers.dev/ws'), env);
    expect(noUpgrade.status).toBe(426);

    const evil = await worker.fetch(
      new Request('https://x.workers.dev/ws', { headers: { Upgrade: 'websocket', Origin: 'https://evil.example.com' } }),
      env,
    );
    expect(evil.status).toBe(403);
  });

  it('/ws same-host origin forwards to the singleton DO (apac hint)', async () => {
    const env = makeEnv();
    const res = await worker.fetch(
      new Request('https://x.workers.dev/ws', { headers: { Upgrade: 'websocket', Origin: 'https://x.workers.dev' } }),
      env,
    );
    expect(res.status).toBe(200);
    await expect(res.text()).resolves.toBe('DO');
    const ns = env.RELAY as unknown as {
      idFromName: ReturnType<typeof vi.fn>;
    };
    expect(ns.idFromName).toHaveBeenCalledWith('global', { locationHint: 'apac' });
  });

  it('configured origin patterns allow matching subdomains only', async () => {
    const env = makeEnv({ NULLWIRE_ALLOWED_ORIGINS: 'https://*.workers.dev' });
    const ok = await worker.fetch(
      new Request('https://nullwire-relay.acme.workers.dev/ws', {
        headers: { Upgrade: 'websocket', Origin: 'https://nullwire-relay.acme.workers.dev' },
      }),
      env,
    );
    expect(ok.status).toBe(200);
    const bad = await worker.fetch(
      new Request('https://nullwire-relay.acme.workers.dev/ws', {
        headers: { Upgrade: 'websocket', Origin: 'https://workers.dev.evil.com' },
      }),
      env,
    );
    expect(bad.status).toBe(403);
  });

  it('other paths fall through to Static Assets', async () => {
    const env = makeEnv();
    const res = await worker.fetch(new Request('https://x.workers.dev/some/spa/route'), env);
    expect(res.status).toBe(200);
    await expect(res.text()).resolves.toBe('ASSET');
  });
});
