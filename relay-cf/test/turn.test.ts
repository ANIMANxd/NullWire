import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { RelayEnv } from '../src/env';
import { STUN_SERVERS, fetchIceServers, resetTurnCacheForTests } from '../src/turn';

beforeEach(() => {
  resetTurnCacheForTests();
});

describe('ICE servers', () => {
  it('STUN-only by default (no providers configured)', async () => {
    const fetchFn = vi.fn(async () => new Response('{}', { status: 200 }));
    const servers = await fetchIceServers({} as RelayEnv, { fetchFn });
    expect(servers.map((s) => s.url)).toEqual(STUN_SERVERS.map((s) => s.url));
    expect(fetchFn).not.toHaveBeenCalled();
  });

  it('Metered.ca credentials are fetched once and cached for 10 minutes', async () => {
    const fetchFn = vi.fn(async (url: string) => {
      expect(url).toContain('metered.live/api/v1/turn/credentials?apiKey=secret-key');
      return Response.json([
        { urls: ['stun:stun.metered.example'], username: '', credential: '' },
        { urls: 'turn:turn.metered.example:443?transport=tcp', username: 'metered-user', credential: 'metered-cred' },
      ]);
    });
    const env = { NULLWIRE_METERED_APP_NAME: 'myapp', NULLWIRE_METERED_API_KEY: 'secret-key' } as RelayEnv;
    const first = await fetchIceServers(env, { fetchFn, nowMs: 1_000_000 });
    expect(first.some((s) => s.url.includes('turn.metered.example'))).toBe(true);
    const second = await fetchIceServers(env, { fetchFn, nowMs: 1_000_000 + 9 * 60 * 1000 });
    expect(second).toEqual(first);
    expect(fetchFn).toHaveBeenCalledTimes(1);
    // After the cache window it refetches.
    await fetchIceServers(env, { fetchFn, nowMs: 1_000_000 + 11 * 60 * 1000 });
    expect(fetchFn).toHaveBeenCalledTimes(2);
  });

  it('provider failure falls back to STUN-only', async () => {
    const fetchFn = vi.fn(async () => {
      throw new Error('network down');
    });
    const env = { NULLWIRE_METERED_APP_NAME: 'myapp', NULLWIRE_METERED_API_KEY: 'k' } as RelayEnv;
    const servers = await fetchIceServers(env, { fetchFn });
    expect(servers.map((s) => s.url)).toEqual(STUN_SERVERS.map((s) => s.url));
  });

  it('Cloudflare Realtime TURN credentials are parsed and cached', async () => {
    const fetchFn = vi.fn(async (url: string, init?: RequestInit) => {
      expect(url).toContain('api.cloudflare.com/client/v4/accounts/acc123/realtime/turn/credentials/generate-remote');
      expect(new Headers(init?.headers).get('authorization')).toBe('Bearer cf-token');
      return Response.json({
        success: true,
        result: {
          iceServers: [
            { urls: ['stun:stun.cloudflare.com:3478'], username: '', credential: '' },
            { urls: 'turns:turn.cloudflare.example:443', username: 'cf-user', credential: 'cf-cred' },
          ],
        },
      });
    });
    const env = { NULLWIRE_CF_TURN_TOKEN_ID: 'acc123', NULLWIRE_CF_TURN_API_TOKEN: 'cf-token' } as RelayEnv;
    const servers = await fetchIceServers(env, { fetchFn, nowMs: 5_000_000 });
    expect(servers.some((s) => s.url.startsWith('turns:') && s.username === 'cf-user')).toBe(true);
    await fetchIceServers(env, { fetchFn, nowMs: 5_000_000 + 60_000 });
    expect(fetchFn).toHaveBeenCalledTimes(1);
  });
});
