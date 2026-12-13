/**
 * HTTP entry for the NullWire Cloudflare edge relay.
 *
 *  - GET /healthz        → {"ok":true} (zero metadata, matching Go)
 *  - GET /api/push-config → {enabled, vapidPublicKey} (public key only)
 *  - GET /ws (upgrade)   → forwarded to the NullWireRelay Durable Object
 *                          singleton (location hint "apac" — India-close)
 *  - everything else     → Static Assets (client/dist SPA)
 *
 * Origin policy: NULLWIRE_ALLOWED_ORIGINS when configured, otherwise
 * same-host requests only (so *.workers.dev works out of the box).
 * Deliberately NO Cross-Origin-Opener-Policy: same-origin header —
 * COOP/COEP would break Google OAuth popups used by Drive backup sync
 * (AGENTS.md §1.5). Nothing about requests is logged.
 */
import type { RelayEnv } from './env';
import { pushEnabled, pushPublicKey } from './push';
import { NullWireRelay } from './relay';

export { NullWireRelay };

function originAllowed(request: Request, env: RelayEnv): boolean {
  const origin = request.headers.get('Origin');
  const configured = env.NULLWIRE_ALLOWED_ORIGINS?.trim() ?? '';
  if (configured.length === 0) {
    if (origin === null || origin.length === 0) return true;
    try {
      return new URL(origin).host === new URL(request.url).host;
    } catch {
      return false;
    }
  }
  if (origin === null || origin.length === 0) return false;
  let originHost = '';
  try {
    originHost = new URL(origin).host;
  } catch {
    return false;
  }
  return configured
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0)
    .some((pattern) => {
      const hostPattern = pattern.includes('://')
        ? (() => {
            try {
              return new URL(pattern).host;
            } catch {
              return pattern;
            }
          })()
        : pattern;
      if (origin === pattern || originHost === hostPattern) return true;
      if (hostPattern.startsWith('*.')) {
        const suffix = hostPattern.slice(1); // ".example.com"
        return originHost.length > suffix.length && originHost.endsWith(suffix);
      }
      return false;
    });
}

export default {
  async fetch(request: Request, env: RelayEnv): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/healthz') {
      if (request.method !== 'GET') {
        return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET' } });
      }
      return Response.json({ ok: true });
    }

    if (url.pathname === '/api/push-config') {
      if (request.method !== 'GET') {
        return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET' } });
      }
      return Response.json(
        { enabled: pushEnabled(env), vapidPublicKey: pushPublicKey(env) },
        { headers: { 'Cache-Control': 'no-store' } },
      );
    }

    if (url.pathname === '/ws') {
      const upgrade = request.headers.get('Upgrade')?.toLowerCase() ?? '';
      if (upgrade !== 'websocket') {
        return new Response('Expected WebSocket upgrade', { status: 426 });
      }
      if (!originAllowed(request, env)) {
        return new Response('Forbidden origin', { status: 403 });
      }
      let id: DurableObjectId;
      try {
        const withHint = env.RELAY.idFromName as (
          name: string,
          options?: { locationHint?: string },
        ) => DurableObjectId;
        id = withHint.call(env.RELAY, 'global', { locationHint: 'apac' });
      } catch {
        id = env.RELAY.idFromName('global');
      }
      const stub = env.RELAY.get(id);
      return stub.fetch(request);
    }

    if (env.ASSETS !== undefined) {
      return env.ASSETS.fetch(request);
    }
    return new Response('Not Found', { status: 404 });
  },
};
