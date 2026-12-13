/**
 * ICE server resolution for RTC_CONFIG (authenticated devices only):
 * always free STUN, plus optional free TURN providers with graceful
 * STUN-only fallback — Metered.ca (no credit card) and/or Cloudflare
 * Realtime TURN. Provider credentials are cached in-isolate (Metered
 * 10 minutes per its API guidance; Cloudflare until shortly before the
 * 12h credential expiry, behind a monthly generation quota guard like
 * the Go provider). Nothing provider-shaped is logged.
 */
import type { RelayEnv } from './env';

export interface TurnServerEntry {
  url: string;
  username: string;
  credential: string;
}

export const STUN_SERVERS: TurnServerEntry[] = [
  { url: 'stun:stun.cloudflare.com:3478', username: '', credential: '' },
  { url: 'stun:stun.l.google.com:19302', username: '', credential: '' },
];

type FetchFn = (input: string, init?: RequestInit) => Promise<Response>;

interface CacheEntry {
  servers: TurnServerEntry[];
  expiresAtMs: number;
}

const meteredCache = new Map<string, CacheEntry>();
const cloudflareCache = new Map<string, CacheEntry>();
let cloudflareGenerations = 0;
let cloudflarePeriodKey = '';

function monthKey(nowMs: number): string {
  const d = new Date(nowMs);
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

function urlsFromRaw(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string');
  return [];
}

function pushEntry(out: TurnServerEntry[], url: string, username: string, credential: string): void {
  if (url.length === 0) return;
  out.push({ url, username, credential });
}

async function fetchMeteredServers(
  env: RelayEnv,
  fetchFn: FetchFn,
  nowMs: number,
): Promise<TurnServerEntry[]> {
  const app = env.NULLWIRE_METERED_APP_NAME;
  const apiKey = env.NULLWIRE_METERED_API_KEY;
  if (app === undefined || app.length === 0 || apiKey === undefined || apiKey.length === 0) return [];
  const cacheKey = `${app}:${apiKey}`;
  const cached = meteredCache.get(cacheKey);
  if (cached !== undefined && nowMs < cached.expiresAtMs) return cached.servers;
  const response = await fetchFn(
    `https://${app}.metered.live/api/v1/turn/credentials?apiKey=${encodeURIComponent(apiKey)}`,
  );
  if (!response.ok) throw new Error('turn: metered status');
  const body = (await response.json()) as Array<{ urls?: unknown; username?: unknown; credential?: unknown }>;
  if (!Array.isArray(body)) throw new Error('turn: metered decode');
  const servers: TurnServerEntry[] = [];
  for (const entry of body) {
    const username = typeof entry.username === 'string' ? entry.username : '';
    const credential = typeof entry.credential === 'string' ? entry.credential : '';
    for (const url of urlsFromRaw(entry.urls)) pushEntry(servers, url, username, credential);
  }
  if (servers.length === 0) throw new Error('turn: metered returned no servers');
  meteredCache.set(cacheKey, { servers, expiresAtMs: nowMs + 10 * 60 * 1000 });
  return servers;
}

async function fetchCloudflareServers(
  env: RelayEnv,
  fetchFn: FetchFn,
  nowMs: number,
): Promise<TurnServerEntry[]> {
  const tokenId = env.NULLWIRE_CF_TURN_TOKEN_ID;
  const apiToken = env.NULLWIRE_CF_TURN_API_TOKEN;
  if (tokenId === undefined || tokenId.length === 0 || apiToken === undefined || apiToken.length === 0) return [];
  const cacheKey = tokenId;
  const cached = cloudflareCache.get(cacheKey);
  if (cached !== undefined && nowMs < cached.expiresAtMs - 5 * 60 * 1000) return cached.servers;
  const period = monthKey(nowMs);
  if (period !== cloudflarePeriodKey) {
    cloudflarePeriodKey = period;
    cloudflareGenerations = 0;
  }
  if (cloudflareGenerations >= 100_000) return [];
  cloudflareGenerations += 1;
  const response = await fetchFn(
    `https://api.cloudflare.com/client/v4/accounts/${tokenId}/realtime/turn/credentials/generate-remote`,
    {
      method: 'POST',
      headers: { Authorization: `Bearer ${apiToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttl: 43200 }),
    },
  );
  if (!response.ok) throw new Error('turn: cloudflare status');
  const body = (await response.json()) as {
    success?: unknown;
    result?: { iceServers?: Array<{ urls?: unknown; username?: unknown; credential?: unknown }> };
  };
  if (body.success !== true) throw new Error('turn: cloudflare rejected');
  const servers: TurnServerEntry[] = [];
  for (const entry of body.result?.iceServers ?? []) {
    const username = typeof entry.username === 'string' ? entry.username : '';
    const credential = typeof entry.credential === 'string' ? entry.credential : '';
    for (const url of urlsFromRaw(entry.urls)) pushEntry(servers, url, username, credential);
  }
  if (servers.length === 0) throw new Error('turn: cloudflare returned no servers');
  cloudflareCache.set(cacheKey, { servers, expiresAtMs: nowMs + 43200 * 1000 });
  return servers;
}

/**
 * Resolve the full ICE server list: STUN always, TURN providers when
 * configured and reachable, STUN-only on any provider failure. Capped
 * at the protocol maximum (32 entries).
 */
export async function fetchIceServers(
  env: RelayEnv,
  options: { fetchFn?: FetchFn; nowMs?: number } = {},
): Promise<TurnServerEntry[]> {
  const fetchFn: FetchFn = options.fetchFn ?? ((input, init) => fetch(input, init));
  const nowMs = options.nowMs ?? Date.now();
  const extra: TurnServerEntry[] = [];
  try {
    extra.push(...(await fetchMeteredServers(env, fetchFn, nowMs)));
  } catch {
    // provider failure: fall through to the remaining legs / STUN-only
  }
  try {
    extra.push(...(await fetchCloudflareServers(env, fetchFn, nowMs)));
  } catch {
    // provider failure: fall through to STUN-only
  }
  const seen = new Set<string>();
  const out: TurnServerEntry[] = [];
  for (const entry of [...STUN_SERVERS, ...extra]) {
    const key = `${entry.url}|${entry.username}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(entry);
    if (out.length >= 32) break;
  }
  return out;
}

/** Test hook: forget cached provider credentials. */
export function resetTurnCacheForTests(): void {
  meteredCache.clear();
  cloudflareCache.clear();
  cloudflareGenerations = 0;
  cloudflarePeriodKey = '';
}
