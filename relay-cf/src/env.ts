/**
 * Worker environment bindings + secrets (see docs/DEPLOY_CLOUDFLARE.md).
 * Secrets are set with `wrangler secret put <NAME>`; optional plain vars
 * can also live in wrangler.jsonc `vars`. Nothing secret-shaped is ever
 * logged or returned by an endpoint (only the PUBLIC VAPID key is public).
 */
export interface RelayEnv {
  RELAY: DurableObjectNamespace;
  ASSETS: Fetcher;
  /** Comma-separated OriginPatterns (e.g. "https://*.workers.dev"); unset = same-host only. */
  NULLWIRE_ALLOWED_ORIGINS?: string;
  /** Comma/space-separated 64-char hex Ed25519 public keys admitted at auth. */
  NULLWIRE_ALLOWLIST_KEYS?: string;
  /** HMAC secret for invite tokens (same value the Go relay / invite CLI use). */
  NULLWIRE_INVITE_SECRET?: string;
  NULLWIRE_VAPID_PUBLIC_KEY?: string;
  NULLWIRE_VAPID_PRIVATE_KEY?: string;
  NULLWIRE_VAPID_SUBJECT?: string;
  /** Metered.ca free TURN (no credit card): app subdomain + API key. */
  NULLWIRE_METERED_APP_NAME?: string;
  NULLWIRE_METERED_API_KEY?: string;
  /** Optional Cloudflare Realtime TURN: account/token id segment + API token. */
  NULLWIRE_CF_TURN_TOKEN_ID?: string;
  NULLWIRE_CF_TURN_API_TOKEN?: string;
}
