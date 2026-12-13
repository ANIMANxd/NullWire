# Deploying NullWire on Cloudflare Workers (Free Plan, Zero Credit Card)

The `relay-cf/` Worker is a drop-in edge relay: it speaks the **exact same NullWire v1 binary protocol** as the Go relay (`server/`) and the client (`client/`), serves `client/dist` via Workers Static Assets on the same origin, and runs a single global SQLite-backed Durable Object (`NullWireRelay`, location hint “apac”) with WebSocket hibernation for mailbox/prekeys/push coordination state. No card, no Google OAuth breakage (no COOP/COEP headers), no server disk — Durable Object SQLite holds only opaque ciphertext/public coordination rows, wiped on ACK.

## 5-step checklist

1. **Build the client** (the Worker serves it as Static Assets):

   ```powershell
   cd client; pnpm install; pnpm build
   ```

2. **Log in to Cloudflare** (free account, no card required):

   ```powershell
   cd relay-cf; pnpm install; npx wrangler login
   ```

3. **Set secrets** (`wrangler secret put <NAME>` for each — never commit these):

   ```powershell
   # Invite secret: mint tokens locally with `pnpm --filter relay-cf invite --ttl 24h`
   npx wrangler secret put NULLWIRE_INVITE_SECRET
   # Friendly email subject for VAPID (optional var, can go in wrangler.jsonc vars too)
   npx wrangler secret put NULLWIRE_VAPID_SUBJECT   # e.g. mailto:you@example.com
   # VAPID keypair (generate with `pnpm --filter relay-cf vapid-gen`)
   npx wrangler secret put NULLWIRE_VAPID_PUBLIC_KEY
   npx wrangler secret put NULLWIRE_VAPID_PRIVATE_KEY
   ```

   Recommended at the same time: `NULLWIRE_ALLOWLIST_KEYS` (comma-separated 64-char hex Ed25519 device keys admitted without invites — survives deploys unchanged).

4. **Deploy:**

   ```powershell
   npx wrangler deploy
   ```

   You'll get `https://nullwire-relay.<your-subdomain>.workers.dev`. Friends open that URL and only need a display name + invite token — the Onboarding relay field now defaults to the same origin (`wss://…/ws`). Verify with `curl https://<host>/healthz` → `{"ok":true}` and `/api/push-config`.

5. **Mint invites for friends** (from the repo root, secret must match step 3):

   ```powershell
   $env:NULLWIRE_INVITE_SECRET = '<same secret>'
   pnpm --filter relay-cf invite --ttl 24h
   ```

   Tokens are single-use, byte-identical to the Go CLI's (`nullwire-relay invite` works interchangeably).

## Optional: free TURN (no credit card)

Calls work over STUN alone on most networks. For restrictive NATs (college Wi-Fi, symmetric NAT), add a free TURN provider — both are tried, with graceful STUN-only fallback:

- **Metered.ca free TURN** (recommended, no card): create a free account, copy your app name + API key from the Metered dashboard:
  `npx wrangler secret put NULLWIRE_METERED_APP_NAME` and `npx wrangler secret put NULLWIRE_METERED_API_KEY`. Credentials are fetched from `https://<app>.metered.live/api/v1/turn/credentials` and cached 10 minutes; TCP/TLS 443 TURN is included for hostile Wi-Fi.
- **Cloudflare Realtime TURN** (optional): Workers & Pages → Realtime → TURN, then set `NULLWIRE_CF_TURN_TOKEN_ID` + `NULLWIRE_CF_TURN_API_TOKEN`.

Redeploy after changing secrets (`npx wrangler deploy`) — secrets apply to the next deploy/version.

## Notes

- **Limits (Free Plan):** SQLite-backed Durable Objects + hibernation keep idle phones at ~0 duration cost; the mailbox is capped (5 MiB / 200 msgs per device, 100 MiB global, 72h TTL) so storage stays tiny. Do not add `limits.cpu_ms` (not permitted on Free).
- **Custom domains** are optional: attach your domain in the dashboard/API and the same code serves it (origin policy defaults to same-host).
- **Go relay parity:** prekeys, offline mailbox flush, forwarded ACKs (`delivered` ticks), RTC signaling, RTC_CONFIG ICE, and metadata-free push wakes (`{"t":"wake"}`) behave identically; golden vectors in `protocol/vectors/frames.json` pass in `relay-cf/` too (`pnpm --filter relay-cf test`).
- **Updates:** rebuild the client, then `npx wrangler deploy` again — Static Assets upload the new `client/dist`; phones pick it up via the service worker after a reload or two.
