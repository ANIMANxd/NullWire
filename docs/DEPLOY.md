# DEPLOY.md — NullWire $0 deployment guide

NullWire is designed to cost **$0**: the relay is a single static Go
binary that stores *nothing* on disk (missions, subscriptions, keys and
mailbox all live in RAM; a restart is a clean slate), clients are a
static PWA, push is standard VAPID Web Push (no Firebase), and calls
use free public STUN with optional embedded/Cloudflare TURN.

Pick **one** hosting path:

| Path | Best for | TLS | Public IP / ports |
| :--- | :--- | :--- | :--- |
| (a) Oracle Cloud Always Free VM | always-on, embedded TURN | Caddy (below) | yes / 443 (+3478 UDP for TURN) |
| (b) Home Pi / old laptop + Cloudflare Tunnel | no public IP, zero port-forwarding | Cloudflare edge | none (outbound only) |
| Docker (either host) | one-command image | Caddy/Tunnel in front | per above |

---

## 0. One-time setup (all paths)

```sh
# 1. Invite secret + first admin invite
export NULLWIRE_INVITE_SECRET="$(openssl rand -hex 32)"
./nullwire-relay invite --ttl 720h        # hand the token to each friend out-of-band

# 2. VAPID keypair for free push wake-ups (once; store in your env file)
./nullwire-relay vapid-gen
#   NULLWIRE_VAPID_PUBLIC_KEY=…    → relay env AND client build (VITE_VAPID_PUBLIC_KEY)
#   NULLWIRE_VAPID_PRIVATE_KEY=…   → relay env only (never commit, never rebuild client with it)
#   NULLWIRE_VAPID_SUBJECT=mailto:you@example.com

# 3. Allowlist (optional but recommended): hex Ed25519 keys of admitted devices
#    NULLWIRE_ALLOWLIST_KEYS=69f0…,ab12…   (comma/space separated)
```

Relay env (systemd: `/opt/nullwire/relay.env`, mode 600):

```ini
NULLWIRE_INVITE_SECRET=…
NULLWIRE_VAPID_PUBLIC_KEY=…
NULLWIRE_VAPID_PRIVATE_KEY=…
NULLWIRE_VAPID_SUBJECT=mailto:you@example.com
NULLWIRE_ADDR=127.0.0.1:8080
NULLWIRE_STATIC_DIR=/opt/nullwire/web
# Tunnel behind a proxy that shares one source IP? Relax the handshake burst:
# NULLWIRE_HANDSHAKE_BURST=60
# Public hostname differs from bind host (tunnel)? Allow its origin:
# NULLWIRE_ALLOWED_ORIGINS=chat.example.com
```

Build the client with the matching public key (and your Google client ID, §c):

```sh
cd client
VITE_VAPID_PUBLIC_KEY=$NULLWIRE_VAPID_PUBLIC_KEY \
VITE_GOOGLE_DRIVE_CLIENT_ID=… \
pnpm install --frozen-lockfile && pnpm build
```

Friends open `https://chat.example.com`, tap **Share → Add to Home
Screen** on iPhone/iPad (required for iOS 16.4+ web push), create their
identity, and paste the invite token. Android/desktop browsers install
from the normal install prompt.

---

## (a) Oracle Cloud Always Free (ARM or AMD VM) + embedded TURN

1. Create an Always Free instance (VM.Standard.A1.Flex ARM is plenty;
   1 GB RAM is enough for 100+ peers — the relay idles at tens of MB).
   Open ingress rules: TCP 443 (Caddy), optionally UDP 3478 (TURN).
2. Install the binary + web root and the hardened unit:

   ```sh
   sudo install -m 0755 nullwire-relay /usr/local/bin/nullwire-relay
   sudo mkdir -p /opt/nullwire/web && sudo cp -r client/dist/* /opt/nullwire/web/
   sudo cp deploy/nullwire-relay.service /etc/systemd/system/
   sudo $EDITOR /opt/nullwire/relay.env   # env block above, chmod 600
   ```

3. Embedded TURN (helps symmetric-NAT calls; needs a secret — falls
   back to the invite secret if `NULLWIRE_TURN_SECRET` is unset). Edit
   `ExecStart` in the unit to add:

   ```ini
   ExecStart=/usr/local/bin/nullwire-relay serve --addr 127.0.0.1:8080 --static-dir /opt/nullwire/web --enable-turn --turn-advertise YOUR_PUBLIC_IP:3478
   ```

   `--turn-advertise` must be the host:port clients can reach (the VM's
   public IP or DNS name). No `--enable-turn` = free public STUN only.
4. TLS: install Caddy with `deploy/Caddyfile` (edit the hostname),
   point DNS at the VM, `systemctl reload caddy`. Caddy obtains
   Let's Encrypt certificates automatically and proxies WSS.
5. `sudo systemctl enable --now nullwire-relay`, check
   `curl https://chat.example.com/healthz` → `{"ok":true}`.

The unit enforces zero disk writes at OS level (`ProtectSystem=strict`,
`ReadOnlyPaths=/`, `PrivateTmp=true`, `MemoryMax=512M`) on top of the
relay's in-memory-only design — a reboot is a clean slate, and clients
re-register prekeys/push subscriptions automatically on reconnect.

## (b) Home Raspberry Pi / old laptop + Cloudflare Tunnel + Cloudflare TURN

1. Run the relay exactly as in (a) steps 1–2 (arm64 binary fine),
   bound to `127.0.0.1:8080`. No inbound ports anywhere.
2. Cloudflare: create a tunnel (`cloudflared tunnel create nullwire`),
   add a proxied DNS record `chat.example.com` → `<id>.cfargotunnel.com`,
   install `deploy/cloudflared-config.yml` (fill in UUID + credentials
   path + hostname), install the service. Because the public hostname
   differs from the bind host, set `NULLWIRE_ALLOWED_ORIGINS=chat.example.com`
   in the relay env (and raise `NULLWIRE_HANDSHAKE_BURST` if many
   friends share the tunnel's source IP).
3. Cloudflare free TURN (1 TB/mo) instead of the embedded server —
   set in the relay env (no `--enable-turn` needed; both can combine):

   ```ini
   NULLWIRE_CF_TURN_TOKEN_ID=…
   NULLWIRE_CF_TURN_API_TOKEN=…
   # optional hard monthly cap (default 100000 generations):
   # NULLWIRE_CF_TURN_MONTHLY_LIMIT=50000
   ```

   When the quota is exhausted the relay degrades to STUN-only instead
   of failing calls. Verify with `curl https://chat.example.com/healthz`.

## Docker (either host)

```sh
docker build -f deploy/Dockerfile \
  --build-arg VITE_VAPID_PUBLIC_KEY=$NULLWIRE_VAPID_PUBLIC_KEY \
  --build-arg VITE_GOOGLE_DRIVE_CLIENT_ID=… \
  -t nullwire .
docker run -d --name nullwire --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -e NULLWIRE_INVITE_SECRET=… \
  -e NULLWIRE_VAPID_PUBLIC_KEY=… -e NULLWIRE_VAPID_PRIVATE_KEY=… \
  -e NULLWIRE_VAPID_SUBJECT=mailto:you@example.com \
  nullwire:test
```

Multi-stage build: Node builds the PWA, Go builds a static binary,
final image is distroless-static (CA certificates included for push /
Cloudflare APIs) with the web root at `/web`. Put Caddy or a tunnel in
front for TLS exactly as above. The container writes nothing to disk;
`--read-only` + `--tmpfs /tmp` hardening works too.

## (c) Google Cloud OAuth setup (Drive backup, `drive.appdata` only)

The Drive backup adapter uses **only** the non-sensitive
`https://www.googleapis.com/auth/drive.appdata` scope (hidden app folder;
NullWire can never see your other Drive files). One-time Google setup:

1. Google Cloud Console → create/select a project → **APIs & Services →
   Library → enable “Google Drive API”**.
2. **OAuth consent screen**: configure the app (name NullWire, support
   email). Add scope `https://www.googleapis.com/auth/drive.appdata`
   only. **Publish the app to “Production”** — in *Testing* mode Google
   expires refresh tokens after 7 days, which silently breaks backups
   a week later; Production avoids that (unverified-app warning is
   expected for a friends-only app).
3. **Credentials → OAuth client ID (Web application)**:
   - Authorized JavaScript origins: `https://chat.example.com`
     (and `http://localhost:5173` for dev).
   - Authorized redirect URIs: `https://chat.example.com/` (the PKCE
     flow redirects back to the app root with `?code&state`), plus
     `http://localhost:5173/` for dev.
   - Desktop/Tauri: also create a **Desktop app** client for the
     loopback flow (`http://127.0.0.1:<port>` redirect) — the web
     redirect URI above is not accepted by Google for `tauri://`
     schemes. The current desktop build uses the browser PKCE flow;
     loopback capture is a documented follow-up (see `desktop/README.md`).
4. Put the **Web** client ID in the client build only:
   `VITE_GOOGLE_DRIVE_CLIENT_ID=…apps.googleusercontent.com` (rebuild +
   redeploy the PWA). Never put a client *secret* in the client — the
   PKCE flow has none.
5. In the app: Settings → Optional Encrypted Backup → **Google Drive
   (App Data)** → Connect → sign in with the Google account whose Drive
   should hold the (fully client-encrypted) backup. Sync uses Drive's
   hidden app-data folder; deleting the app revokes access cleanly.

## Operating notes

- **Restart = clean slate.** Invite admissions, redeemed tokens, push
  subscriptions, prekey bundles and the offline mailbox are RAM-only.
  Clients re-upload prekeys and re-register push on every reconnect;
  anyone whose key was admitted by invite needs a fresh token only if
  the relay restarts *and* their key is not in `NULLWIRE_ALLOWLIST_KEYS`.
- **Health check:** `GET /healthz` returns exactly `{"ok":true}` —
  no version, counts, or metadata.
- **Logs:** the relay and Caddy config both discard access logs and
  never log IPs, keys, device IDs or payloads. If something breaks,
  check `journalctl -u nullwire-relay` for coarse startup/shutdown lines.
- **Updating:** rebuild the client + binary, restart the unit. Clients
  pick up the new PWA build via the service worker (`autoUpdate`);
  sessions re-establish on reconnect.
