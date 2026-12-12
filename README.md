# NullWire

### Private messaging that costs zero dollars and stores zero bytes.

NullWire is an end-to-end encrypted messenger for a small circle of people you actually trust — ten friends, fifty friends, a hundred if you're popular. No accounts. No phone numbers. No app store. No company in the middle reading your chats "for ads" or "for safety," because legally and technically it can't: the server never keeps anything in the first place.

It runs on a Raspberry Pi, a spare laptop, or an Oracle Cloud Always Free VM. The relay is a single Go binary that idles at a few dozen megabytes of RAM and physically cannot leak your message history when it's seized, subpoenaed, or hacked — there's nothing on disk to steal.

## The rules

1. **The server forgets everything.** Messages, push subscriptions, prekeys, device lists — RAM only, with hard caps and TTLs. Reboot the relay and it's a clean slate. Clients re-register themselves on reconnect.
2. **The relay moves sealed envelopes.** It routes opaque ciphertext by device ID and knows *that* you messaged *someone, sometime*. It never sees content, filenames, reactions, or who you are.
3. **Push notifications say nothing.** A wake-up is the fixed payload `{"t":"wake"}`. Your phone shows "New encrypted message" and connects to fetch the queue. No sender, no preview, no metadata — that's deliberate, because push services are observatories.
4. **Closed network or nothing.** Every WebSocket connection passes an Ed25519 challenge-response against the admin's in-memory allowlist (or a single-use invite) before the relay accepts a single frame. Unauthenticated sockets die in 3 seconds.
5. **Zero dollars, forever.** No Firebase. No Apple developer fee. No SaaS cushions. iOS runs as a Home Screen PWA with free VAPID web push; calls use free STUN plus optional embedded TURN; backups go to your own Drive app-data folder or a local `.vault` file. If it costs money, it doesn't ship.

## What it doesn't do

NullWire is not an anonymity network and doesn't pretend to be one. The relay (and your ISP, and Cloudflare if you tunnel through it) can see connection timing, packet sizes, and device-to-device routing. If you need to hide *that* you talk to someone, you need Tor or a lawyer, not a chat app. What NullWire guarantees is the content: sealed with audited libsodium primitives (X3DH + Double Ratchet, XChaCha20-Poly1305 AEAD, Argon2id), keys generated and kept on your devices, conversations encrypted at rest in an OPFS-backed vault that never touches the main thread.

## Quickstart

```bash
# 1. Relay
cd server
go build -trimpath -ldflags="-s -w" -o nullwire-relay ./cmd/nullwire-relay
export NULLWIRE_INVITE_SECRET="$(openssl rand -hex 32)"
./nullwire-relay vapid-gen            # optional: free push keys, run once
./nullwire-relay invite --ttl 24h     # hand tokens to friends out-of-band
./nullwire-relay serve --addr 127.0.0.1:8080 --static-dir ../client/dist

# 2. Client (dev)
cd client
pnpm install
pnpm dev                              # http://localhost:5173

# 3. Or the whole thing in Docker (14 MB image)
docker build -f deploy/Dockerfile -t nullwire .
```

Production hosting — Oracle Always Free with embedded TURN, a home Pi behind a Cloudflare Tunnel, Caddy/systemd hardening, Google OAuth setup for Drive backup — is spelled out step by step in [docs/DEPLOY.md](docs/DEPLOY.md). The short version: put Caddy or a tunnel in front for TLS, keep the relay on loopback, and you're done.

## Architecture in 30 seconds

- **Relay** (`server/`) — one static Go binary. 46-byte binary frames (`docs/PROTOCOL.md`), token-bucket rate limits, a bounded RAM mailbox (5 MiB/device, 72 h TTL, wiped on ACK), VAPID push dispatch with 15-second debouncing, optional embedded Pion TURN. HTTP logs are discarded; the only log lines are coarse startup/shutdown notices.
- **Client** (`client/`) — Svelte 5 PWA (initial JS ~92 kB gzip). All cryptography, SQLite-WASM storage, and media compression run in Web Workers; the UI thread never touches a key. Chat histories render in 30-row cursor-paginated windows, so a four-year-old budget phone stays at 60 fps.
- **Multi-device** — a long-term User master key signs per-device certificates. Link a laptop by QR: the phone seals a transfer (certificate, contacts, groups, recent history) to the new device's ephemeral key. Messages fan out per verified device, and your laptop gets self-sync copies automatically.
- **Groups** — no server-side group state. The creator signs the member list; every message is client-side fan-out over per-device ratchets. Removing a member bumps the epoch and their devices simply stop receiving ciphertext.
- **Backup** — optional and encrypted before anything leaves the device: append-only per-device logs (`logs/<device_id>/…`), content-addressed media chunks, snapshot compaction. Destinations: Google Drive app-data (your own folder, invisible in Drive UI), a local `.vault` file (iCloud Drive, USB, Syncthing), or off. Key from a 24-word recovery phrase or an Argon2id passphrase. Your cloud provider holds sealed blobs and nothing else.

## Repository map

```
server/    Go relay — auth, hub, mailbox, push, TURN, binary protocol
client/    Svelte 5 PWA — crypto engine, vault worker, transport, UI, service worker, backup/
desktop/   Tauri 2 wrapper (keychain commands, CSP, icons)
deploy/    Dockerfile, systemd unit, Caddyfile, cloudflared template
docs/      PROTOCOL.md (wire spec + golden vectors) · DEPLOY.md (hosting)
protocol/  cross-language test vectors (Go ↔ TypeScript must agree byte-for-byte)
```

## Status

v0.1.0 — all ten build milestones complete: protocol + relay, E2EE crypto and encrypted storage, live transport/UI, media dual-lane transfers, calls + TURN, VAPID push (verified in real Chrome), multi-device linking + groups (verified in real Chrome across three origins), zero-knowledge backup, Tauri shell, and the deployment pack. The suite is 240 client tests plus the full Go race-detector run; `PROGRESS.md` is the unvarnished build log, including the bugs.

---

NullWire has no growth team, no analytics, and no roadmap deck. If you run a relay, you're the server, your friends are the users, and nobody in between gets a cut. That's the point.
