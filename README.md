# NullWire

### Private messaging that costs zero dollars and stores zero bytes.

NullWire is an end-to-end encrypted messenger for a small circle of people you actually trust — ten friends, fifty friends, a hundred if you're popular. No accounts. No phone numbers. No app store. No company in the middle reading your chats "for ads" or "for safety," because legally and technically it can't: the server never keeps anything in the first place.

It runs on a Raspberry Pi, a spare laptop, or an Oracle Cloud Always Free VM. The relay is a single Go binary that idles at a few dozen megabytes of RAM and physically cannot leak your message history when it's seized, subpoenaed, or hacked — there's nothing on disk to steal.

## The rules

1. **The server forgets everything.** Messages, push subscriptions, prekeys, device lists — RAM only, with hard caps and TTLs. Reboot the relay and it's a clean slate. Clients re-register themselves on reconnect.
2. **The relay moves sealed envelopes.** It routes opaque ciphertext by device ID and knows *that* you messaged *someone, sometime*. It never sees content, filenames, reactions, or who you are.
3. **Push notifications say nothing.** A wake-up is the fixed payload `{"t":"wake"}`. Your phone shows "New encrypted message" and connects to fetch the queue. No sender, no preview, no metadata — that's deliberate, because push services are observatories.
4. **Closed network or nothing.** Every WebSocket connection passes an Ed25519 challenge-response against the admin's in-memory allowlist (or a single-use invite) before the relay accepts a single frame. Unauthenticated sockets die in 3 seconds.
5. **Zero dollars, forever.** No Firebase. No Apple developer fee. No SaaS cushions. iOS runs as a Home Screen PWA with free VAPID web push; calls use free STUN plus optional TURN (embedded, Metered.ca free tier, or Cloudflare Realtime); backups go to your own Drive app-data folder or a local `.vault` file. The whole relay can even run on Cloudflare Workers' free plan. If it costs money, it doesn't ship.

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

## Features

- **End-to-end encrypted everything** — X3DH + Double Ratchet 1-to-1 chats, client-fan-out groups, and multi-device self-sync. QR contact cards, 60-digit safety numbers, and verified-contact flags out of band.
- **Media that respects cheap phones** — photos are resized/re-encoded to WebP in a media worker before encryption; voice notes are Opus with waveform playback; small files ride the relay's encrypted mailbox lane while large files (>1.8 MB) go direct peer-to-peer over WebRTC DataChannels and never touch the relay.
- **Voice and video calls** — 1-to-1 E2EE WebRTC (SDP/ICE ratchet-encrypted) with low-end bitrate tiers, camera/mic controls, mid-call camera upgrade, free STUN plus optional TURN, human-readable failure reasons, encrypted call logs, and a call-event pill in the chat timeline.
- **Messaging polish** — date dividers, message grouping, reply-to-message quotes, read/delivered ticks, paste-image and drag-and-drop sending, and a keyboard that stays put after you hit Send.
- **Metadata-free wake-ups** — VAPID web push with the fixed `{"t":"wake"}` payload, plus a Push Status diagnostic and one-tap test notification in Settings.
- **Local-first vault** — everything decrypts and persists only on your devices (encrypted SQLite + OPFS media), surviving relay restarts, tab closes, and server changes.

## Architecture in 30 seconds

<svg viewBox="0 0 860 300" width="860" role="img" aria-label="NullWire architecture: phone, laptop, and desktop clients talk through a zero-storage relay that only routes opaque ciphertext; push services carry only a generic wake; calls and large files go direct peer-to-peer." font-family="Inter, system-ui, sans-serif">
  <defs>
    <marker id="arrM" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#8E95A2"></path>
    </marker>
    <marker id="arrE" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#22C55E"></path>
    </marker>
  </defs>
  <rect x="30" y="30" width="210" height="54" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="46" y="55" fill="#F4F5F7" font-size="14" font-weight="600">Phone PWA</text>
  <text x="46" y="73" fill="#8E95A2" font-size="11">Encrypted vault · keys on-device</text>
  <rect x="30" y="110" width="210" height="54" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="46" y="135" fill="#F4F5F7" font-size="14" font-weight="600">Laptop PWA</text>
  <text x="46" y="153" fill="#8E95A2" font-size="11">Encrypted vault · keys on-device</text>
  <rect x="30" y="190" width="210" height="54" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="46" y="215" fill="#F4F5F7" font-size="14" font-weight="600">Desktop (Tauri)</text>
  <text x="46" y="233" fill="#8E95A2" font-size="11">Encrypted vault · keys on-device</text>
  <line x1="258" y1="57" x2="312" y2="57" stroke="#8E95A2" stroke-width="1.5" marker-start="url(#arrM)" marker-end="url(#arrM)"></line>
  <line x1="258" y1="137" x2="312" y2="137" stroke="#8E95A2" stroke-width="1.5" marker-start="url(#arrM)" marker-end="url(#arrM)"></line>
  <line x1="258" y1="217" x2="312" y2="217" stroke="#8E95A2" stroke-width="1.5" marker-start="url(#arrM)" marker-end="url(#arrM)"></line>
  <text x="285" y="45" fill="#8E95A2" font-size="10" text-anchor="middle">ciphertext only</text>
  <path d="M256 70 V120" fill="none" stroke="#22C55E" stroke-width="1.5" stroke-dasharray="5 4" marker-start="url(#arrE)" marker-end="url(#arrE)"></path>
  <text x="285" y="98" fill="#22C55E" font-size="10" text-anchor="middle">direct P2P</text>
  <text x="285" y="110" fill="#22C55E" font-size="10" text-anchor="middle">calls + files</text>
  <rect x="330" y="90" width="240" height="120" rx="8" fill="#191C22" stroke="#242830"></rect>
  <text x="450" y="122" fill="#F4F5F7" font-size="14" font-weight="600" text-anchor="middle">Relay — zero storage</text>
  <text x="450" y="145" fill="#8E95A2" font-size="11" text-anchor="middle">Go binary (RAM-only)</text>
  <text x="450" y="163" fill="#8E95A2" font-size="11" text-anchor="middle">or Cloudflare Workers + DO</text>
  <text x="450" y="181" fill="#8E95A2" font-size="11" text-anchor="middle">routes opaque frames · no disk history</text>
  <rect x="630" y="30" width="200" height="64" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="646" y="55" fill="#F4F5F7" font-size="14" font-weight="600">Push service</text>
  <text x="646" y="73" fill="#8E95A2" font-size="11">wake only: {"t":"wake"}</text>
  <rect x="630" y="206" width="200" height="64" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="646" y="231" fill="#F4F5F7" font-size="14" font-weight="600">STUN / TURN</text>
  <text x="646" y="249" fill="#8E95A2" font-size="11">call paths · free tiers</text>
  <path d="M450 90 V62 H612" fill="none" stroke="#8E95A2" stroke-width="1.5" stroke-dasharray="5 4" marker-end="url(#arrM)"></path>
  <text x="545" y="52" fill="#8E95A2" font-size="10" text-anchor="middle">generic wake</text>
  <path d="M570 185 L612 238" fill="none" stroke="#8E95A2" stroke-width="1.5" stroke-dasharray="5 4" marker-end="url(#arrM)"></path>
</svg>

- **Relay** (`server/`) — one static Go binary. 46-byte binary frames (`docs/PROTOCOL.md`), token-bucket rate limits, a bounded RAM mailbox (5 MiB/device, 72 h TTL, wiped on ACK), VAPID push dispatch with 15-second debouncing, optional embedded Pion TURN. HTTP logs are discarded; the only log lines are coarse startup/shutdown notices. The same wire protocol also runs as **`relay-cf/`** — a Cloudflare Workers + Durable Objects edge relay (WebSocket hibernation, ephemeral SQLite tables for mailbox/prekeys/push state, Static Assets serving the PWA on the same origin) for free-plan hosting with no credit card.
- **Client** (`client/`) — Svelte 5 PWA (initial JS ~104 kB gzip). All cryptography, SQLite-WASM storage, and media compression run in Web Workers; the UI thread never touches a key. Chat histories render in 30-row cursor-paginated windows, so a four-year-old budget phone stays at 60 fps.
- **Multi-device** — a long-term User master key signs per-device certificates. Link a laptop by QR: the phone seals a transfer (certificate, contacts, groups, recent history) to the new device's ephemeral key. Messages fan out per verified device, and your laptop gets self-sync copies automatically.
- **Groups** — no server-side group state. The creator signs the member list; every message is client-side fan-out over per-device ratchets. Removing a member bumps the epoch and their devices simply stop receiving ciphertext.
- **Backup** — optional and encrypted before anything leaves the device: append-only per-device logs (`logs/<device_id>/…`), content-addressed media chunks, snapshot compaction. Destinations: Google Drive app-data (your own folder, invisible in Drive UI), a local `.vault` file (iCloud Drive, USB, Syncthing), or off. Key from a 24-word recovery phrase or an Argon2id passphrase. Your cloud provider holds sealed blobs and nothing else.

One message's journey:

<svg viewBox="0 0 860 150" width="860" role="img" aria-label="Message journey: compose, compress in the media worker, encrypt in the vault worker, transit the relay mailbox as opaque frames, decrypt on the peer device, and the acknowledgement wipes the queued copy." font-family="Inter, system-ui, sans-serif">
  <defs>
    <marker id="arrJ" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#8E95A2"></path>
    </marker>
  </defs>
  <rect x="8" y="42" width="156" height="66" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="86" y="68" fill="#F4F5F7" font-size="13" font-weight="600" text-anchor="middle">Compose</text>
  <text x="86" y="86" fill="#8E95A2" font-size="10" text-anchor="middle">type · photo · voice</text>
  <rect x="176" y="42" width="156" height="66" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="254" y="68" fill="#F4F5F7" font-size="13" font-weight="600" text-anchor="middle">Media worker</text>
  <text x="254" y="86" fill="#8E95A2" font-size="10" text-anchor="middle">WebP / Opus compress</text>
  <rect x="344" y="42" width="156" height="66" rx="8" fill="#191C22" stroke="#242830"></rect>
  <text x="422" y="68" fill="#F4F5F7" font-size="13" font-weight="600" text-anchor="middle">Vault worker</text>
  <text x="422" y="86" fill="#8E95A2" font-size="10" text-anchor="middle">Double Ratchet encrypt</text>
  <rect x="512" y="42" width="156" height="66" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="590" y="68" fill="#F4F5F7" font-size="13" font-weight="600" text-anchor="middle">Relay mailbox</text>
  <text x="590" y="86" fill="#8E95A2" font-size="10" text-anchor="middle">opaque frames · RAM / DO</text>
  <rect x="680" y="42" width="156" height="66" rx="8" fill="#191C22" stroke="#242830"></rect>
  <text x="758" y="68" fill="#F4F5F7" font-size="13" font-weight="600" text-anchor="middle">Peer device</text>
  <text x="758" y="86" fill="#8E95A2" font-size="10" text-anchor="middle">decrypt → render</text>
  <line x1="166" y1="75" x2="174" y2="75" stroke="#8E95A2" stroke-width="1.5" marker-end="url(#arrJ)"></line>
  <line x1="334" y1="75" x2="342" y2="75" stroke="#8E95A2" stroke-width="1.5" marker-end="url(#arrJ)"></line>
  <line x1="502" y1="75" x2="510" y2="75" stroke="#8E95A2" stroke-width="1.5" marker-end="url(#arrJ)"></line>
  <line x1="670" y1="75" x2="678" y2="75" stroke="#8E95A2" stroke-width="1.5" marker-end="url(#arrJ)"></line>
  <text x="430" y="132" fill="#8E95A2" font-size="11" text-anchor="middle">Plaintext exists only on devices — the relay sees routing ids + sealed bytes, and the ACK wipes the queued copy.</text>
</svg>

Multi-device fan-out (one UserID, many devices):

<svg viewBox="0 0 860 200" width="860" role="img" aria-label="Multi-device fan-out: each of your devices sends one ratchet-encrypted copy per verified device of the recipient, plus a self-sync copy to your other linked devices." font-family="Inter, system-ui, sans-serif">
  <defs>
    <marker id="arrF" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#8E95A2"></path>
    </marker>
    <marker id="arrFE" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#22C55E"></path>
    </marker>
  </defs>
  <text x="20" y="22" fill="#8E95A2" font-size="11">YOU — ONE USERID</text>
  <rect x="20" y="32" width="190" height="52" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="36" y="64" fill="#F4F5F7" font-size="14" font-weight="600">Phone</text>
  <rect x="20" y="104" width="190" height="52" rx="8" fill="#121418" stroke="#242830"></rect>
  <text x="36" y="136" fill="#F4F5F7" font-size="14" font-weight="600">Laptop</text>
  <rect x="350" y="67" width="160" height="62" rx="8" fill="#191C22" stroke="#242830"></rect>
  <text x="430" y="93" fill="#F4F5F7" font-size="14" font-weight="600" text-anchor="middle">Fan-out</text>
  <text x="430" y="111" fill="#8E95A2" font-size="10" text-anchor="middle">1 copy per device</text>
  <text x="645" y="22" fill="#8E95A2" font-size="11">FRIEND — ONE USERID</text>
  <rect x="645" y="32" width="195" height="52" rx="8" fill="#121418" stroke="#1E4635"></rect>
  <text x="661" y="64" fill="#F4F5F7" font-size="14" font-weight="600">Phone</text>
  <rect x="645" y="104" width="195" height="52" rx="8" fill="#121418" stroke="#1E4635"></rect>
  <text x="661" y="136" fill="#F4F5F7" font-size="14" font-weight="600">Laptop</text>
  <line x1="212" y1="58" x2="348" y2="82" stroke="#8E95A2" stroke-width="1.5" marker-end="url(#arrF)"></line>
  <line x1="212" y1="130" x2="348" y2="114" stroke="#22C55E" stroke-width="1.5" stroke-dasharray="5 4" marker-end="url(#arrFE)"></line>
  <text x="272" y="100" fill="#22C55E" font-size="10" text-anchor="middle">self-sync</text>
  <line x1="512" y1="82" x2="643" y2="58" stroke="#8E95A2" stroke-width="1.5" marker-end="url(#arrF)"></line>
  <line x1="512" y1="114" x2="643" y2="130" stroke="#8E95A2" stroke-width="1.5" marker-end="url(#arrF)"></line>
  <text x="430" y="182" fill="#8E95A2" font-size="11" text-anchor="middle">Each copy has its own ratchet session · revoked or removed devices stop receiving ciphertext</text>
</svg>

## Repository map

```
server/    Go relay — auth, hub, mailbox, push, TURN, binary protocol
relay-cf/  Cloudflare Workers edge relay — same wire protocol, Durable Objects + Static Assets
client/    Svelte 5 PWA — crypto engine, vault worker, transport, UI, service worker, backup/
desktop/   Tauri 2 wrapper (keychain commands, CSP, icons)
deploy/    Dockerfile, systemd unit, Caddyfile, cloudflared template
docs/      PROTOCOL.md (wire spec + golden vectors) · DEPLOY.md · DEPLOY_CLOUDFLARE.md (hosting)
protocol/  cross-language test vectors (Go ↔ TypeScript ↔ Workers must agree byte-for-byte)
```

## Status

v0.1.0 — all ten build milestones complete, plus the field-fix sprints they provoked: protocol + relay, E2EE crypto and encrypted storage, live transport/UI, media dual-lane transfers, calls + TURN, VAPID push (verified in real Chrome), multi-device linking + groups (verified in real Chrome across three origins), zero-knowledge backup, Tauri shell, the deployment pack, and a wire-identical Cloudflare Workers edge relay. The suite is 277 client tests, 85 relay-cf tests, golden-vector parity across Go/TypeScript/Workers, plus the full Go race-detector run; `PROGRESS.md` is the unvarnished build log, including the bugs.

---

NullWire has no growth team, no analytics, and no roadmap deck. If you run a relay, you're the server, your friends are the users, and nobody in between gets a cut. That's the point.
