# NullWire

NullWire is an end-to-end encrypted messenger for small, invite-only groups. Install it as a web app or use it in your browser. You can add friends without sharing a phone number or email address.

Your devices keep encrypted chat history. You can host the Go relay on a Raspberry Pi, a spare laptop or a VM, or deploy the Cloudflare Workers relay alongside the web app.

## Add a friend

Open **Add Friend** and choose how to exchange contact details.

- **In person**, show **My QR Card**. Your friend opens **Scan Friend** and selects **Scan with camera** in NullWire. Tap the QR code to enlarge it. The compact format needs an updated scanner. Updated apps can still scan older cards.
- **Remotely**, use **Copy link** or **Share link**. Opening the HTTPS link adds the contact and opens the chat after setup. If the link opens in a browser instead of your installed app, paste it into **Scan Friend** in the app and select **Add contact**.

A friend link carries public contact details. Anyone with the link can read them. Share it privately. Joining a restricted relay still requires admission from its operator.

## Start chatting

Wait for **Connected. You can chat now.** before sending. Opening a chat takes you to the newest messages. You can switch conversations without losing your draft.

If a member cannot see an existing group, have the creator open it while connected. NullWire retries invitations for members originally added by device ID. If the group is still missing, the creator can open group details and select **Resend invitations**. This keeps the same group and does not resend earlier messages.

## The rules

1. **Relay storage depends on the deployment.** The Go relay keeps its delivery queue in RAM. Restarting it clears undelivered messages. The Cloudflare relay uses Durable Object SQLite for queued ciphertext, delivery tracking, admission records, public prekeys and push subscriptions.
2. **The relay moves sealed envelopes.** It routes opaque ciphertext by device ID and knows *that* you messaged *someone, sometime*. It never sees content, filenames, reactions, or who you are.
3. **Push notifications say nothing.** A wake-up is the fixed payload `{"t":"wake"}`. Your phone shows "New encrypted message" and connects to fetch the queue. No sender, no preview, no metadata - that's deliberate, because push services are observatories.
4. **Closed network or nothing.** Every WebSocket connection passes an Ed25519 challenge-response against the admin's in-memory allowlist (or a single-use invite) before the relay accepts a single frame. Unauthenticated sockets die in 3 seconds.
5. **Zero dollars, forever.** No Firebase. No Apple developer fee. No SaaS cushions. iOS runs as a Home Screen PWA with free VAPID web push; calls use free STUN plus optional TURN (embedded, Metered.ca free tier, or Cloudflare Realtime); backups go to your own Drive app-data folder or a local `.vault` file. The whole relay can even run on Cloudflare Workers' free plan. If it costs money, it doesn't ship.

## What it doesn't do

NullWire is not an anonymity network and doesn't pretend to be one. The relay (and your ISP, and Cloudflare if you tunnel through it) can see connection timing, packet sizes, and device-to-device routing. If you need to hide *that* you talk to someone, you need Tor or a lawyer, not a chat app. What NullWire guarantees is the content: sealed with audited libsodium primitives (X3DH + Double Ratchet, XChaCha20-Poly1305 AEAD, Argon2id), keys generated and kept on your devices, conversations encrypted at rest in an OPFS-backed vault that never touches the main thread.

## Quickstart

```bash
# 1. Go relay (from the repository root)
cd server
go build -trimpath -ldflags="-s -w" -o nullwire-relay ./cmd/nullwire-relay
export NULLWIRE_INVITE_SECRET="$(openssl rand -hex 32)"
./nullwire-relay vapid-gen            # optional: free push keys, run once
./nullwire-relay invite --ttl 24h     # hand tokens to friends out-of-band
./nullwire-relay serve --addr 127.0.0.1:8080

# 2. Client (second terminal, from the repository root)
cd client
pnpm install
pnpm dev                              # http://localhost:5173

# Alternatively, build the Docker image from the repository root
docker build -f deploy/Dockerfile -t nullwire .
```

Production hosting - Oracle Always Free with embedded TURN, a home Pi behind a Cloudflare Tunnel, Caddy/systemd hardening, Google OAuth setup for Drive backup - is spelled out step by step in [docs/DEPLOY.md](docs/DEPLOY.md). The short version: put Caddy or a tunnel in front for TLS, keep the relay on loopback, and you're done.

## Features

- **End-to-end encrypted everything** - X3DH + Double Ratchet 1-to-1 chats, client-fan-out groups, and multi-device self-sync. QR contact cards, 60-digit safety numbers, and verified-contact flags out of band.
- **Media that respects cheap phones** - photos are resized/re-encoded to WebP in a media worker before encryption; voice notes are Opus with waveform playback; small files ride the relay's encrypted mailbox lane while large files (>1.8 MB) go direct peer-to-peer over WebRTC DataChannels and never touch the relay.
- **Voice and video calls** - 1-to-1 E2EE WebRTC (SDP/ICE ratchet-encrypted) with low-end bitrate tiers, camera/mic controls, mid-call camera upgrade, free STUN plus optional TURN, human-readable failure reasons, encrypted call logs, and a call-event pill in the chat timeline.
- **Messaging polish** - date dividers, message grouping, reply-to-message quotes, read/delivered ticks, paste-image and drag-and-drop sending, and a keyboard that stays put after you hit Send.
- **Metadata-free wake-ups** - VAPID web push with the fixed `{"t":"wake"}` payload, plus a Push Status diagnostic and one-tap test notification in Settings.
- **Local-first vault** - everything decrypts and persists only on your devices (encrypted SQLite + OPFS media), surviving relay restarts, tab closes, and server changes.

## Architecture in 30 seconds

```mermaid
flowchart LR
  subgraph Clients["Your devices - encrypted vaults"]
    Phone["Phone PWA"]
    Laptop["Laptop PWA"]
    Desktop["Desktop (Tauri)"]
  end
  subgraph Relay["Relay - encrypted delivery"]
    RelayCore["Go relay (RAM)<br/>or Cloudflare Workers (SQLite)"]
  end
  Push["Push service<br/>wake only: t = wake"]
  Turn["STUN / TURN<br/>free tiers"]
  Clients -->|"ciphertext only"| RelayCore
  RelayCore -->|"generic wake"| Push
  RelayCore -.->|"ICE config"| Turn
  Phone -.->|"direct P2P: calls + large files"| Laptop
  classDef box fill:#121418,stroke:#242830,color:#F4F5F7;
  classDef core fill:#191C22,stroke:#242830,color:#F4F5F7;
  class Phone,Laptop,Desktop,Push,Turn box;
  class RelayCore core;
```

- **Relay** (`server/`) - one static Go binary. 46-byte binary frames (`docs/PROTOCOL.md`), token-bucket rate limits, a bounded RAM mailbox (5 MiB/device, 72 h TTL, wiped on ACK), VAPID push dispatch with 15-second debouncing, optional embedded Pion TURN. HTTP logs are discarded; the only log lines are coarse startup/shutdown notices. The same wire protocol also runs as **`relay-cf/`** - a Cloudflare Workers + Durable Objects edge relay (WebSocket hibernation, SQLite tables for mailbox/prekeys/push state, Static Assets serving the PWA on the same origin) for free-plan hosting with no credit card.
- **Client** (`client/`) - Svelte 5 PWA (initial JS ~104 kB gzip). All cryptography, SQLite-WASM storage, and media compression run in Web Workers; the UI thread never touches a key. Chat histories render in 30-row cursor-paginated windows, so a four-year-old budget phone stays at 60 fps.
- **Multi-device** - a long-term User master key signs per-device certificates. Link a laptop by QR: the phone seals a transfer (certificate, contacts, groups, recent history) to the new device's ephemeral key. Messages fan out per verified device, and your laptop gets self-sync copies automatically.
- **Groups** - no server-side group state. The creator signs the member list; every message is client-side fan-out over per-device ratchets. Removing a member bumps the epoch and their devices simply stop receiving ciphertext.
- **Backup** - optional and encrypted before anything leaves the device: append-only per-device logs (`logs/<device_id>/…`), content-addressed media chunks, snapshot compaction. Destinations: Google Drive app-data (your own folder, invisible in Drive UI), a local `.vault` file (iCloud Drive, USB, Syncthing), or off. Key from a 24-word recovery phrase or an Argon2id passphrase. Your cloud provider holds sealed blobs and nothing else.

One message's journey:

```mermaid
flowchart LR
  Compose["Compose<br/>type · photo · voice"] --> Compress["Media worker<br/>WebP / Opus compress"]
  Compress --> Encrypt["Vault worker<br/>Double Ratchet encrypt"]
  Encrypt --> Mailbox["Relay mailbox<br/>opaque frames · RAM / DO"]
  Mailbox --> Peer["Peer device<br/>decrypt, then render"]
  classDef box fill:#121418,stroke:#242830,color:#F4F5F7;
  classDef vault fill:#191C22,stroke:#242830,color:#F4F5F7;
  class Compose,Compress,Mailbox box;
  class Encrypt,Peer vault;
```

_Plaintext exists only on devices - the relay sees routing ids + sealed bytes, and the ACK wipes the queued copy._

Multi-device fan-out (one UserID, many devices):

```mermaid
flowchart LR
  subgraph You["You - one UserID"]
    YourPhone["Phone"]
    YourLaptop["Laptop"]
  end
  Fanout["Fan-out<br/>1 copy per device"]
  subgraph Friend["Friend - one UserID"]
    FriendPhone["Phone"]
    FriendLaptop["Laptop"]
  end
  YourPhone --> Fanout
  YourLaptop -.->|"self-sync"| Fanout
  Fanout --> FriendPhone
  Fanout --> FriendLaptop
  classDef box fill:#121418,stroke:#242830,color:#F4F5F7;
  classDef core fill:#191C22,stroke:#242830,color:#F4F5F7;
  class YourPhone,YourLaptop,FriendPhone,FriendLaptop box;
  class Fanout core;
```

_Each copy has its own ratchet session · revoked or removed devices stop receiving ciphertext._

## Repository map

```
server/    Go relay - auth, hub, mailbox, push, TURN, binary protocol
relay-cf/  Cloudflare Workers edge relay - same wire protocol, Durable Objects + Static Assets
client/    Svelte 5 PWA - crypto engine, vault worker, transport, UI, service worker, backup/
desktop/   Tauri 2 wrapper (keychain commands, CSP, icons)
deploy/    Dockerfile, systemd unit, Caddyfile, cloudflared template
docs/      PROTOCOL.md (wire spec + golden vectors) · DEPLOY.md · DEPLOY_CLOUDFLARE.md (hosting)
protocol/  cross-language test vectors (Go ↔ TypeScript ↔ Workers must agree byte-for-byte)
```

## Status

See [PROGRESS.md](PROGRESS.md) for deployment history, test results and remaining device checks.

---

NullWire has no growth team, no analytics, and no roadmap deck. If you run a relay, you're the server, your friends are the users, and nobody in between gets a cut. That's the point.
