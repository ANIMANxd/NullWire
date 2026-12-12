# AGENTS.md — NullWire Master Architecture & Engineering Constitution

> **Project:** NullWire — Private, Zero-Disk, End-to-End Encrypted (E2EE) Multimodal Messaging App
> **Target Audience:** Private friend group (10–100 users, invite-only)
> **Platforms:** iOS (Home Screen PWA), Android (PWA / Tauri 2 APK), Windows / macOS / Linux (Tauri 2 Desktop & Browser PWA)
> **Hard Constraints:** $0 infrastructure cost, zero server disk storage, near-zero server load, smooth 60fps UX on low-end devices, 100% private.

---

## 1. Non-Negotiable Invariants (NEVER VIOLATE)

Any code change that violates an invariant below MUST be rejected and fixed before completion:

1. **Zero Server Disk Storage:**
   - The Go relay server MUST NEVER write messages, media, user profiles, device lists, push subscriptions, or chat metadata to disk or any external database.
   - Offline delivery MUST use a strictly bounded **RAM-only encrypted ring buffer** with TTL eviction and immediate zero-and-delete upon recipient ACK. Server reboot = clean slate.
   - Disable IP/payload HTTP access logging. Logs may only record coarse anonymized operational errors/startup status—never user IDs, public keys, IPs, or frame contents.
2. **End-to-End Encryption Everywhere:**
   - Plaintext message bodies, media bytes, filenames, reactions, typing indicators, and cloud backups MUST NEVER leave the client device unencrypted.
   - Push notifications MUST NEVER contain sender names, avatars, or message text. Send only a generic metadata-free wake payload (`"New encrypted message"`).
   - Local storage MUST encrypt all message contents, metadata, and OPFS media files at rest using `XChaCha20-Poly1305` before touching OPFS/IndexedDB.
3. **Zero Main-Thread Blocking (Low-End Device Rule):**
   - ALL cryptography (`libsodium`), key derivation (`Argon2id`), SQLite/OPFS I/O, image/Opus compression, and backup chunk encryption MUST run inside dedicated **Web Worker(s)**—never on the UI main thread.
   - Chat histories MUST be cursor-paginated (default 30 rows per page) and rendered with a virtualized list.
   - NEVER store media BLOBs inside SQLite tables. Store encrypted media as separate OPFS files referenced by hash/path in SQLite.
4. **Closed Private Network (Zero Open Abuse):**
   - Every WebSocket connection MUST pass an **Ed25519 challenge-response handshake** verified against the server's in-memory allowlist (loaded from env/config at startup) before any routing, mailbox, or signaling frame is accepted. Unauthenticated sockets drop within 3 seconds.
5. **No COOP/COEP Breaking Headers:**
   - Use SQLite WASM's **`opfs-sahpool` VFS** (with automatic `IndexedDB` fallback for private browsing / older WebKit) so the web app does NOT require `Cross-Origin-Opener-Policy: same-origin` headers that break Google OAuth popups.
6. **Strictly $0 Cost Everywhere:**
   - No paid SaaS, no Firebase paid tier, no Apple $99/yr native iOS dependency. iOS runs as an installable Safari 16.4+ PWA with free standard VAPID Web Push.
   - Large files (>2 MB) and live calls MUST go **direct P2P via WebRTC** (free public STUN + optional embedded Pion TURN / Cloudflare free-tier TURN fallback).

---

## 2. Locked Tech Stack

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| **Relay Server** | Go 1.23+, `github.com/coder/websocket`, `github.com/SherClockHolmes/webpush-go`, `github.com/pion/turn/v4` (optional flag) | Single static binary, ~20–40 MB RAM, handles 100+ peers at <1% CPU. |
| **Wire Protocol** | Canonical fixed-header binary frames (spec in `docs/PROTOCOL.md`) + cross-language hex test vectors in `protocol/vectors/` | Zero `protoc` dependency, tiny packets, zero JSON parsing overhead, byte-identical Go ↔ TS verification. |
| **Client UI** | **Svelte 5** (runes mode), TypeScript (`strict: true`), Vite 6, Tailwind CSS v4, `vite-plugin-pwa` | Compiles away Virtual DOM; tiny bundle (<150 KB gzipped initial JS), low RAM on cheap phones. |
| **Cryptography** | `libsodium-wrappers-sumo` (inside Worker): `Ed25519`, `X25519`, `XChaCha20-Poly1305`, `BLAKE2b`, `Argon2id`, `HMAC-SHA256` (HKDF) | Audited C-compiled WASM; fast Argon2id and multi-MB media encryption on low-end ARM CPUs. |
| **E2EE Protocol** | X3DH + Double Ratchet (1-to-1) + Multi-Device Client Fan-out (groups & linked devices) | Forward secrecy, post-compromise security, out-of-order message resilience. |
| **Local Storage** | `@sqlite.org/sqlite-wasm` (`opfs-sahpool` VFS + IndexedDB fallback) + Encrypted OPFS media files, coordinated by Web Locks (`navigator.locks`) | Fast local queries, Safari iOS 16.4+ compatible, no COOP/COEP header conflict. |
| **Calls & Large Files** | Browser/WebView native WebRTC (`RTCPeerConnection`, `RTCDataChannel`) | Uses native C++ hardware-accelerated codecs (Opus, H.264/VP8). |
| **Desktop / Native** | **Tauri 2.x** wrapping `client/dist` (`desktop/`) | ~5–10 MB native desktop apps (Windows/macOS/Linux) + optional Android APK from one codebase. |
| **Optional Backup** | Pluggable `BackupAdapter`: Off (default), Google Drive (`drive.appdata` append-only encrypted chunks), Local `.vault` export (works with iOS iCloud Drive for $0) | Zero server load, zero SQLite merge conflicts across Phone + Laptop. |

---

## 3. Repository Structure

Do NOT invent arbitrary top-level directories. Follow this exact layout:

```text
nullwire/
├── AGENTS.md                   # This constitution
├── PROMPTS.md                  # Sequenced build prompts
├── PROGRESS.md                 # Running log of completed milestones & test proofs
├── docs/
│   ├── PROTOCOL.md             # Canonical binary wire protocol & crypto spec
│   └── DEPLOY.md               # $0 OCI Always Free & Home Pi + Cloudflare Tunnel guide
├── protocol/
│   └── vectors/                # Cross-language binary & crypto golden test vectors (JSON)
├── server/                     # Go single-binary relay
│   ├── cmd/nullwire-relay/     # Main server entrypoint + invite-key CLI flags
│   ├── internal/
│   │   ├── auth/               # Ed25519 challenge-response + allowlist + invite tokens
│   │   ├── protocol/           # Binary frame encoder/decoder (tested against protocol/vectors)
│   │   ├── hub/                # In-memory device/connection registry (RWMutex/sharded)
│   │   ├── mailbox/            # Bounded RAM-only encrypted ring buffer (TTL + wipe-on-ACK)
│   │   ├── push/               # VAPID Web Push dispatcher (in-memory subscription map)
│   │   ├── turn/               # Optional embedded Pion TURN + short-lived HMAC credentials
│   │   └── server/             # HTTP/WS mux, rate limits, graceful shutdown
│   └── go.mod
├── client/                     # Svelte 5 + TypeScript PWA
│   ├── src/
│   │   ├── protocol/           # Binary frame codec (mirrors server/internal/protocol)
│   │   ├── crypto/             # Pure crypto engine: identity, X3DH, Double Ratchet, backup AEAD
│   │   ├── storage/            # OPFS SQLite + encrypted media files + migrations + IDB fallback
│   │   ├── workers/            # Dedicated Crypto+Storage Worker & Media Compression Worker
│   │   ├── transport/          # Multiplexed WebSocket client, backoff, ACK tracker, offline queue
│   │   ├── rtc/                # WebRTC signaling, P2P encrypted DataChannel files, A/V calls
│   │   ├── backup/             # BackupAdapter interface, Google Drive appdata, .vault exporter
│   │   ├── state/              # Svelte 5 runes reactive stores (communicates with workers via RPC)
│   │   ├── ui/                 # Lean, mobile-first accessible Svelte 5 components
│   │   └── sw.ts               # Service Worker (PWA cache + mandatory visible Web Push handler)
│   ├── package.json
│   └── vite.config.ts
├── desktop/                    # Tauri 2.x thin wrapper pointing to ../client/dist
└── deploy/                     # systemd unit, Caddyfile, Dockerfile, cloudflared template
```

---

## 4. Binary Wire Protocol Overview (Canonical Rules)

Full byte-level layout lives in `docs/PROTOCOL.md`. All multi-byte integers are **Big-Endian (Network Byte Order)**.

### Frame Header (Fixed 46 Bytes)
| Offset | Size | Field | Description |
| :--- | :--- | :--- | :--- |
| `0` | 1B | `Version` | Protocol version (`0x01`) |
| `1` | 1B | `FrameType` | Enum (`AUTH_CHALLENGE`, `AUTH_RESPONSE`, `AUTH_OK`, `PREKEY_UPLOAD`, `PREKEY_FETCH`, `PREKEY_BUNDLE`, `MSG_SEND`, `MSG_DELIVER`, `MSG_ACK`, `RTC_SIGNAL`, `PUSH_REGISTER`, `PING`, `PONG`, `ERROR`) |
| `2` | 16B | `MsgID` | Random 128-bit UUID/ID (used for idempotency & ACKs) |
| `18` | 16B | `TargetDeviceID` | Recipient device UUID (`0x00*16` for server-addressed control frames) |
| `34` | 8B | `TimestampMs` | Sender/server Unix timestamp in milliseconds (`uint64`) |
| `42` | 4B | `PayloadLen` | Byte length of `Payload` (`uint32`, hard cap: `2_200_000` bytes / ~2.1 MB) |
| `46` | `N`B | `Payload` | Opaque ciphertext or control struct (never logged!) |

### Server RAM Limits (Hard Defaults, Configurable via Env)
* Max single WebSocket frame: **2.2 MB** (reject oversized frames immediately).
* Max RAM mailbox per `DeviceID`: **5 MB** or **200 messages** (evict oldest on overflow).
* Global RAM mailbox cap: **256 MB** (LRU eviction across oldest queued entries so server never OOMs on a 1 GB VM).
* Max message TTL in RAM: **72 hours**.
* Rate limiting: Per-connection token bucket (e.g., 30 frames/sec burst 60) + max 5 pre-auth handshakes/min/IP.
* **PreKey Bundles:** Stored strictly in RAM (`map[DeviceID]PreKeyBundle`). Clients refresh their RAM prekey bundle automatically on every WebSocket reconnect!

---

## 5. Cryptography & Privacy Standards

* **Never roll custom primitives.** Use ONLY `libsodium-wrappers-sumo` primitives:
  - Signing / Server Auth: `Ed25519` (`crypto_sign_*`)
  - Key Agreement: `X25519` (`crypto_scalarmult`)
  - Authenticated Encryption: `XChaCha20-Poly1305-IETF` (`crypto_aead_xchacha20poly1305_ietf_*`) with random 24-byte nonces (never reuse nonces!)
  - Hashing / Content IDs / Safety Numbers: `BLAKE2b` (`crypto_generichash`)
  - Key Derivation: `HKDF-SHA256` (built cleanly via `crypto_auth_hmacsha256` with domain-separated info strings)
  - Passphrase KDF: `Argon2id` (`crypto_pwhash`, interactive/moderate limits tuned so low-end phones complete in 300–600ms)
* **Associated Data (AD):** Every AEAD encryption MUST bind protocol metadata (version, sender/recipient device IDs, ratchet header or chunk index) as Additional Authenticated Data so frames cannot be spliced or reordered silently.
* **Double Ratchet Hygiene:**
  - Support out-of-order decryption with a bounded skipped-message-key dictionary (max `256` skipped keys per session; evict oldest to prevent DoS).
  - Zero ephemeral key arrays (`sodium.memzero(buf)`) immediately after use.
* **Safety Numbers:** Deterministic 60-digit numeric fingerprint (and QR payload) derived from sorted pair of Identity `Ed25519` public keys via iterated `BLAKE2b`.
* **No Secrets in Console / Telemetry:** NEVER `console.log` keys, nonces, passphrases, plaintext messages, or tokens—even in dev mode.

---

## 6. Low-End Device Performance Budget

Target hardware: 4-year-old budget Android phone (2–3 GB RAM, 4G network) and older iPhone SE.

* **Initial JS bundle:** < 150 KB gzipped (lazy-load `libsodium` WASM, SQLite WASM, QR scanner, and Google Drive client).
* **Media Pre-Compression (inside Media Worker, BEFORE encryption):**
  - Images: Resize longest edge to `1600px` max, encode **WebP** at quality `0.75` (fallback JPEG `0.75` if browser lacks WebP canvas export) → target ~80–200 KB.
  - Voice notes: Record `MediaRecorder` using **Opus** (`audio/webm;codecs=opus` or `audio/mp4;codecs=opus` on Safari iOS) at `16–24 kbps` → ~150 KB/min.
* **SQLite Performance:**
  - Batch writes inside transactions.
  - Index `(conversation_id, created_at DESC, id)`.
  - Never load full conversation histories into Svelte state; load 30-item windows and recycle DOM rows.
* **Optimistic UI:** Write outgoing message to encrypted local DB first (`status: 'queued'`), immediately update UI, then transmit over WebSocket/WebRTC and transition `queued -> sent -> delivered`.

---

## 7. Agent Operating Rules & Definition of Done

Every coding agent working on this repository MUST follow this workflow:

1. **Read First:** Read `AGENTS.md`, `PROGRESS.md`, and `docs/PROTOCOL.md` before modifying files.
2. **Plan Briefly, Code Cleanly:** Keep functions modular, pure, and strongly typed. No `any` in TypeScript unless guarded at an untrusted boundary and validated immediately.
3. **Never Stub Security:** Do not leave `// TODO: encrypt later` or plaintext fallbacks. Every milestone must uphold all Section 1 invariants.
4. **Cross-Language Parity:** Any change to binary framing MUST update `docs/PROTOCOL.md`, `protocol/vectors/`, Go codec tests, and TypeScript codec tests together.
5. **Mandatory Verification Before Finishing Any Prompt:**
   - Go backend: `cd server && go vet ./... && go test -race -count=1 ./...`
   - Client TS/UI: `cd client && pnpm typecheck && pnpm test && pnpm build`
   - Confirm zero new lint/type errors and zero skipped failing tests.
6. **Update `PROGRESS.md`:** Append a concise summary of what was implemented, files touched, test results, and any known follow-ups at the end of every completed prompt.

---

## 8. Canonical UI & Design System Rules (Stitch Integration)

Reference designs live in `docs/design/` (`nullwire_design_system.md` + 6 screen HTML exports). Every UI component in `client/src/ui/` MUST obey these rules:

1. **Strict Visual Fidelity:**
   - Use ONLY the semantic Tailwind v4 tokens defined in `client/src/app.css` (mapped 1:1 from `docs/design/nullwire_design_system.md`). Do not invent arbitrary hex colors.
   - Zero `backdrop-blur`, zero glassmorphism, zero heavy drop shadows, zero neon glows. Use solid surfaces (`#090A0C` -> `#121418` -> `#191C22`) and crisp `1px` hairline borders (`#242830` / `#22262E`).
   - Always apply `tabular-nums` (`font-mono`) on timestamps, RTT telemetry, file sizes, transfer speeds, safety numbers, and unread counts.
2. **Zero External CDN / Privacy Leaks:**
   - NEVER include `cdn.tailwindcss.com`, `fonts.googleapis.com`, or `lh3.googleusercontent.com` URLs anywhere in `client/`.
   - Bundle `Inter` and `JetBrains Mono` locally via `@fontsource-variable/inter` and `@fontsource-variable/jetbrains-mono`.
   - Replace all Material Symbols font glyphs with a single self-contained inline SVG icon component (`client/src/ui/icons/Icon.svelte`) covering only the icons used in the app (~35 icons, <5 KB gzipped).
3. **Real-Device Responsive Adaptation (Replacing Stitch Fixed Heights):**
   - Replace Stitch's `min-h-[884px]` / `min-h-[1024px]` with `h-dvh` (`100dvh`) and apply iOS PWA safe-area padding (`pt-[env(safe-area-inset-top)]`, `pb-[env(safe-area-inset-bottom)]`) on headers, bottom tab bars, and composers.
   - Breakpoints:
     - **Mobile (`< 768px`):** Single-pane stack matching `nullwire_chats`, `nullwire_aarav_chat`, `nullwire_video_call`, `nullwire_add_friend`, `nullwire_vault_privacy` (with 3-tab bottom bar `Chats | Calls | Vault`).
     - **Tablet (`768px–1199px`):** 2-pane (`300px` sidebar + `1fr` active chat; inspector opens as slide-over sheet).
     - **Desktop (`>= 1200px`):** Full 3-column shell matching `nullwire_desktop_1440x900` (`300px | minmax(0, 1fr) | 300px` collapsible right inspector).
4. **Unscreened Flows (Onboarding, Calls History, Create Group):**
   - Style First-Run Onboarding, Calls History tab, and Create Group modal using the exact same NullWire surface hierarchy (`bg-surface`, `bg-surface-elevated` rounded-lg/xl cards, `border-outline`, `bg-primary text-on-primary` pill CTAs, `font-mono` technical subtitles).