# PROMPTS.md — Sequenced Agent Build Playbook for NullWire

> **Usage:** Execute one prompt per session (in strict numerical order). After each prompt completes, verify tests pass and review `PROGRESS.md` before moving to the next prompt. Run **Prompt R** after Prompts 04, 07, and 10.

---

## Prompt 01 — Monorepo Bootstrap, Canonical Binary Protocol & Golden Test Vectors

```text
Read AGENTS.md carefully. We are starting Milestone 1 of NullWire.

Your task:
1. Initialize the monorepo directory structure exactly as defined in AGENTS.md:
   - `server/` (Go 1.23+ module `nullwire/server`)
   - `client/` (Svelte 5 + Vite 6 + TypeScript strict + Tailwind CSS v4 + Vitest, managed with `pnpm`)
   - `docs/PROTOCOL.md`
   - `protocol/vectors/`
   - `PROGRESS.md`
2. Author `docs/PROTOCOL.md` specifying the exact byte-level layout of:
   - The 46-byte fixed frame header (Version, FrameType enum, 16B MsgID, 16B TargetDeviceID, 8B TimestampMs, 4B PayloadLen)
   - Exact binary payload layouts for control frames:
     - `AUTH_CHALLENGE` (32B server nonce)
     - `AUTH_RESPONSE` (16B DeviceID + 32B Ed25519 PubKey + 64B Ed25519 Signature over nonce||DeviceID + optional 32B InviteToken)
     - `AUTH_OK` (server limits: maxFrameBytes, maxMailboxBytes, serverTimeMs)
     - `PREKEY_UPLOAD` / `PREKEY_FETCH` / `PREKEY_BUNDLE` (Identity Ed25519, Identity X25519, Signed PreKey + Signature, list of One-Time X25519 PreKeys)
     - `MSG_SEND` / `MSG_DELIVER` (opaque E2EE envelope + senderDeviceID)
     - `MSG_ACK` (16B acked MsgID + 1B status)
     - `RTC_SIGNAL` (1B signal subtype + encrypted SDP/ICE payload)
     - `PUSH_REGISTER` (endpoint + p256dh + auth keys for Web Push)
     - `PING` / `PONG` / `ERROR` (2B error code + short ASCII reason)
3. Implement identical, zero-allocation-friendly binary encoders/decoders in:
   - `server/internal/protocol/` (Go)
   - `client/src/protocol/` (TypeScript)
   Enforce strict bounds checking (reject truncated frames, unknown versions, and PayloadLen > 2_200_000).
4. Create `protocol/vectors/frames.json` containing canonical golden test vectors (hex-encoded frames + expected decoded fields + malformed negative test cases).
5. Write tests in BOTH Go (`go test -race ./...`) and Vitest (`pnpm test`) that parse and re-encode every vector in `protocol/vectors/frames.json` and assert exact byte-for-byte equality and rejection of all malformed vectors.

Verification required before finishing:
- Run `cd server && go vet ./... && go test -race ./...`
- Run `cd client && pnpm typecheck && pnpm test && pnpm build`
- Update `PROGRESS.md`.
```

---

## Prompt 02 — Zero-Disk Go Relay Server (Auth, Hub, RAM Ring Buffer & Invite CLI)

```text
Read AGENTS.md, docs/PROTOCOL.md, and PROGRESS.md.

Your task: Build the complete core Go relay server in `server/` obeying ALL zero-disk invariants.

Requirements:
1. `server/internal/auth/`:
   - Ed25519 challenge-response handshake (`AUTH_CHALLENGE` -> `AUTH_RESPONSE` -> `AUTH_OK`).
   - In-memory allowlist of authorized user/device Ed25519 public keys loaded from env (`NULLWIRE_ALLOWLIST_KEYS`) + single-use invite tokens (`NULLWIRE_INVITE_SECRET` using HMAC-SHA256 expiring invite tokens so the admin can invite a friend offline without restarting the server; once redeemed, the friend's public key is admitted into the in-memory allowlist).
   - Provide a small CLI subcommand in `cmd/nullwire-relay` (`nullwire-relay invite --ttl 24h`) to mint signed invite tokens offline using `NULLWIRE_INVITE_SECRET`.
2. `server/internal/hub/`:
   - Concurrency-safe in-memory map of active `DeviceID -> Connection` (with bounded outbound channel per client so a slow mobile device never blocks other peers).
   - In-memory `PreKeyBundle` store (`DeviceID -> PreKeyBundle`) that pops one One-Time PreKey atomically on `PREKEY_FETCH` (falling back gracefully to Signed PreKey if OPKs are depleted).
3. `server/internal/mailbox/`:
   - Strictly **RAM-only** encrypted offline message ring buffer.
   - Enforce per-device cap (default 5 MB / 200 messages), global cap (default 256 MB with global oldest-first LRU eviction), and TTL (default 72 hours) with a periodic background sweeper.
   - Upon `MSG_ACK` from recipient, overwrite message bytes with zeros (`clear(buf)`) before releasing slice references.
   - When a device authenticates, immediately flush its queued RAM messages in FIFO order.
4. `server/internal/server/`:
   - WebSocket endpoint `/ws` using `github.com/coder/websocket` (binary messages only, strict read limit 2.2 MB, 3-second pre-auth timeout, per-IP handshake rate limiter, per-socket frame token bucket).
   - `/healthz` endpoint returning only `{"ok":true}` (no user counts, no memory stats exposed publicly).
   - Zero access logging of IPs, keys, or payloads. Graceful shutdown on SIGINT/SIGTERM that zeroes RAM mailbox before exit.
   - Static SPA fallback flag (`--static-dir`) so the single Go binary can optionally serve `client/dist` directly on $0 hosts.

Edge cases to test with `go test -race ./...`:
- Unauthorized key rejected & socket closed.
- Valid invite token redeems once and fails on replay.
- Online delivery delivers directly without touching mailbox.
- Offline delivery queues in RAM, flushes on reconnect, and wipes immediately on `MSG_ACK`.
- Per-device cap, global cap eviction, TTL expiration, and concurrent send/disconnect race tests under `-race`.

Verification required:
- `cd server && go vet ./... && go test -race -count=1 ./... && go build ./cmd/nullwire-relay`
- Update `PROGRESS.md`.
```

---

## Prompt 03 — Client E2EE Crypto Engine (libsodium Worker: Identity, X3DH & Double Ratchet)

```text
Read AGENTS.md, docs/PROTOCOL.md, and PROGRESS.md.

Your task: Build the audited-primitive cryptography core in `client/src/crypto/` using `libsodium-wrappers-sumo`. Keep it 100% pure (zero DOM/UI imports) so it runs identically in Web Workers and Vitest.

Requirements:
1. `identity.ts`:
   - Generate per-device `Ed25519` Identity Keypair + derived/paired `X25519` Identity Keypair, random 16B `DeviceID`, Signed PreKey (`X25519` + `Ed25519` signature), and batch of 32 One-Time PreKeys.
   - Deterministic **Safety Number** generator (60 digits formatted in 12 groups of 5 + scannable QR payload) from sorted pair of Ed25519 identity public keys using iterated `BLAKE2b`.
2. `kdf.ts` & `aead.ts`:
   - Clean `HKDF-SHA256` built over `libsodium` `crypto_auth_hmacsha256` with explicit domain separation constants (`NullWire-v1-X3DH`, `NullWire-v1-RootRatchet`, `NullWire-v1-ChainRatchet`, etc.).
   - `XChaCha20-Poly1305` seal/open wrappers with mandatory Associated Data (AD) binding and fresh random 24B nonces.
   - `Argon2id` passphrase key derivation (`deriveBackupKey` / `deriveVaultKey`) + `memzero` helper.
3. `x3dh.ts` & `ratchet.ts`:
   - Standard X3DH initiator & responder session setup (supporting both with-OPK and without-OPK fallback).
   - Full Signal-style **Double Ratchet** (symmetric chain ratchet + DH ratchet step on turn change):
     - Header includes sender DH pubkey, previous chain length `PN`, message number `N`.
     - Bind serialized header + sender/recipient `DeviceID`s as AEAD AD.
     - Bounded skipped-message-key map (max 256 entries per session, oldest evicted) to decrypt out-of-order and delayed mobile packets cleanly.
     - Clean serializable/deserializable session state (encrypted before storage!).
4. `mediaCrypto.ts`:
   - Streaming/chunked `XChaCha20-Poly1305` encryption for media & P2P files: per-file random 32B key + BLAKE2b content hash + chunk index bound in AD (prevents chunk reordering/truncation).

Mandatory Comprehensive Vitest Suite (`client/src/crypto/__tests__/`):
- X3DH initiator & responder derive identical shared secrets (both with OPK and without OPK).
- Double Ratchet bidirectional conversation (100+ alternating messages).
- Out-of-order delivery (deliver messages #5, #2, #0, #4, #1, #3 and assert all decrypt).
- Replay rejection (re-delivering message #2 fails cleanly).
- Tamper detection (flipping 1 bit in ciphertext, header, or AD fails authentication).
- Session serialization -> reload -> continued ratcheting works seamlessly.
- Safety number symmetry: `safetyNumber(A, B) === safetyNumber(B, A)`.

Verification required:
- `cd client && pnpm typecheck && pnpm test`
- Update `PROGRESS.md`.
```

---

## Prompt 04 — Encrypted Local Storage & Dedicated Crypto/Storage Web Worker

```text
Read AGENTS.md and PROGRESS.md.

Your task: Implement the local-first encrypted database, OPFS encrypted media store, and the single dedicated `vault.worker.ts` so the UI thread NEVER touches SQLite, OPFS, or raw crypto keys.

Requirements:
1. `client/src/storage/keyVault.ts`:
   - Manage the Local Storage Master Key (`32B`):
     - Support passwordless fast-unlock by wrapping the Master Key with a **non-extractable WebCrypto AES-GCM key** stored in IndexedDB (`CryptoKey`), PLUS optional user App PIN / Passphrase protection via `Argon2id`.
     - Expose a clean hook for Tauri 2 desktop keyring integration later.
2. `client/src/storage/db.ts`:
   - Initialize `@sqlite.org/sqlite-wasm` using **`opfs-sahpool` VFS** (no COOP/COEP headers!) with automatic graceful fallback to IndexedDB-backed SQLite / encrypted IndexedDB store when OPFS is unavailable (e.g., Safari Private Mode or Node/Vitest).
   - Implement single-tab coordination using `navigator.locks` (`nullwire-vault-lock`) so opening a second tab cleanly warns or proxies instead of throwing `SQLITE_BUSY`.
   - Versioned idempotent migrations table (`schema_migrations`) and core schema:
     - `identity_state` (encrypted device keys + prekeys)
     - `contacts` (peer user ID, encrypted display name, verified flag, safety number)
     - `peer_devices` (peer `DeviceID`, Ed25519 pubkey, encrypted Double Ratchet session state)
     - `conversations` (1-to-1 & group metadata, encrypted title/last-message preview, unread count, updated_at)
     - `messages` (`id`, `conversation_id`, `sender_device_id`, `created_at`, `status`, `kind`, `ciphertext_payload` — ALL sensitive text/media metadata encrypted at rest with Local Master Key!)
     - `outbox` (encrypted pending frames for offline retry)
     - `sync_state` (tracks last uploaded/downloaded backup chunk watermarks)
   - Indexes on `(conversation_id, created_at DESC, id)` and strict cursor pagination (`getMessagesPage(convId, beforeTs, limit = 30)`).
3. `client/src/storage/mediaStore.ts`:
   - Store encrypted media files directly in OPFS under `/media/<blake2b_hash>.enc` (with IndexedDB Blob fallback). NEVER put media bytes in SQLite!
   - LRU cache quota guard + helper to decrypt on demand into a revocable Blob/ArrayBuffer.
4. `client/src/workers/vault.worker.ts` + typed RPC client `client/src/workers/vaultClient.ts`:
   - Single dedicated Web Worker owning `libsodium`, Double Ratchet sessions, SQLite DB, and OPFS media I/O.
   - Typed promise-based RPC bridge with Transferable `ArrayBuffer` support (zero-copy transfer between worker and UI!).

Mandatory Tests:
- Full CRUD, pagination, and outbox retry tests.
- **Plaintext Leak Audit Test:** Insert secret canary strings (`"TOP_SECRET_CANARY_99182"`) as message text and contact names, dump raw SQLite storage bytes/rows, and assert the canary string appears **ZERO times** anywhere in persisted storage.
- Restart persistence test (close DB -> reopen with same Master Key -> decrypt all messages; reopen with wrong key -> fail cleanly).

Verification required:
- `cd client && pnpm typecheck && pnpm test && pnpm build`
- Update `PROGRESS.md`.
```

---

## Prompt 05 — WebSocket Transport, QR Contact Pairing & Ultra-Light Svelte 5 Chat UI

```text
Read AGENTS.md, docs/PROTOCOL.md, and PROGRESS.md.

Your task: Wire up the live WebSocket transport and build a clean, fast, mobile-first Svelte 5 UI for onboarding, QR contact pairing, and real-time E2EE 1-to-1 text messaging.

Requirements:
1. `client/src/transport/wsClient.ts`:
   - Connects to Go `/ws` using binary frames (`binaryType = 'arraybuffer'`).
   - Performs automatic Ed25519 challenge-response auth via `vaultClient` (private key stays inside the Web Worker!).
   - Uploads fresh PreKeyBundle in RAM on every connect/reconnect; automatically replenishes OPKs when count drops below 10.
   - Exponential backoff with jitter on disconnect + `online`/`visibilitychange` fast reconnect (<200ms wake).
   - Heartbeat `PING`/`PONG` (every 40s), outbox flush on connect, and `MSG_ACK` dispatch ONLY after the worker confirms encrypted local DB persistence.
2. Onboarding & Contact Exchange (`client/src/ui/`):
   - First-run flow: pick display name + enter server URL + paste/scan Admin Invite Token -> generates identity inside Worker -> authenticates with relay.
   - "Add Friend" modal: displays your **Contact Card QR / Copyable Invite Link** (contains UserID, DeviceID, Ed25519 pubkey, X25519 pubkey) + camera QR scanner / paste box.
   - Safety Number verification screen with "Mark Verified" toggle.
3. Chat UI (`client/src/ui/` — Svelte 5 runes, mobile-first dark/light theme):
   - Responsive 2-pane layout on laptops/tablets; native-feeling single-pane slide navigation on mobile phones.
   - Conversation list with unread badges, online/connection status dot, and encrypted last-message preview.
   - **Virtualized message list** (cursor-paginated 30 rows at a time, smooth infinite scroll up, zero jank on 10,000+ messages).
   - **Optimistic UI:** Pressing Send immediately persists to local DB (`queued`) and renders in <16ms, then transitions `queued -> sent -> delivered` as ACKs arrive.
   - Zero heavy UI frameworks; keep total initial JS bundle well under 150 KB gzipped.

End-to-End Integration Test:
- Write an integration test (or automated script) that spins up the real Go relay in-memory, connects two simulated client instances (Alice & Bob), exchanges contacts, sends online AND offline messages (Bob disconnected while Alice sends, then Bob reconnects), verifies decryption + ACK + server RAM mailbox becomes empty (`len == 0`).

Verification required:
- `cd server && go test -race ./...`
- `cd client && pnpm typecheck && pnpm test && pnpm build`
- Check Vite bundle size output and log it in `PROGRESS.md`.
```

---

## Prompt 06 — Multimodal Messaging (WebP Images, Opus Voice Notes & P2P WebRTC Large Files)

```text
Read AGENTS.md, docs/PROTOCOL.md, and PROGRESS.md.

Your task: Add images, voice notes, and large file transfers using our dual-lane architecture (compressed encrypted blobs <2 MB for offline/online; direct P2P WebRTC DataChannels for large files >2 MB).

Requirements:
1. Dedicated Media Compression Worker (`client/src/workers/media.worker.ts`):
   - **Images:** Decode using `createImageBitmap`, resize longest edge <= `1600px`, export via `OffscreenCanvas` to `image/webp` at quality `0.75` (graceful JPEG fallback for older Safari), strip all EXIF/GPS metadata automatically during re-encode, generate a tiny blurred 24px placeholder thumbnail (<600 bytes) for instant zero-layout-shift rendering.
   - **Voice Notes (`client/src/ui/VoiceRecorder.svelte`):** Record via `MediaRecorder` using Opus (`audio/webm;codecs=opus` with Safari iOS `audio/mp4;codecs=opus` fallback) at `20 kbps` bitrate, live lightweight waveform amplitude meter, tap-to-cancel/send, hard cap 5 minutes.
2. Dual-Lane Encrypted Media Delivery:
   - **Small media (<= 1.8 MB after compression — images & voice notes):**
     - Encrypt with random per-file `XChaCha20-Poly1305` key via `mediaCrypto`.
     - If peer is online and WebRTC DataChannel is available, send P2P; otherwise deliver through the encrypted RAM-only relay frame so offline friends still receive photos & voice notes immediately upon waking!
   - **Large files (> 1.8 MB — videos, PDFs, zips, raw files):**
     - NEVER send through the Go relay RAM mailbox.
     - Implement `client/src/rtc/fileTransfer.ts` using **WebRTC `RTCDataChannel`** (`ordered: true`, backpressure via `bufferedAmountLowThreshold` so low-end phones never OOM).
     - Stream in **64 KB chunks**, each chunk individually encrypted with `XChaCha20-Poly1305` (with chunk index & file ID in AD) on top of WebRTC DTLS.
     - Verify full-file `BLAKE2b` digest on completion before committing to encrypted OPFS media store.
     - If recipient is offline, mark transfer `"Waiting for peer to come online..."` locally and auto-initiate P2P streaming once presence/reconnect detects both peers online.
3. UI Components:
   - Lazy-loading image viewer (revokes `ObjectURL`s when scrolled off-screen to keep low-end RAM low!).
   - Inline voice note player with play/pause, playback speed (`1x / 1.5x / 2x`), and seek bar.
   - File attachment card with live transfer progress bar, cancel/retry, and direct-P2P badge.

Verification required:
- Unit tests for chunk encryption/reordering/tamper failure, EXIF stripping, and backpressure chunker.
- `cd client && pnpm typecheck && pnpm test && pnpm build`
- Update `PROGRESS.md`.
```

---

## Prompt 07 — Live E2EE Voice & Video Calls + Optional Pion/Cloudflare TURN

```text
Read AGENTS.md, docs/PROTOCOL.md, and PROGRESS.md.

Your task: Implement low-latency 1-to-1 E2EE WebRTC voice & video calls plus $0 TURN fallback configuration in the Go relay.

Requirements:
1. Server TURN Support (`server/internal/turn/`):
   - Add an optional `--enable-turn` flag that embeds **`pion/turn/v4`** directly inside the Go relay binary (ideal for OCI Always Free with 10 TB free egress), using time-limited HMAC-SHA1 credentials (RFC 5389 / TURN REST auth, 12-hour TTL).
   - Also support external TURN config via env (`NULLWIRE_CF_TURN_TOKEN_ID` / `NULLWIRE_CF_TURN_API_TOKEN` for Cloudflare Realtime TURN 1 TB/mo free tier, with a hard monthly request/quota guard in Go).
   - Expose an authenticated `RTC_CONFIG` control frame returning STUN (`stun:stun.cloudflare.com:3478`, `stun:stun.l.google.com:19302`) + short-lived TURN credentials ONLY to allowlisted peers.
2. Client Call Engine (`client/src/rtc/callManager.ts`):
   - Encrypt all SDP offers/answers and ICE candidates end-to-end via the peers' existing Double Ratchet session before wrapping inside `RTC_SIGNAL` frames (relay never reads SDP/IPs).
   - Support voice-only calls and video calls with live upgrade/downgrade (toggle camera mid-call).
   - **Low-End Device Optimization:**
     - Default video constraints: `640x480` (or `1280x720` on desktop/Wi-Fi) @ `24fps`, max video bitrate `600 kbps` via `RTCRtpSender.setParameters()`, Opus DTX + FEC enabled for voice on patchy 4G.
     - Cleanly stop all `MediaStreamTrack`s on hangup/error so camera/mic LEDs turn off immediately.
   - Handle glare (simultaneous call offers using deterministic tie-breaker on `DeviceID`), ICE restarts on Wi-Fi <-> 4G handoff, and 45-second ring timeout.
3. Call UI (`client/src/ui/CallOverlay.svelte`):
   - Incoming call banner/modal (accept voice, accept video, decline).
   - Active call HUD: timer, mute mic, toggle camera, flip front/back camera, speaker/audio device selector, connection quality indicator (Direct P2P vs TURN Relayed + RTT ms), and picture-in-picture self-view.

Verification required:
- Go tests for TURN credential generation, expiration, and authenticated `RTC_CONFIG` delivery.
- Client unit tests for CallManager state machine (ringing, glare resolution, ICE restart, track cleanup).
- `cd server && go test -race ./...` and `cd client && pnpm typecheck && pnpm test && pnpm build`.
- Update `PROGRESS.md`.
```

---

## Prompt 08 — Free Cross-Platform Push Notifications (VAPID Web Push for iOS PWA, Android & Desktop)

```text
Read AGENTS.md, docs/PROTOCOL.md, and PROGRESS.md.

Your task: Implement 100% free, metadata-free push wake-ups that work reliably on iOS Safari Home Screen PWAs (16.4+), Android, and Desktop browsers—with ZERO Firebase cost and ZERO server disk storage.

Requirements:
1. Go VAPID Push Dispatcher (`server/internal/push/`):
   - Use `github.com/SherClockHolmes/webpush-go` configured via `NULLWIRE_VAPID_PUBLIC_KEY`, `NULLWIRE_VAPID_PRIVATE_KEY`, and `NULLWIRE_VAPID_SUBJECT` (plus CLI subcommand `nullwire-relay vapid-gen` to generate keys once).
   - Store `DeviceID -> PushSubscription` **strictly in RAM** (clients automatically re-register their push subscription over `PUSH_REGISTER` on every WS auth!).
   - When an offline message enters the RAM mailbox for a disconnected device, dispatch ONE debounced push notification (cooldown: max 1 push per 15 seconds per device while offline to avoid spam & battery drain).
   - **Strict Privacy Payload:** Payload MUST be fixed generic JSON `{"t":"wake"}` (zero sender ID, zero message content, zero chat ID).
   - Remove subscription from RAM automatically if push provider returns HTTP `404` or `410`.
2. Client PWA & Service Worker (`client/src/sw.ts`, `client/vite.config.ts`, `client/public/manifest.webmanifest`):
   - Configure `vite-plugin-pwa` with `injectManifest` strategy so `sw.ts` handles both offline app-shell precaching and Web Push events.
   - **Critical iOS Safari Rule:** Inside `self.addEventListener('push', ...)`, ALWAYS call `self.registration.showNotification('NullWire', { body: 'New encrypted message', tag: 'nullwire-msg', renotify: true })` (Safari revokes Web Push permission if silent pushes are used!).
   - On `notificationclick`, focus existing app window or open `/` so WebSocket reconnects and decrypts the RAM queue immediately.
   - Add a clean in-app Settings toggle to enable Notifications, including a crisp iOS hint (`"On iPhone/iPad: tap Share -> Add to Home Screen first to enable free notifications"` when running in regular Safari tab).

Verification required:
- Go unit tests mocking push endpoint (verifying debounce, generic-only payload, and 410 cleanup).
- Client TypeScript + Service Worker production build verification (`pnpm build` produces valid `manifest.webmanifest` and compiled `sw.js`).
- `cd server && go test -race ./...` and `cd client && pnpm typecheck && pnpm test && pnpm build`.
- Update `PROGRESS.md`.
```

---

## Prompt 09 — Multi-Device Linking (Phone ↔ Laptop) & Private Group Chats

```text
Read AGENTS.md, docs/PROTOCOL.md, and PROGRESS.md.

Your task: Enable each friend to use NullWire seamlessly across both their phone and laptop, and add private E2EE group chats.

Requirements:
1. Multi-Device Identity & Linking (`client/src/crypto/deviceLink.ts` + UI):
   - Separate `UserIdentity` (long-term `Ed25519` User Master Key) from per-device keys (`DeviceID` + device `Ed25519`/`X25519` keys). The User Master Key signs a compact `DeviceCertificate` authorizing each linked device (phone, laptop, tablet).
   - **QR Device Linking Flow:**
     - New device (e.g., Laptop) generates an ephemeral keypair + displays a QR/code.
     - Existing phone scans QR -> establishes a temporary direct **WebRTC DataChannel** (or encrypted relay handoff) -> transfers signed `DeviceCertificate`, contact list, group memberships, and optionally recent encrypted chat history **directly peer-to-peer** (zero server persistence!).
   - **Self-Sync Fan-Out:** When Alice sends a message from her phone to Bob, her client encrypts and sends it to all of Bob's verified devices AND Alice's own other linked devices so her laptop stays effortlessly in sync.
2. Private Group Chats (`client/src/crypto/group.ts` + UI):
   - Since friend groups are small (3–30 people), implement **Client-Side Encrypted Fan-Out** (reusing existing per-device Double Ratchet sessions for maximum forward secrecy & simplicity—no complex server group state!).
   - Group metadata (`groupId`, name, member list with `UserID`s, epoch number) is signed by the group creator/admin and propagated inside encrypted control messages.
   - Member removal immediately increments the group epoch and drops the removed member's devices from future fan-out lists.
   - Group UI: Create Group modal, member list with verification badges, sender attribution color/name per message, and group image/voice note support.

Mandatory Tests:
- Multi-device certificate verification (valid cert accepted, forged/revoked device rejected).
- 3-user, 5-device group messaging test (Alice phone + Alice laptop + Bob phone + Carol laptop) verifying all authorized devices decrypt identically and a removed member receives/decrypts nothing after removal.
- `cd server && go test -race ./...` and `cd client && pnpm typecheck && pnpm test && pnpm build`.
- Update `PROGRESS.md`.
```

---

## Prompt 10 — Optional Zero-Knowledge Google Drive Sync, `.vault` Export, Tauri 2 Desktop & $0 Deployment Pack

```text
Read AGENTS.md and PROGRESS.md.

Your task: Complete NullWire with optional zero-knowledge backup/sync, native Tauri 2 desktop packaging, and turnkey $0 deployment configs.

Requirements:
1. Pluggable Backup Engine (`client/src/backup/`):
   - Define a clean `BackupAdapter` interface: `init()`, `list(prefix)`, `upload(path, bytes)`, `download(path)`, `remove(path)`.
   - All backup files are encrypted inside `vault.worker.ts` using a dedicated **256-bit Backup Master Key** (generated as a 24-word recovery phrase OR derived from a user Backup Passphrase via `Argon2id`) + `XChaCha20-Poly1305`.
   - **Conflict-Free Append-Only Format:**
     - `keycheck.enc` (verifies recovery key/passphrase before restore)
     - `logs/<device_id>/<timestamp>_<seq>.enc` (tiny incremental encrypted message/contact deltas—each device ONLY writes to its own prefix so Phone & Laptop can NEVER overwrite or corrupt each other!)
     - `media/<blake2b_hash>.enc` (content-addressed encrypted media uploaded once, never duplicated)
     - Periodic compaction helper (merges old tiny logs into a single encrypted snapshot).
   - Implement **three adapters**:
     1. `OffAdapter` (default — zero cloud calls).
     2. `GoogleDriveAdapter` using ONLY the non-sensitive `https://www.googleapis.com/auth/drive.appdata` scope (direct browser/Tauri OAuth PKCE -> Drive REST v3 API; Wi-Fi/manual sync toggle; optional Texts-Only vs Texts+Media toggle).
     3. `LocalVaultAdapter` exporting/importing a single encrypted `.vault` archive via the native OS Share/Files API (enables $0 iCloud Drive backup on iOS and USB/Syncthing backup on laptops!).
2. Tauri 2.x Desktop Wrapper (`desktop/`):
   - Initialize minimal Tauri 2 project pointing `frontendDist` to `../client/dist` with proper CSP allowing WebSockets, WebRTC, WASM, and Google OAuth, plus OS keychain integration hook for the Local Storage Master Key.
3. Turnkey $0 Deployment Pack (`deploy/` & `docs/DEPLOY.md`):
   - Multi-stage minimal `Dockerfile` (scratch/distroless final image <15 MB).
   - `deploy/nullwire-relay.service` (`systemd` unit with `MemoryMax=512M`, `ReadOnlyPaths=/`, `ProtectSystem=strict`, `PrivateTmp=true` enforcing zero disk writes at the OS level!).
   - `deploy/Caddyfile` (auto-HTTPS + WSS reverse proxy with zero access logs).
   - `deploy/cloudflared-config.yml` (template for zero-port-forwarding home Raspberry Pi / old laptop hosting).
   - `docs/DEPLOY.md`: Concise step-by-step guide covering (a) Oracle Cloud Always Free (ARM/AMD VM + embedded Pion TURN), (b) Home Pi/Laptop + Cloudflare Tunnel + Cloudflare Free TURN, and (c) Google Cloud OAuth setup (`drive.appdata` + switching from Testing to Production to avoid 7-day token expiry).

Verification required:
- Unit tests proving conflict-free concurrent log generation from Device A & Device B + full clean restore into a brand-new empty DB + wrong passphrase rejection + plaintext-leak assertion on backup chunks.
- `cd server && go vet ./... && go test -race ./...`
- `cd client && pnpm typecheck && pnpm test && pnpm build`
- Update `PROGRESS.md` with final release checklist.
```

---

## Prompt R — Periodic Security, Privacy & Low-End Performance Audit (Run After Prompts 04, 07, and 10)

```text
Read AGENTS.md and PROGRESS.md. Perform a ruthless, read-and-fix engineering audit across the entire codebase before we move to the next milestone.

Audit Checklist (inspect actual source files, do not assume):
1. Zero-Disk Server Audit (`server/`):
   - Search for any `os.Create`, `os.WriteFile`, `os.OpenFile`, database imports, or HTTP logger middleware that logs IPs/keys/payloads. Remove or fix any violation.
   - Verify all RAM buffers enforce strict size/TTL caps and zero sensitive byte slices on ACK/eviction/shutdown.
2. Cryptography & Leakage Audit (`client/src/`):
   - Search for any `console.log`/`console.debug` referencing keys, nonces, passphrases, tokens, or message bodies.
   - Verify AEAD nonces are always freshly random 24B, AD binds headers/IDs, and skipped ratchet keys are capped.
   - Verify NO plaintext message body, filename, or contact display name is written unencrypted to SQLite, OPFS, IndexedDB, or `localStorage`.
   - Verify push payloads contain zero metadata.
3. Low-End Device Performance Audit (`client/`):
   - Verify zero `libsodium`, SQLite, or image compression imports leak onto the main UI thread bundle.
   - Verify all `URL.createObjectURL` calls have matching `URL.revokeObjectURL` cleanup.
   - Check Vite production bundle chunk sizes and identify any unnecessary heavy dependency.
   - Verify `Cross-Origin-Opener-Policy` is NOT blocking Google OAuth popups.
4. Concurrency & Edge-Case Audit:
   - Run `go test -race -count=3 ./...` and `pnpm test`.
   - Fix every real bug or edge case found, add regression tests for each fix, and append an Audit Report section to `PROGRESS.md`.
```