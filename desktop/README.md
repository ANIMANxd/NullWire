# NullWire Desktop (Tauri 2)

A thin Tauri 2 wrapper around the NullWire PWA (`client/dist`). The
webview runs the exact same code as the browser build — vault worker
(libsodium + SQLite-WASM/opfs-sahpool), service worker precache,
WebSocket transport, WebRTC calls/files. The only native surface is
three keychain commands used through the existing `KeyringHook`
interface (`client/src/storage/keyVault.ts`, Prompt 04).

## Layout

```
desktop/
  README.md
  src-tauri/
    Cargo.toml            # tauri 2 + keyring 3
    build.rs
    tauri.conf.json       # frontendDist ../../client/dist, window, CSP, bundle
    src/main.rs           # entrypoint
    src/lib.rs            # run() + keychain_get/set/delete commands
    icons/                # generated PNG/ICO/ICNS (green “N” on #090A0C)
```

## Develop / build

Prerequisites: Rust (stable) + the Tauri 2 system dependencies for your
OS (see <https://v2.tauri.app/start/prerequisites/>), Node + pnpm.

```sh
# from repo root — install the Tauri CLI once:
cargo install tauri-cli --version "^2"

# dev (Vite on :5173 + desktop window):
cd desktop/src-tauri && cargo tauri dev

# release bundles (.msi/.dmg/.deb/.AppImage per host OS):
cd desktop/src-tauri && cargo tauri build
```

`beforeDevCommand`/`beforeBuildCommand` in `tauri.conf.json` run the
client's Vite scripts automatically. `frontendDist` points at
`../../client/dist` (override with `--config` merges per channel if
needed). The bundle identifier is `com.nullwire.messaging` — change it
to a domain you control before publishing signed builds.

## CSP

`app.security.csp` in `tauri.conf.json`:

- `default-src 'self'` — everything else locked down;
- `script-src 'self' 'wasm-unsafe-eval'` — libsodium/SQLite WASM in the
  vault worker (and `worker-src 'self' blob:` for module workers);
- `img/media/font: blob:/data:` — media object URLs and bundled fonts;
- `connect-src 'self' ipc: http://ipc.localhost https: ws: wss:` —
  Tauri IPC plus the user-configured relay (any host, ws/wss) and the
  Google Drive/OAuth/token endpoints (https);
- `frame-src https://accounts.google.com` — OAuth surfaces.

There are **no** COOP/COEP headers (the PWA deliberately avoids them so
Google OAuth popups keep working in browsers; the desktop webview
doesn't need them either thanks to the opfs-sahpool VFS).

## OS keychain hook (master-key custody)

`KeyringHook` (`loadMasterKey`/`storeMasterKey`/`deleteMasterKey`) is
the Prompt 04 integration point inside the vault worker: when a hook is
registered, master-key custody delegates to the OS keyring instead of
the IndexedDB WebCrypto wrap. The Rust commands exposed here are the
native half:

| Tauri command | Keyring call |
| :--- | :--- |
| `keychain_get(service, account)` | `Entry::new(...).get_password()` |
| `keychain_set(service, account, secret)` | `Entry::new(...).set_password(...)` |
| `keychain_delete(service, account)` | `Entry::new(...).delete_credential()` |

Wire-up status: the commands are implemented and registered; the
web-side hook adapter (calling them via `window.__TAURI__.core.invoke`
and passing the hook into the vault worker at init) is the remaining
integration step — until it lands, desktop builds use the same
IndexedDB passwordless wrap as the PWA (persisted in the webview
profile). Secrets passed to the keychain commands must be opaque
wrapped-key blobs (hex), never plaintext message data.

## Google Drive backup on desktop

Use the **Desktop app** OAuth client type with a loopback redirect
(`http://127.0.0.1:<port>`) per docs/DEPLOY.md §(c). The current
in-app flow is the browser PKCE redirect (web client ID via
`VITE_GOOGLE_DRIVE_CLIENT_ID`); loopback capture in the shell is a
documented follow-up. The locally exported `.vault` file works on
desktop unchanged (USB/Syncthing).

## Notes

- Service worker: the PWA registers its SW in the webview as in
  browsers; offline precache includes the vault worker + SQLite WASM.
- Push: desktop browsers/Tauri webviews rely on the same Web Push
  registration where the platform supports it; the app stays fully
  usable without notifications (Settings → Free Web Push Alerts).
- Code signing/notarization is left to release infrastructure
  (set `bundle.windows.*` / signing identities per Tauri docs before
  public distribution).
