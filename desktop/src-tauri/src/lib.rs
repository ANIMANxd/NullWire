//! NullWire desktop shell (Tauri 2): a thin webview wrapper around
//! `client/dist` (PWA) plus OS-keychain commands for the Prompt 04
//! `KeyringHook` integration point.
//!
//! The webview runs the exact same code as the browser PWA — vault
//! worker (libsodium/SQLite-WASM), WebRTC, WebSocket transport, service
//! worker precache. The only native surface exposed to it is the
//! keychain get/set/delete trio below: the client stores its
//! Local Storage Master Key (or a wrap of it) in the OS keyring
//! (macOS Keychain / Windows Credential Manager / Linux Secret Service)
//! instead of IndexedDB when running on desktop. No other capabilities
//! are granted; all networking stays in the webview sandbox under the
//! CSP in tauri.conf.json.

/// Read a secret from the OS keychain. Returns None when unset.
#[tauri::command]
fn keychain_get(service: String, account: String) -> Result<Option<String>, String> {
    match keyring::Entry::new(&service, &account) {
        Ok(entry) => Ok(entry.get_password().ok()),
        Err(e) => Err(e.to_string()),
    }
}

/// Store/replace a secret in the OS keychain.
#[tauri::command]
fn keychain_set(service: String, account: String, secret: String) -> Result<(), String> {
    let entry = keyring::Entry::new(&service, &account).map_err(|e| e.to_string())?;
    entry.set_password(&secret).map_err(|e| e.to_string())
}

/// Delete a secret from the OS keychain (missing entry is not an error).
#[tauri::command]
fn keychain_delete(service: String, account: String) -> Result<(), String> {
    let entry = keyring::Entry::new(&service, &account).map_err(|e| e.to_string())?;
    match entry.delete_credential() {
        Ok(()) => Ok(()),
        Err(_) => Ok(()),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            keychain_get,
            keychain_set,
            keychain_delete
        ])
        .run(tauri::generate_context!())
        .expect("error while running NullWire desktop");
}
