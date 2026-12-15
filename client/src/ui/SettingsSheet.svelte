<script lang="ts">
  import type { ChatStore, Theme } from '../state/chatStore.svelte';
  import { shortDeviceId } from '../state/contactCard';
  import { formatBytes } from './format';
  import Icon from './icons/Icon.svelte';
  import QrCode from './QrCode.svelte';

  interface Props {
    open: boolean;
    store: ChatStore;
    onClose: () => void;
  }

  let { open, store, onClose }: Props = $props();

  let serverUrl = $state('');
  let inviteToken = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);

  // Re-seed fields from the store each time the sheet opens.
  $effect(() => {
    if (open) {
      serverUrl = store.serverUrl;
      inviteToken = '';
      error = null;
      store.pushMessage = null;
      // Detection only — this never requests notification permission.
      void store.refreshPushState();
      void store.refreshDeviceState();
      void store.refreshStorageEstimate();
      void store.refreshBackupPending();
    }
  });

  const pushOn = $derived(store.pushState === 'on');
  const pushNeedsHomeScreen = $derived(store.pushState === 'needs-home-screen');
  const pushSwitchDisabled = $derived(
    store.pushBusy ||
      store.pushState === 'unsupported' ||
      store.pushState === 'needs-home-screen' ||
      store.pushState === 'unconfigured' ||
      store.pushState === 'denied',
  );
  // Exact Push Status strings (Bug 5 diagnostics).
  const pushStatusText = $derived(
    store.pushState === 'on'
      ? 'Active'
      : store.pushState === 'denied'
        ? 'Permission blocked'
        : store.pushState === 'unconfigured'
          ? 'Relay VAPID keys not set'
          : store.pushState === 'unsupported'
            ? 'Service Worker unavailable'
            : store.pushState === 'needs-home-screen'
              ? 'Install to Home Screen first (iOS)'
              : 'Off',
  );

  /**
   * Called synchronously from the toggle's click handler so the
   * permission request stays inside the user gesture (iOS 16.4+).
   */
  async function togglePush(): Promise<void> {
    if (pushOn) {
      await store.disablePushNotifications();
    } else {
      await store.enablePushNotifications();
    }
  }

  // --- backup + storage (Prompt 10) ---
  let backupPassphrase = $state('');
  let createPassphrase = $state('');
  let backupMnemonic = $state('');
  let clearedNotice = $state<string | null>(null);

  const storagePercent = $derived(
    store.storageEstimate !== null && store.storageEstimate.quota > 0
      ? Math.min(100, Math.round((store.storageEstimate.usage / store.storageEstimate.quota) * 100))
      : 0,
  );
  const driveDeltaText = $derived(
    store.backupPendingBytes !== null
      ? `Last delta: ${formatBytes(store.backupPendingBytes)}${store.backupWifiOnly ? ' • Wi-Fi only' : ''}`
      : store.driveConfigured
        ? 'Not connected yet'
        : 'Not configured in this build',
  );

  async function clearCache(): Promise<void> {
    clearedNotice = null;
    try {
      const removed = await store.clearMediaCache();
      clearedNotice = removed > 0 ? `Cleared ${removed} cached media file(s).` : 'Media cache was already empty.';
    } catch {
      clearedNotice = 'Could not clear the media cache.';
    }
  }

  async function connectDrive(): Promise<void> {
    const url = await store.connectGoogleDrive();
    if (url !== null) window.location.href = url;
  }

  async function doSync(): Promise<void> {
    await store.syncBackup();
  }

  async function doRestore(): Promise<void> {
    const result = await store.restoreBackup();
    if (result !== null) window.location.reload();
  }

  async function doUnlock(): Promise<void> {
    if (backupPassphrase.trim().length > 0) {
      await store.unlockBackupWithPassphrase(backupPassphrase);
    } else if (backupMnemonic.trim().length > 0) {
      await store.unlockBackupWithMnemonic(backupMnemonic.trim());
    }
  }

  function downloadVault(): void {
    const bytes = store.downloadLocalVaultBytes();
    if (bytes === null) {
      clearedNotice = 'No .vault archive yet — run Sync now first.';
      return;
    }
    const url = URL.createObjectURL(new Blob([bytes as BlobPart], { type: 'application/octet-stream' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'nullwire-backup.vault';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    clearedNotice = 'Saved nullwire-backup.vault — keep it somewhere safe (iCloud Drive, USB…).';
  }

  async function onVaultFile(event: Event): Promise<void> {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (file === undefined) return;
    await store.loadLocalVaultBytes(new Uint8Array(await file.arrayBuffer()));
  }

  // --- linked devices (Prompt 09) ---
  let linkBusy = $state(false);
  let linkError = $state<string | null>(null);
  let linkNotice = $state<string | null>(null);
  let newDeviceLabel = $state('Laptop');
  let inboundRequest = $state('');
  let generatedTransfer = $state('');
  let generatedRequest = $state('');
  let inboundTransfer = $state('');

  function deviceIcon(label: string): 'laptop' | 'smartphone' {
    const l = label.toLowerCase();
    return l.includes('laptop') || l.includes('thinkpad') || l.includes('mac') || l.includes('desktop')
      ? 'laptop'
      : 'smartphone';
  }

  async function copyText(text: string): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      // Clipboard unavailable (insecure context): the text stays selectable.
    }
  }

  async function showLinkRequest(): Promise<void> {
    linkBusy = true;
    linkError = null;
    linkNotice = null;
    try {
      generatedRequest = await store.createLinkRequest(newDeviceLabel.trim() || undefined);
    } catch (e) {
      linkError = e instanceof Error ? e.message : 'Could not create a link request.';
    } finally {
      linkBusy = false;
    }
  }

  async function createTransfer(): Promise<void> {
    linkBusy = true;
    linkError = null;
    linkNotice = null;
    try {
      generatedTransfer = await store.createLinkTransfer(inboundRequest.trim());
      linkNotice = 'Transfer code created — give it to the new device (paste or file). It is sealed to that device only.';
    } catch (e) {
      linkError = e instanceof Error ? e.message : 'Could not create the link transfer.';
    } finally {
      linkBusy = false;
    }
  }

  async function installTransfer(): Promise<void> {
    linkBusy = true;
    linkError = null;
    linkNotice = null;
    try {
      const r = await store.installLinkTransfer(inboundTransfer.trim());
      linkNotice = `Linked to your account — imported ${r.contactsImported} contacts, ${r.conversationsImported} conversations, ${r.messagesImported} messages, ${r.groupsImported} groups.`;
      inboundTransfer = '';
    } catch (e) {
      linkError = e instanceof Error ? e.message : 'Could not install the link transfer.';
    } finally {
      linkBusy = false;
    }
  }

  async function revokeDevice(deviceIdHex: string): Promise<void> {
    linkBusy = true;
    linkError = null;
    linkNotice = null;
    try {
      await store.revokeOwnDevice(deviceIdHex);
      linkNotice = 'Device revoked — friends have been notified via encrypted directory update.';
    } catch (e) {
      linkError = e instanceof Error ? e.message : 'Could not revoke that device.';
    } finally {
      linkBusy = false;
    }
  }

  const inputClass =
    'w-full rounded-md border border-outline bg-surface px-md py-sm font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none';
  const codeClass =
    'w-full rounded-md border border-outline bg-surface px-md py-sm font-mono text-mono-sm text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none';

  async function save(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    error = null;
    try {
      await store.updateConnection({
        serverUrl,
        ...(inviteToken.trim().length > 0 ? { inviteTokenHex: inviteToken } : {}),
      });
      onClose();
    } catch (e) {
      error = e instanceof Error ? e.message : 'Could not save relay settings.';
    } finally {
      busy = false;
    }
  }

  function setTheme(theme: Theme): void {
    store.setTheme(theme);
  }
</script>

{#if open}
  <div
    class="fixed inset-0 z-50 flex items-end justify-center md:items-center"
    style="background: rgba(0,0,0,0.65)"
    role="dialog"
    aria-modal="true"
    aria-label="Settings"
  >
    <form
      class="flex max-h-[min(94dvh,calc(100dvh-env(safe-area-inset-top)))] [&>*]:shrink-0 w-full flex-col gap-lg overflow-y-auto rounded-t-xl border border-outline bg-surface p-lg md:max-w-[28rem] md:rounded-xl"
      style="padding-bottom: max(env(safe-area-inset-bottom), 16px)"
      onsubmit={save}
    >
      <header class="sticky -top-lg z-10 -my-lg flex items-center bg-surface py-lg justify-between gap-sm">
        <h2 class="font-headline text-headline-lg text-on-surface">Settings</h2>
        <button
          type="button"
          aria-label="Close settings"
          onclick={onClose}
          class="inline-flex h-9 w-9 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors hover:bg-surface-card active:scale-95"
        >
          <Icon name="x" size={18} />
        </button>
      </header>

      <section aria-label="This device" class="flex flex-col gap-xs rounded-md border border-outline bg-surface-elevated p-md">
        <span class="font-label text-label-md text-on-surface">{store.displayName || 'You'}</span>
        {#if store.own !== null}
          <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{shortDeviceId(store.own.deviceIdHex)}</span>
        {/if}
        <span class="font-body text-body-sm text-on-surface-muted">
          Identity keys live in the encrypted vault on this device.
        </span>
      </section>

      <section aria-label="Notifications & Network" class="flex flex-col gap-xs rounded-lg border border-outline bg-surface-elevated divide-y divide-outline-subtle">
        <div class="px-lg pt-lg pb-md">
          <h3 class="font-title text-title-md text-on-surface">Notifications &amp; Network</h3>
        </div>

        <div class="flex flex-col gap-xs px-lg py-md">
          <div class="flex items-center justify-between gap-md">
            <div class="flex flex-col gap-xs min-w-0">
              <span class="inline-flex items-center gap-xs font-body text-body-md text-on-surface">
                <Icon name="bell" size={16} />
                <span>Free Web Push Alerts</span>
              </span>
              <span class="font-body text-body-sm text-on-surface-muted">
                Generic wake alert only—zero sender or message metadata
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={pushOn}
              aria-label="Enable notifications"
              disabled={pushSwitchDisabled}
              onclick={() => void togglePush()}
              class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border border-outline transition-colors disabled:opacity-50 {pushOn
                ? 'bg-primary'
                : 'bg-surface-card'}"
            >
              <span
                class="inline-block h-4 w-4 rounded-full transition-transform {pushOn
                  ? 'translate-x-[24px] bg-on-primary'
                  : 'translate-x-[3px] bg-on-surface-muted'}"
              ></span>
            </button>
          </div>
          <span class="font-body text-body-sm text-on-surface-muted">
            Push Status: <span class="font-mono text-mono-sm tabular-nums">{pushStatusText}</span>
          </span>
          {#if pushOn}
            <button
              type="button"
              disabled={store.pushBusy}
              onclick={() => void store.sendTestPush()}
              class="inline-flex min-h-[40px] items-center justify-center gap-xs self-start rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface transition-colors hover:bg-surface-active-row active:scale-95 disabled:opacity-50"
            >
              <Icon name="bell" size={15} />
              <span>Send Test Push</span>
            </button>
          {/if}
          {#if pushNeedsHomeScreen}
            <span class="font-body text-body-sm text-warning">
              On iPhone/iPad: tap Share -> Add to Home Screen first to enable free notifications
            </span>
          {/if}
          {#if store.pushMessage !== null}
            <span role="alert" class="font-body text-body-sm text-danger">{store.pushMessage}</span>
          {/if}
        </div>

        <div class="flex items-center justify-between gap-sm px-lg py-md">
          <div class="flex min-w-0 flex-col gap-xs">
            <span class="font-body text-body-md text-on-surface">Relay Server</span>
            <span class="truncate font-mono text-mono-sm text-on-surface-muted tabular-nums">
              {store.serverUrl.length > 0 ? store.serverUrl : 'Not configured'}
            </span>
          </div>
          <div class="inline-flex shrink-0 items-center gap-xs rounded-full border border-outline bg-surface px-sm py-xs">
            {#if store.isConnected}
              <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-primary"></span>
              <span class="font-mono text-mono-sm text-primary tabular-nums">Connected</span>
            {:else if store.isConnecting}
              <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-warning"></span>
              <span class="font-mono text-mono-sm text-warning tabular-nums">Connecting</span>
            {:else}
              <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-on-surface-muted"></span>
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">Offline</span>
            {/if}
          </div>
        </div>

        <div class="flex flex-col gap-sm px-lg py-md">
          <div class="flex items-center justify-between gap-sm">
            <span class="font-body text-body-md text-on-surface">Local Storage Used</span>
            <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
              {store.storageEstimate !== null
                ? `${formatBytes(store.storageEstimate.usage)} encrypted in OPFS`
                : '— encrypted in OPFS'}
            </span>
          </div>
          <div
            class="h-1.5 w-full overflow-hidden rounded-full border border-outline-subtle bg-surface"
            role="progressbar"
            aria-valuenow={storagePercent}
            aria-valuemin={0}
            aria-valuemax={100}
            aria-label="Local OPFS encrypted storage"
          >
            <div class="h-full rounded-full bg-primary" style="width: {Math.max(2, storagePercent)}%"></div>
          </div>
          <div class="pt-xs">
            <button
              type="button"
              onclick={() => void clearCache()}
              class="w-full min-h-[40px] rounded-full border border-outline bg-surface font-label text-label-md text-on-surface transition-colors hover:bg-surface-card active:scale-95"
            >
              <span>Clear Media Cache</span>
            </button>
          </div>
          {#if clearedNotice !== null}
            <span class="font-body text-body-sm text-on-surface-muted">{clearedNotice}</span>
          {/if}
        </div>
      </section>

      <section aria-label="Linked Devices" class="flex flex-col gap-md rounded-lg border border-outline bg-surface-elevated p-md">
        <div class="flex flex-col gap-xs">
          <h3 class="font-title text-title-md text-on-surface">Linked Devices (Multi-Device)</h3>
          <span class="font-body text-body-sm text-on-surface-muted">
            One account across phone and laptop. New devices are linked with a signed certificate —
            your User master key never leaves this primary device.
          </span>
        </div>

        <ul class="divide-y divide-outline-subtle rounded-md border border-outline bg-surface">
          {#each store.ownDevices as device (device.deviceIdHex)}
            <li class="flex min-h-[56px] items-center justify-between gap-sm px-md py-sm">
              <span class="flex min-w-0 items-center gap-md">
                <Icon name={deviceIcon(device.label)} size={20} class="shrink-0 text-on-surface-muted" />
                <span class="flex min-w-0 flex-col">
                  <span class="truncate font-body text-body-md text-on-surface">
                    {device.label}{device.isThisDevice ? ' (this device)' : ''}
                  </span>
                  <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                    {shortDeviceId(device.deviceIdHex)}
                  </span>
                </span>
              </span>
              {#if device.revoked}
                <span class="inline-flex shrink-0 items-center rounded-full border border-outline bg-surface-card px-sm py-xs font-mono text-mono-sm text-danger">
                  Revoked
                </span>
              {:else if device.isThisDevice}
                <span class="inline-flex shrink-0 items-center rounded-full border border-outline-outgoing bg-primary-container px-sm py-xs font-mono text-mono-sm text-primary">
                  Active
                </span>
              {:else}
                <span class="flex shrink-0 items-center gap-xs">
                  <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">Verified</span>
                  {#if store.deviceDirectory?.hasOwnUserPrivateKey}
                    <button
                      type="button"
                      disabled={linkBusy}
                      onclick={() => void revokeDevice(device.deviceIdHex)}
                      class="font-label text-label-sm text-danger active:scale-95 disabled:opacity-50"
                    >
                      Revoke
                    </button>
                  {/if}
                </span>
              {/if}
            </li>
          {:else}
            <li class="px-md py-sm font-body text-body-sm text-on-surface-muted">No linked devices yet.</li>
          {/each}
        </ul>

        <div class="flex flex-col gap-xs border-t border-outline-subtle pt-md">
          <span class="font-label text-label-md text-on-surface">Link this device to my account</span>
          <span class="font-body text-body-sm text-on-surface-muted">
            Show this code on the new device, then paste the transfer your other device creates.
          </span>
          <div class="flex flex-col gap-xs">
            <label class="font-label text-label-sm text-on-surface-muted" for="settings-link-label">Device label</label>
            <input id="settings-link-label" class={inputClass} type="text" maxlength="40" bind:value={newDeviceLabel} />
          </div>
          <button
            type="button"
            disabled={linkBusy}
            onclick={() => void showLinkRequest()}
            class="inline-flex min-h-[40px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98] disabled:opacity-50"
          >
            <Icon name="qr" size={16} />
            <span>Show my link request</span>
          </button>
          {#if generatedRequest.length > 0}
            <QrCode text={generatedRequest} label="NullWire link request QR code" />
            <textarea class="{codeClass} break-all" rows="3" readonly value={generatedRequest} aria-label="Your link request code"></textarea>
            <button
              type="button"
              onclick={() => void copyText(generatedRequest)}
              class="inline-flex min-h-[36px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98]"
            >
              <Icon name="copy" size={14} />
              <span>Copy request</span>
            </button>
          {/if}
          <textarea
            class="{codeClass} break-all"
            rows="3"
            placeholder="Paste the link transfer from your other device…"
            bind:value={inboundTransfer}
            aria-label="Link transfer code"
          ></textarea>
          <button
            type="button"
            disabled={linkBusy || inboundTransfer.trim().length === 0}
            onclick={() => void installTransfer()}
            class="inline-flex min-h-[40px] items-center justify-center gap-xs rounded-full bg-primary px-md font-label text-label-md text-on-primary active:scale-[0.98] disabled:opacity-50"
          >
            <Icon name="check" size={16} />
            <span>Install link</span>
          </button>
        </div>

        <div class="flex flex-col gap-xs border-t border-outline-subtle pt-md">
          <span class="font-label text-label-md text-on-surface">Link a new device</span>
          <span class="font-body text-body-sm text-on-surface-muted">
            Paste the new device's link request. The transfer (certificate, contacts, groups and
            recent text history) is sealed to that device — the relay never sees it.
          </span>
          <textarea
            class="{codeClass} break-all"
            rows="3"
            placeholder="Paste link request (nullwire://link/v1/…)"
            bind:value={inboundRequest}
            aria-label="New device link request"
          ></textarea>
          <button
            type="button"
            disabled={linkBusy || inboundRequest.trim().length === 0}
            onclick={() => void createTransfer()}
            class="inline-flex min-h-[40px] items-center justify-center gap-xs rounded-full bg-primary px-md font-label text-label-md text-on-primary active:scale-[0.98] disabled:opacity-50"
          >
            <Icon name="qr" size={16} />
            <span>Create transfer code</span>
          </button>
          {#if generatedTransfer.length > 0}
            <textarea class="{codeClass} break-all" rows="4" readonly value={generatedTransfer} aria-label="Link transfer code to give to the new device"></textarea>
            <button
              type="button"
              onclick={() => void copyText(generatedTransfer)}
              class="inline-flex min-h-[36px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98]"
            >
              <Icon name="copy" size={14} />
              <span>Copy transfer</span>
            </button>
          {/if}
        </div>

        {#if linkNotice !== null}
          <p class="font-body text-body-sm text-primary">{linkNotice}</p>
        {/if}
        {#if linkError !== null}
          <p role="alert" class="font-body text-body-sm text-danger">{linkError}</p>
        {/if}
      </section>

      <section aria-labelledby="heading-backup" class="flex flex-col gap-md rounded-lg border border-outline bg-surface-elevated p-lg">
        <div class="flex flex-col gap-xs">
          <h3 id="heading-backup" class="font-title text-title-md text-on-surface">Optional Encrypted Backup (Zero-Knowledge)</h3>
          <p class="font-body text-body-sm text-on-surface-muted">
            Encrypted with XChaCha20 on your device before leaving. Your server stores nothing.
          </p>
        </div>

        <div role="radiogroup" aria-label="Encrypted backup destination" class="flex flex-col gap-sm">
          <button
            type="button"
            role="radio"
            aria-checked={store.backupMode === 'off'}
            onclick={() => void store.setBackupMode('off')}
            class="w-full rounded-md px-md py-md flex items-center justify-between gap-sm text-left transition-colors {store.backupMode === 'off'
              ? 'border border-primary bg-surface-card'
              : 'border border-outline bg-surface hover:border-on-surface-muted'}"
          >
            <span class="font-body text-body-md text-on-surface">Off (Local Only)</span>
            <span
              class="shrink-0 rounded-full {store.backupMode === 'off'
                ? 'h-4 w-4 border-4 border-primary bg-surface'
                : 'h-4 w-4 border border-outline'}"
            ></span>
          </button>

          <button
            type="button"
            role="radio"
            aria-checked={store.backupMode === 'drive'}
            onclick={() => void store.setBackupMode('drive')}
            class="w-full rounded-md px-md py-md flex items-center justify-between gap-sm text-left transition-colors {store.backupMode === 'drive'
              ? 'border border-primary bg-surface-card'
              : 'border border-outline bg-surface hover:border-on-surface-muted'}"
          >
            <div class="flex min-w-0 flex-col gap-xs">
              <span class="font-body text-body-md text-on-surface">Google Drive (App Data)</span>
              <div class="flex items-center gap-xs">
                <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-primary"></span>
                <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{driveDeltaText}</span>
              </div>
            </div>
            <span
              class="shrink-0 rounded-full {store.backupMode === 'drive'
                ? 'h-4 w-4 border-4 border-primary bg-surface'
                : 'h-4 w-4 border border-outline'}"
            ></span>
          </button>

          <button
            type="button"
            role="radio"
            aria-checked={store.backupMode === 'local'}
            onclick={() => void store.setBackupMode('local')}
            class="w-full rounded-md px-md py-md flex items-center justify-between gap-sm text-left transition-colors {store.backupMode === 'local'
              ? 'border border-primary bg-surface-card'
              : 'border border-outline bg-surface hover:border-on-surface-muted'}"
          >
            <div class="flex min-w-0 flex-col gap-xs">
              <span class="font-body text-body-md text-on-surface">Local .vault File</span>
              <span class="font-body text-body-sm text-on-surface-muted">Save to iCloud Drive or USB</span>
            </div>
            <span
              class="shrink-0 rounded-full {store.backupMode === 'local'
                ? 'h-4 w-4 border-4 border-primary bg-surface'
                : 'h-4 w-4 border border-outline'}"
            ></span>
          </button>
        </div>

        <div class="divide-y divide-outline-subtle border-t border-outline-subtle pt-xs">
          <div class="flex min-h-[48px] items-center justify-between gap-md py-md">
            <span class="font-body text-body-md text-on-surface">Wi-Fi Only Sync</span>
            <button
              type="button"
              role="switch"
              aria-checked={store.backupWifiOnly}
              aria-label="Wi-Fi Only Sync"
              onclick={() => void store.setBackupWifiOnly(!store.backupWifiOnly)}
              class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full p-0.5 transition-colors {store.backupWifiOnly
                ? 'bg-primary'
                : 'border border-outline bg-surface'}"
            >
              <span
                class="inline-block h-5 w-5 rounded-full transition-transform {store.backupWifiOnly
                  ? 'translate-x-5 bg-on-primary'
                  : 'translate-x-0 bg-on-surface-muted'}"
              ></span>
            </button>
          </div>
          <div class="flex min-h-[48px] items-center justify-between gap-md py-md">
            <div class="flex min-w-0 flex-col gap-xs">
              <span class="font-body text-body-md text-on-surface">Include Media (Images/Voice)</span>
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                {store.backupIncludeMedia ? 'ON — Texts + Media' : 'OFF — Texts Only'}
              </span>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={store.backupIncludeMedia}
              aria-label="Include Media (Images/Voice)"
              onclick={() => void store.setBackupIncludeMedia(!store.backupIncludeMedia)}
              class="relative inline-flex h-6 w-11 shrink-0 items-center rounded-full p-0.5 transition-colors {store.backupIncludeMedia
                ? 'bg-primary'
                : 'border border-outline bg-surface'}"
            >
              <span
                class="inline-block h-5 w-5 rounded-full transition-transform {store.backupIncludeMedia
                  ? 'translate-x-5 bg-on-primary'
                  : 'translate-x-0 bg-on-surface-muted'}"
              ></span>
            </button>
          </div>
        </div>

        <button
          type="button"
          disabled={!store.backupHasKey || store.backupKeyMode !== 'entropy'}
          onclick={() => void store.viewRecoveryPhrase()}
          class="inline-flex min-h-[44px] w-full items-center justify-center gap-xs rounded-full border border-outline bg-surface-card font-label text-label-md text-on-surface transition-colors hover:border-on-surface-muted active:scale-95 disabled:opacity-50"
        >
          <Icon name="key" size={16} class="shrink-0 text-primary" />
          <span>View 24-Word Recovery Key</span>
        </button>
        {#if store.recoveryPhrase !== null}
          <div class="flex flex-col gap-xs">
            <textarea
              class="{codeClass} break-all"
              rows="4"
              readonly
              value={store.recoveryPhrase}
              aria-label="Your 24-word recovery phrase"
            ></textarea>
            <span role="alert" class="font-body text-body-sm text-warning">
              Write these 24 words down somewhere safe. Anyone with them can restore your backup — NullWire can never recover them for you.
            </span>
          </div>
        {/if}

        {#if !store.backupHasKey}
          <div class="flex flex-col gap-xs border-t border-outline-subtle pt-md">
            <span class="font-label text-label-md text-on-surface">Unlock an existing backup</span>
            <span class="font-body text-body-sm text-on-surface-muted">
              On a new device: load the destination first (connect Drive or import a .vault file),
              then unlock with the passphrase or recovery phrase it was created with.
            </span>
            <input
              class={inputClass}
              type="password"
              autocomplete="off"
              placeholder="Backup passphrase"
              bind:value={backupPassphrase}
            />
            <textarea
              class="{codeClass} break-all"
              rows="3"
              placeholder="…or paste your 24-word recovery phrase"
              bind:value={backupMnemonic}
              aria-label="Recovery phrase"
            ></textarea>
            <button
              type="button"
              disabled={store.backupBusy}
              onclick={() => void doUnlock()}
              class="inline-flex min-h-[40px] items-center justify-center rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98] disabled:opacity-50"
            >
              <span>Unlock backup</span>
            </button>
          </div>

          <div class="flex flex-col gap-xs border-t border-outline-subtle pt-md">
            <span class="font-label text-label-md text-on-surface">Create a backup key</span>
            <button
              type="button"
              disabled={store.backupBusy}
              onclick={() => void store.createBackupPhrase()}
              class="inline-flex min-h-[40px] items-center justify-center rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98] disabled:opacity-50"
            >
              <Icon name="key" size={16} class="shrink-0 text-primary" />
              <span>Generate recovery phrase</span>
            </button>
            <input
              class={inputClass}
              type="password"
              autocomplete="off"
              placeholder="New backup passphrase (8+ characters)"
              bind:value={createPassphrase}
            />
            <button
              type="button"
              disabled={store.backupBusy || createPassphrase.length < 8}
              onclick={() => void store.createBackupPassphrase(createPassphrase)}
              class="inline-flex min-h-[40px] items-center justify-center rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98] disabled:opacity-50"
            >
              <span>Create with passphrase</span>
            </button>
          </div>
        {/if}

        {#if store.backupMode === 'drive'}
          <div class="flex flex-col gap-xs border-t border-outline-subtle pt-md">
            {#if !store.driveConnected}
              <button
                type="button"
                disabled={store.backupBusy || !store.driveConfigured}
                onclick={() => void connectDrive()}
                class="inline-flex min-h-[40px] items-center justify-center rounded-full bg-primary px-md font-label text-label-md text-on-primary active:scale-[0.98] disabled:opacity-50"
              >
                <span>Connect Google Drive</span>
              </button>
              {#if !store.driveConfigured}
                <span class="font-body text-body-sm text-on-surface-muted">
                  This build has no Google client ID configured (VITE_GOOGLE_DRIVE_CLIENT_ID) — see docs/DEPLOY.md.
                </span>
              {/if}
            {:else}
              <span class="font-body text-body-sm text-on-surface-muted">
                Connected — files live in Drive's hidden appDataFolder only.
              </span>
            {/if}
          </div>
        {/if}

        {#if store.backupMode === 'local'}
          <div class="flex flex-col gap-xs border-t border-outline-subtle pt-md">
            <label
              class="inline-flex min-h-[40px] cursor-pointer items-center justify-center rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98]"
            >
              <span>Import .vault file</span>
              <input
                type="file"
                accept=".vault,application/octet-stream"
                class="sr-only"
                aria-label="Import .vault file"
                onchange={onVaultFile}
              />
            </label>
            <button
              type="button"
              onclick={downloadVault}
              class="inline-flex min-h-[40px] items-center justify-center rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98]"
            >
              <span>Download .vault</span>
            </button>
          </div>
        {/if}

        {#if store.backupMode !== 'off'}
          <div class="flex flex-col gap-xs border-t border-outline-subtle pt-md">
            <button
              type="button"
              disabled={store.backupBusy || !store.backupHasKey}
              onclick={() => void doSync()}
              class="inline-flex min-h-[40px] items-center justify-center rounded-full bg-primary px-md font-label text-label-md text-on-primary active:scale-[0.98] disabled:opacity-50"
            >
              <Icon name="check" size={16} />
              <span>{store.backupBusy ? 'Working…' : 'Sync now'}</span>
            </button>
            <button
              type="button"
              disabled={store.backupBusy || !store.backupHasKey}
              onclick={() => void doRestore()}
              class="inline-flex min-h-[40px] items-center justify-center rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98] disabled:opacity-50"
            >
              <span>Restore from backup</span>
            </button>
            <span class="font-body text-body-sm text-on-surface-muted">
              Restore replaces this vault's data with the backup (reloads the app afterwards).
            </span>
          </div>
        {/if}

        {#if store.backupNotice !== null}
          <p class="font-body text-body-sm text-primary">{store.backupNotice}</p>
        {/if}
        {#if store.backupError !== null}
          <p role="alert" class="font-body text-body-sm text-danger">{store.backupError}</p>
        {/if}
      </section>

      <div class="flex flex-col gap-xs">
        <label class="font-label text-label-md text-on-surface" for="settings-relay">Relay server</label>
        <input
          id="settings-relay"
          class="{inputClass} font-mono tabular-nums"
          type="text"
          inputmode="url"
          placeholder="relay.example.com or 127.0.0.1:8080"
          bind:value={serverUrl}
          required
        />
      </div>
      <div class="flex flex-col gap-xs">
        <label class="font-label text-label-md text-on-surface" for="settings-invite">Admin invite token (optional)</label>
        <input
          id="settings-invite"
          class="{inputClass} font-mono tabular-nums"
          type="text"
          autocomplete="off"
          spellcheck="false"
          placeholder="Only needed after a relay restart"
          bind:value={inviteToken}
        />
        <span class="font-mono text-mono-sm text-on-surface-muted">Saved relay settings reconnect immediately.</span>
      </div>

      <div class="flex flex-col gap-xs">
        <span class="font-label text-label-md text-on-surface" id="settings-theme-label">Theme</span>
        <div role="group" aria-labelledby="settings-theme-label" class="grid grid-cols-2 gap-xs rounded-full border border-outline bg-surface-elevated p-xs">
          <button
            type="button"
            aria-pressed={store.theme === 'dark'}
            onclick={() => setTheme('dark')}
            class="inline-flex min-h-10 items-center justify-center gap-xs rounded-full font-label text-label-md {store.theme === 'dark'
              ? 'bg-surface-segment-active text-on-surface'
              : 'text-on-surface-muted hover:text-on-surface'}"
          >
            <Icon name="moon" size={16} />
            <span>Dark</span>
          </button>
          <button
            type="button"
            aria-pressed={store.theme === 'light'}
            onclick={() => setTheme('light')}
            class="inline-flex min-h-10 items-center justify-center gap-xs rounded-full font-label text-label-md {store.theme === 'light'
              ? 'bg-surface-segment-active text-on-surface'
              : 'text-on-surface-muted hover:text-on-surface'}"
          >
            <Icon name="sun" size={16} />
            <span>Light</span>
          </button>
        </div>
      </div>

      {#if error !== null}
        <p role="alert" class="font-body text-body-sm text-danger">{error}</p>
      {/if}

      <button
        type="submit"
        disabled={busy}
        class="inline-flex min-h-[44px] w-full items-center justify-center gap-xs rounded-full bg-primary font-label text-label-md text-on-primary active:scale-[0.98] disabled:opacity-50"
      >
        <Icon name="check" size={16} />
        <span>{busy ? 'Reconnecting…' : 'Save & reconnect'}</span>
      </button>
    </form>
  </div>
{/if}
