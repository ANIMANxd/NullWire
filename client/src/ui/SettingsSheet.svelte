<script lang="ts">
  import type { ChatStore, Theme } from '../state/chatStore.svelte';
  import { shortDeviceId } from '../state/contactCard';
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
  const pushStatusText = $derived(
    store.pushState === 'on'
      ? 'On. A generic wake notification alerts you to new encrypted messages while offline — it never contains sender or message text.'
      : store.pushState === 'denied'
        ? 'Notifications are blocked for NullWire in your browser settings.'
        : store.pushState === 'unconfigured'
          ? 'Notifications are not configured in this build (missing VAPID public key).'
          : store.pushState === 'unsupported'
            ? 'This browser does not support web push notifications.'
            : 'Off. Enable a generic wake notification for new encrypted messages while offline — no sender or message text is ever included.',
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
      class="flex max-h-[94dvh] w-full flex-col gap-lg overflow-y-auto rounded-t-xl border border-outline bg-surface p-lg md:max-w-[28rem] md:rounded-xl"
      style="padding-bottom: max(env(safe-area-inset-bottom), 16px)"
      onsubmit={save}
    >
      <header class="flex items-center justify-between gap-sm">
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

      <section aria-label="Notifications" class="flex flex-col gap-xs rounded-md border border-outline bg-surface-elevated p-md">
        <div class="flex items-center justify-between gap-sm">
          <span class="inline-flex items-center gap-xs font-label text-label-md text-on-surface">
            <Icon name="bell" size={16} />
            <span>Notifications</span>
          </span>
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
        <span class="font-body text-body-sm text-on-surface-muted">{pushStatusText}</span>
        {#if pushNeedsHomeScreen}
          <span class="font-body text-body-sm text-warning">
            On iPhone/iPad: tap Share -> Add to Home Screen first to enable free notifications
          </span>
        {/if}
        {#if store.pushMessage !== null}
          <span role="alert" class="font-body text-body-sm text-danger">{store.pushMessage}</span>
        {/if}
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
