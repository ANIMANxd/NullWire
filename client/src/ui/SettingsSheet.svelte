<script lang="ts">
  import type { ChatStore, Theme } from '../state/chatStore.svelte';
  import { shortDeviceId } from '../state/contactCard';
  import Icon from './icons/Icon.svelte';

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
    }
  });

  const inputClass =
    'w-full rounded-md border border-outline bg-surface px-md py-sm font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none';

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
