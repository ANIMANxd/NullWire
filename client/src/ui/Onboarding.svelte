<script lang="ts">
  import { onMount } from 'svelte';

  import type { ChatStore } from '../state/chatStore.svelte';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
  }

  let { store }: Props = $props();

  let displayName = $state('');
  let serverUrl = $state('');

  // Seed the form once from any previously saved values.
  onMount(() => {
    displayName = store.displayName;
    serverUrl = store.serverUrl;
  });
  let inviteToken = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);

  const inputClass =
    'w-full rounded-md border border-outline bg-surface px-md py-sm font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none';
  const labelClass = 'font-label text-label-md text-on-surface';

  async function submit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    busy = true;
    error = null;
    try {
      await store.completeOnboarding({
        displayName,
        serverUrl,
        inviteTokenHex: inviteToken,
      });
    } catch (e) {
      error = e instanceof Error ? e.message : 'Could not connect. Check the relay address and try again.';
    } finally {
      busy = false;
    }
  }
</script>

<main class="flex h-full items-center justify-center overflow-y-auto bg-surface px-lg py-xl">
  <section
    aria-label="First-run setup"
    class="flex w-full max-w-[28rem] flex-col gap-lg rounded-xl border border-outline bg-surface-elevated p-xl"
  >
    <div class="flex flex-col items-center gap-md text-center">
      <div class="flex h-12 w-12 items-center justify-center rounded-full border border-outline-outgoing bg-primary-container">
        <Icon name="shield-check" size={24} class="text-primary" />
      </div>
      <div class="flex flex-col gap-xs">
        <h1 class="font-headline text-headline-lg tracking-tight text-on-surface">Welcome to NullWire</h1>
        <p class="font-body text-body-sm text-on-surface-muted">
          Private, zero-disk, end-to-end encrypted messaging for your circle. A fresh identity is
          generated on this device — keys never leave it.
        </p>
      </div>
    </div>

    <form class="flex flex-col gap-md" onsubmit={submit}>
      <div class="flex flex-col gap-xs">
        <label class={labelClass} for="onboarding-name">Display name</label>
        <input
          id="onboarding-name"
          class={inputClass}
          type="text"
          autocomplete="nickname"
          maxlength="40"
          placeholder="e.g. Kabir"
          bind:value={displayName}
          required
        />
      </div>
      <div class="flex flex-col gap-xs">
        <label class={labelClass} for="onboarding-relay">Relay server</label>
        <input
          id="onboarding-relay"
          class="{inputClass} font-mono tabular-nums"
          type="text"
          inputmode="url"
          placeholder="relay.example.com or 127.0.0.1:8080"
          bind:value={serverUrl}
          required
        />
        <span class="font-mono text-mono-sm text-on-surface-muted">ws:// or wss:// — /ws is added automatically</span>
      </div>
      <div class="flex flex-col gap-xs">
        <label class={labelClass} for="onboarding-invite">Admin invite token</label>
        <input
          id="onboarding-invite"
          class="{inputClass} font-mono tabular-nums"
          type="text"
          autocomplete="off"
          spellcheck="false"
          placeholder="64 hex characters from your admin"
          bind:value={inviteToken}
        />
        <span class="font-mono text-mono-sm text-on-surface-muted">
          Single-use. Used once at sign-in, never stored or shown again.
        </span>
      </div>

      {#if error !== null}
        <p role="alert" class="rounded-md border border-outline bg-surface p-md font-body text-body-sm text-danger">
          {error}
        </p>
      {/if}

      <button
        type="submit"
        disabled={busy}
        class="inline-flex min-h-[44px] w-full items-center justify-center gap-sm rounded-full bg-primary font-label text-label-md text-on-primary transition-opacity duration-state-change ease-state-change hover:opacity-95 active:scale-[0.98] disabled:opacity-50"
      >
        <Icon name="lock" size={16} />
        <span>{busy ? 'Connecting…' : 'Create identity & connect'}</span>
      </button>
    </form>

    <p class="text-center font-mono text-mono-sm text-on-surface-muted">
      KEYS GENERATED ON-DEVICE • ZERO SERVER STORAGE
    </p>
  </section>
</main>
