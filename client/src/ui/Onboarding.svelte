<script lang="ts">
  import { onMount } from 'svelte';

  import type { ChatStore } from '../state/chatStore.svelte';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
    pendingContact: string;
  }

  let { store, pendingContact }: Props = $props();

  let linkCopied = $state(false);
  let manualCopy = $state(false);

  async function copyPendingLink(): Promise<void> {
    try {
      await navigator.clipboard.writeText(pendingContact);
      linkCopied = true;
    } catch {
      manualCopy = true;
    }
  }

  let displayName = $state('');
  let serverUrl = $state('');

  // Seed the form once from any previously saved values; brand-new
  // visitors served from this origin (e.g. *.workers.dev) default to
  // this origin's relay so only a name + invite token are needed.
  onMount(() => {
    displayName = store.displayName;
    serverUrl =
      store.serverUrl ||
      `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws`;
  });
  let inviteToken = $state('');
  let busy = $state(false);
  let error = $state<string | null>(null);

  const inputClass =
    'w-full rounded-md border border-outline bg-surface px-md py-sm font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none';
  const labelClass = 'font-label text-label-md text-on-surface';

  // Link-an-existing-account mode (Prompt 09): paste the sealed transfer
  // from your other device instead of creating a fresh identity.
  let linkMode = $state(false);
  let transferText = $state('');
  let linkInvite = $state('');
  let linkBusy = $state(false);
  let linkError = $state<string | null>(null);

  async function submitLink(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    linkBusy = true;
    linkError = null;
    try {
      await store.completeOnboardingWithLink({
        transferText: transferText.trim(),
        ...(linkInvite.trim().length > 0 ? { inviteTokenHex: linkInvite } : {}),
      });
    } catch (e) {
      linkError = e instanceof Error ? e.message : 'Could not link this device. Check the transfer code and try again.';
    } finally {
      linkBusy = false;
    }
  }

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
    class="my-auto flex w-full max-w-[28rem] flex-col gap-lg rounded-xl border border-outline bg-surface-elevated p-xl"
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

    {#if pendingContact}
      <section class="flex flex-col gap-sm rounded-md bg-primary-container p-md font-body text-body-sm text-on-primary-container">
        <p>Finish setup to open your friend’s chat. New devices still need a relay invite.</p>
        <p>Already use NullWire? Open this link in the browser where you set it up.</p>
        <button type="button" class="min-h-10 rounded-full border border-outline-outgoing font-label text-label-md"
          onclick={() => void copyPendingLink()}>{linkCopied ? 'Link copied' : 'Copy contact link'}</button>
        {#if manualCopy}
          <textarea class={inputClass} rows="2" readonly aria-label="Contact link" value={pendingContact}
            onfocus={(event) => event.currentTarget.select()}></textarea>
        {/if}
      </section>
    {/if}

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

    <div class="flex flex-col gap-md border-t border-outline pt-md">
      {#if !linkMode}
        <button
          type="button"
          onclick={() => (linkMode = true)}
          class="inline-flex min-h-[40px] w-full items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-[0.98]"
        >
          <Icon name="laptop" size={16} />
          <span>Link an existing device instead</span>
        </button>
      {:else}
        <form class="flex flex-col gap-md" onsubmit={submitLink}>
          <div class="flex flex-col gap-xs">
            <span class={labelClass}>Link transfer from your other device</span>
            <textarea
              class="{inputClass} font-mono text-mono-sm break-all"
              rows="4"
              placeholder="Paste the sealed link transfer (nullwire://link-transfer/v1/…)"
              bind:value={transferText}
              required
            ></textarea>
            <span class="font-body text-body-sm text-on-surface-muted">
              Contacts, groups and recent text history arrive sealed to this device. Relay
              address is carried over from your other device; add an invite token only if this
              device key is not admitted by the relay yet.
            </span>
          </div>
          <div class="flex flex-col gap-xs">
            <label class={labelClass} for="onboarding-link-invite">Admin invite token (optional)</label>
            <input
              id="onboarding-link-invite"
              class="{inputClass} font-mono tabular-nums"
              type="text"
              autocomplete="off"
              spellcheck="false"
              placeholder="64 hex characters, only if needed"
              bind:value={linkInvite}
            />
          </div>
          {#if linkError !== null}
            <p role="alert" class="rounded-md border border-outline bg-surface p-md font-body text-body-sm text-danger">
              {linkError}
            </p>
          {/if}
          <button
            type="submit"
            disabled={linkBusy || transferText.trim().length === 0}
            class="inline-flex min-h-[44px] w-full items-center justify-center gap-sm rounded-full bg-primary font-label text-label-md text-on-primary transition-opacity duration-state-change ease-state-change hover:opacity-95 active:scale-[0.98] disabled:opacity-50"
          >
            <Icon name="laptop" size={16} />
            <span>{linkBusy ? 'Linking…' : 'Link & connect'}</span>
          </button>
          <button
            type="button"
            onclick={() => (linkMode = false)}
            class="font-label text-label-md text-on-surface-muted active:scale-95"
          >
            Create a fresh identity instead
          </button>
        </form>
      {/if}
    </div>

    <p class="text-center font-mono text-mono-sm text-on-surface-muted">
      KEYS GENERATED ON-DEVICE • ZERO SERVER STORAGE
    </p>
  </section>
</main>
