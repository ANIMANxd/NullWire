<script lang="ts">
  import type { ChatStore } from '../state/chatStore.svelte';
  import { shortDeviceId } from '../state/contactCard';
  import Icon from './icons/Icon.svelte';
  import RelayStatusPill from './RelayStatusPill.svelte';
  import SafetyNumberPanel from './SafetyNumberPanel.svelte';

  interface Props {
    store: ChatStore;
    onClose: () => void;
  }

  let { store, onClose }: Props = $props();

  let error = $state<string | null>(null);
  const active = $derived(store.activeConversation);

  function toggleVerified(verified: boolean): void {
    error = null;
    void store.setActiveVerified(verified).catch(() => {
      error = 'Could not save the verification state.';
    });
  }
</script>

<div class="flex flex-col gap-lg p-lg" style="padding-top: max(env(safe-area-inset-top), 16px)">
  <div class="flex items-center justify-between gap-sm">
    <h2 class="font-title text-title-md text-on-surface">Conversation</h2>
    <button
      type="button"
      aria-label="Close conversation info"
      onclick={onClose}
      class="inline-flex h-9 w-9 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors hover:bg-surface-card active:scale-95"
    >
      <Icon name="x" size={18} />
    </button>
  </div>

  <section aria-label="Encryption status" class="flex flex-col gap-sm">
    <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Encryption Status</h3>
    <div class="flex flex-col gap-md rounded-md border border-outline-outgoing bg-bubble-outgoing p-md">
      <div class="flex items-start gap-sm">
        <Icon name="shield-check" size={20} filled class="shrink-0 text-primary" />
        <div class="flex flex-col gap-xs">
          <span class="font-label text-label-md text-on-surface">Double Ratchet E2EE Active</span>
          <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">X25519 • XChaCha20-Poly1305</span>
        </div>
      </div>
      <div class="flex items-center justify-between gap-sm">
        <span class="font-mono text-mono-sm text-on-surface-muted">RELAY</span>
        <RelayStatusPill
          connected={store.isConnected}
          connecting={store.connection === 'connecting' || store.connection === 'authenticating'}
          rttMs={store.rttMs}
        />
      </div>
    </div>
  </section>

  <SafetyNumberPanel
    digits={store.activeSafetyDigits}
    verified={active?.verified ?? false}
    peerName={active?.title ?? 'this contact'}
    onToggleVerified={toggleVerified}
  />
  {#if error !== null}
    <p role="alert" class="font-body text-body-sm text-danger">{error}</p>
  {/if}

  <section aria-label="Peer device" class="flex flex-col gap-sm">
    <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Peer Device</h3>
    <div class="rounded-md border border-outline bg-surface-elevated p-md">
      <span class="font-mono text-mono-sm break-all text-on-surface-muted tabular-nums">
        {active !== undefined && active !== null ? shortDeviceId(active.peerDeviceIdHex) : '—'}
      </span>
      <p class="mt-sm font-body text-body-sm text-on-surface-muted">
        Messages are encrypted on your device, relayed as opaque ciphertext, and stored only in
        this encrypted vault.
      </p>
    </div>
  </section>
</div>
