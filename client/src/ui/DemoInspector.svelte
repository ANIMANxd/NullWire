<script lang="ts">
  import { DEMO_MEDIA } from '../demo/demoMedia';
  import type { DemoStore } from '../demo/demoStore.svelte';
  import { memberColorClass } from './format';
  import Icon from './icons/Icon.svelte';
  import SafetyNumberPanel from './SafetyNumberPanel.svelte';

  interface Props {
    store: DemoStore;
  }

  let { store }: Props = $props();

  const active = $derived(store.activeConversation());
  const sharedImages = $derived.by(() => {
    const out: Array<{ id: string; mediaKey: string }> = [];
    const seen = new Set<string>();
    for (const msg of active?.messages ?? []) {
      if (msg.kind !== 'image' || msg.mediaKey === undefined || seen.has(msg.mediaKey)) continue;
      seen.add(msg.mediaKey);
      out.push({ id: msg.id, mediaKey: msg.mediaKey });
      if (out.length >= 6) break;
    }
    return out;
  });

  function setVerified(verified: boolean): void {
    if (active !== null) active.verified = verified;
  }
</script>

{#if active !== null}
  <div class="flex min-h-0 flex-1 flex-col gap-lg overflow-y-auto p-lg [&>*]:shrink-0" style="padding-bottom: max(env(safe-area-inset-bottom), 16px)">
    <div class="sticky top-0 z-10 flex items-center justify-between gap-sm bg-surface-sidebar py-xs">
      <h2 class="font-title text-title-md text-on-surface">Demo conversation info</h2>
      <button
        type="button"
        aria-label="Close conversation info"
        onclick={() => store.toggleInspector()}
        class="inline-flex h-9 w-9 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors hover:bg-surface-card active:scale-95"
      >
        <Icon name="x" size={18} />
      </button>
    </div>

    <section aria-label="Encryption and demo status" class="flex flex-col gap-sm">
      <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Encryption &amp; demo status</h3>
      <div class="flex flex-col gap-md rounded-md border border-outline bg-surface-elevated p-md">
        <div class="flex items-start gap-sm">
          <Icon name="shield-check" size={20} filled class="shrink-0 text-primary" />
          <div class="flex flex-col gap-xs">
            <span class="font-label text-label-md text-on-surface">Production uses Double Ratchet E2EE</span>
            <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">X25519 • XChaCha20-Poly1305</span>
            {#if active.kind === 'group'}
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">Client Fan-Out E2EE in the real app</span>
            {/if}
          </div>
        </div>
        <div class="flex items-start gap-sm rounded-sm border border-outline-outgoing bg-surface-card p-sm">
          <Icon name="info" size={16} class="mt-0.5 shrink-0 text-warning" />
          <p class="font-body text-body-sm text-on-surface-muted">
            This conversation is simulated for the demo. These messages are not encrypted and are never sent to the relay or stored on disk.
          </p>
        </div>
        <div class="flex items-center justify-between gap-sm">
          <span class="font-mono text-mono-sm text-on-surface-muted">RELAY</span>
          <span class="inline-flex items-center gap-xs rounded-sm border border-outline bg-surface-elevated px-sm py-xs font-mono text-mono-sm text-on-surface-muted tabular-nums">
            <span class="h-1.5 w-1.5 rounded-full bg-warning"></span>
            DEMO — NOT CONNECTED
          </span>
        </div>
      </div>
    </section>

    {#if active.kind === 'group'}
      <section aria-label="Sample members" class="flex flex-col gap-sm">
        <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">
          Members ({active.members.length}) — sample group
        </h3>
        <ul class="divide-y divide-outline-subtle rounded-md border border-outline bg-bubble-incoming">
          {#each active.members as member, idx (member.id)}
            {@const isOwn = member.id === 'me'}
            <li class="flex items-center justify-between gap-sm px-md py-sm">
              <span class="flex min-w-0 items-center gap-xs">
                <span class="truncate font-body text-body-sm {memberColorClass(idx)}">
                  {member.name}{isOwn ? ' (You)' : ''}
                </span>
                {#if isOwn || active.verified}
                  <Icon name="shield-check" size={14} filled class="shrink-0 text-primary" />
                {/if}
              </span>
              <span class="shrink-0 font-mono text-mono-sm text-on-surface-muted tabular-nums">
                {member.deviceCount} {member.deviceCount === 1 ? 'device' : 'devices'}
              </span>
            </li>
          {/each}
        </ul>
        <p class="font-body text-body-sm text-on-surface-muted">
          Fictional members for demonstration only. No invitations, keys, or group state are created.
        </p>
      </section>
    {:else}
      <section aria-label="Sample contact" class="flex flex-col gap-sm">
        <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Contact</h3>
        <div class="flex flex-col gap-xs rounded-md border border-outline bg-surface-elevated p-md">
          <span class="min-w-0 truncate font-title text-title-md text-on-surface">{active.title}</span>
          <span class="font-mono text-mono-sm break-all text-on-surface-muted tabular-nums">Sample device ID: {active.sampleDeviceId.slice(0, 16)}…</span>
          <span class="font-body text-body-sm text-on-surface-muted">
            Fictional sample contact — no real identity key or vault record is used.
          </span>
        </div>
      </section>
    {/if}

    <div class="flex flex-col gap-xs">
      <SafetyNumberPanel
        digits={active.safetyDigits}
        verified={active.verified}
        peerName={active.title}
        onToggleVerified={setVerified}
      />
      <p class="rounded-md border border-outline bg-surface p-sm font-mono text-mono-sm text-on-surface-muted">
        Illustrative sample only — generated from a fictional demo seed, not real device keys.
      </p>
    </div>

    <section aria-label="Shared demo media" class="flex flex-col gap-sm">
      <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Sample media</h3>
      {#if sharedImages.length === 0}
        <p class="font-body text-body-sm text-on-surface-muted">No sample photos in this conversation yet.</p>
      {:else}
        <div class="grid grid-cols-3 gap-xs">
          {#each sharedImages as item (item.id)}
            {@const asset = DEMO_MEDIA[item.mediaKey]}
            {#if asset !== undefined}
              <button
                type="button"
                aria-label="Preview sample image {asset.name}"
                onclick={() => store.openImageLightbox(asset.key)}
                class="aspect-square overflow-hidden rounded-sm border border-outline focus-visible:outline-2 focus-visible:outline-primary"
              >
                <img src={asset.src} alt={asset.alt} class="h-full w-full object-cover" loading="lazy" />
              </button>
            {/if}
          {/each}
        </div>
      {/if}
    </section>

    <section aria-label="Sample device" class="flex flex-col gap-sm">
      <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Demo isolation</h3>
      <div class="rounded-md border border-outline bg-surface-elevated p-md">
        <p class="font-body text-body-sm text-on-surface-muted">
          Demo Mode runs entirely in memory in this tab. It does not open WebSockets, contact the relay, request notifications, start WebRTC, or touch your real encrypted vault.
        </p>
      </div>
    </section>
  </div>
{/if}
