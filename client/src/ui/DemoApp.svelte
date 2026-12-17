<script lang="ts">
  import { onDestroy } from 'svelte';

  import { DemoStore } from '../demo/demoStore.svelte';
  import DemoChat from './DemoChat.svelte';
  import DemoInspector from './DemoInspector.svelte';
  import DemoOverlays from './DemoOverlays.svelte';
  import DemoSidebar from './DemoSidebar.svelte';
  import Icon from './icons/Icon.svelte';

  const store = new DemoStore();
  const modalOpen = $derived(
    store.panel !== 'none' || store.dialog !== null || store.lightbox !== null,
  );

  $effect(() => {
    if (typeof document !== 'undefined') document.documentElement.dataset.theme = store.theme;
  });

  $effect(() => {
    if (typeof window === 'undefined') return;
    const onKey = (event: KeyboardEvent): void => {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      if (store.lightbox !== null) store.closeLightbox();
      else if (store.dialog !== null) store.closeDialog();
      else if (store.panel !== 'none') store.closePanel();
      else if (store.reactionPickerId !== null) store.toggleReactionPicker(store.reactionPickerId);
      else if (store.inspectorOpen && window.innerWidth < 1200) store.inspectorOpen = false;
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

  onDestroy(() => {
    store.destroy();
    if (typeof document !== 'undefined') document.documentElement.dataset.theme = 'dark';
  });
</script>

<div class="flex h-dvh w-full flex-col overflow-hidden bg-surface text-on-surface">
  <div class="flex min-h-0 flex-1 flex-col overflow-hidden" inert={modalOpen}>
    <div
      class="flex shrink-0 flex-wrap items-center justify-between gap-xs border-b border-outline bg-surface-elevated px-sm py-xs"
      style="padding-top: max(env(safe-area-inset-top), 6px)"
    >
      <p class="inline-flex min-w-0 items-center gap-xs font-mono text-mono-sm text-on-surface-muted tabular-nums">
        <span class="h-1.5 w-1.5 shrink-0 rounded-full bg-warning" aria-hidden="true"></span>
        <span>Demo Mode — Simulated conversations</span>
      </p>
      <div class="flex shrink-0 items-center gap-xs">
        <button
          type="button"
          onclick={() => store.reset()}
          class="inline-flex min-h-[32px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-sm font-label text-label-sm text-on-surface transition-colors hover:bg-surface-active-row active:scale-95"
        >
          <Icon name="trash" size={13} />
          <span>Reset Demo</span>
        </button>
        <a
          href="/"
          class="inline-flex min-h-[32px] items-center justify-center gap-xs rounded-full bg-primary px-sm font-label text-label-sm text-on-primary transition-opacity hover:opacity-95 active:scale-95"
        >
          <span>Open Real App</span>
        </a>
      </div>
    </div>

    <div
      class="flex min-h-0 w-full flex-1 flex-col overflow-hidden bg-surface text-on-surface md:grid md:grid-cols-[300px_minmax(0,1fr)] {store.inspectorOpen
        ? 'xl:grid-cols-[300px_minmax(0,1fr)_300px]'
        : 'xl:grid-cols-[300px_minmax(0,1fr)]'}"
    >
      <aside
        class="flex min-h-0 w-full min-w-0 flex-1 flex-col overflow-hidden bg-surface md:w-auto md:border-r md:border-outline-desktop md:bg-surface-sidebar {store.chatOpenMobile
          ? 'hidden md:flex'
          : 'flex'}"
        aria-label="Demo conversations"
      >
        <DemoSidebar {store} />
      </aside>

      <main
        class="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden {store.chatOpenMobile ? 'flex' : 'hidden md:flex'}"
        aria-label="Active demo chat"
      >
        {#if store.activeConversation() !== null}
          {#key store.activeConversationId}
            <DemoChat {store} />
          {/key}
        {:else}
          <div class="flex min-h-0 flex-1 flex-col items-center justify-center gap-md px-lg text-center">
            <Icon name="lock" size={28} class="text-on-surface-muted" />
            <p class="font-title text-title-md text-on-surface">Pick a demo conversation</p>
          </div>
        {/if}
      </main>

      {#if store.inspectorOpen && store.activeConversation() !== null}
        <button
          type="button"
          aria-label="Dismiss demo conversation info"
          tabindex="-1"
          class="fixed inset-0 z-40 bg-surface/60 xl:hidden"
          onclick={() => {
            store.inspectorOpen = false;
          }}
        ></button>
        <aside
          class="fixed inset-y-0 right-0 z-40 flex h-full min-h-0 w-full flex-col overflow-hidden border-l border-outline bg-surface-sidebar md:max-w-[300px] xl:static xl:inset-auto xl:z-auto xl:h-full xl:w-auto xl:max-w-none xl:border-outline-desktop"
          aria-label="Demo conversation info"
        >
          {#key store.activeConversationId}
            <DemoInspector {store} />
          {/key}
        </aside>
      {/if}
    </div>
  </div>

  <DemoOverlays {store} />
</div>
