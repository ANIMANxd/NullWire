<script lang="ts">
  import type { ChatStore } from '../state/chatStore.svelte';
  import { formatBytes } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
  }

  let { store }: Props = $props();

  const msg = $derived(store.lightboxMessage);
  const downloadName = $derived(msg?.filename ?? 'photo');
  const localSrc = $derived(msg?.localPreviewUrl ?? null);

  let lightboxUrl = $state<string | null>(null);

  // Bug 3: this component lives at the App top level (outside any
  // `content-visibility: auto` row that would trap `position: fixed`).
  // Its ObjectURL is created only while open and revoked on close /
  // message change / unmount (effect cleanup) — fully separate from the
  // inline thumbnail URL owned by MediaImage, so closing can never
  // break the chat thumbnail. Optimistic local previews are owned by
  // the store and borrowed as-is (never revoked here).
  $effect(() => {
    const current = msg;
    lightboxUrl = null;
    if (current === null) return;
    const hash = current.mediaHash;
    if (hash === null || hash === undefined || current.localPreviewUrl !== undefined) return;
    let cancelled = false;
    let created: string | null = null;
    void store
      .loadMediaBytes(hash)
      .then((bytes) => {
        if (cancelled) return;
        created = URL.createObjectURL(
          new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
            type: current.contentType ?? 'image/webp',
          }),
        );
        lightboxUrl = created;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      if (created !== null) URL.revokeObjectURL(created);
    };
  });

  // Escape closes (capture phase so App-level modal Escape does not also fire).
  $effect(() => {
    if (msg === null || typeof window === 'undefined') return;
    const onKey = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        store.closeLightbox();
      }
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  });

  const shownSrc = $derived(localSrc ?? lightboxUrl);
</script>

{#if msg !== null}
  <div
    class="fixed inset-0 z-50 flex items-center justify-center p-md"
    style="background: rgba(0,0,0,0.92)"
    role="dialog"
    aria-modal="true"
    aria-label="Photo viewer"
    tabindex="-1"
    onclick={(e) => {
      e.stopPropagation();
      if (e.target === e.currentTarget) store.closeLightbox();
    }}
    onkeydown={(e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        store.closeLightbox();
      }
    }}
  >
    <button
      type="button"
      aria-label="Close photo viewer"
      onclick={(e) => {
        e.stopPropagation();
        store.closeLightbox();
      }}
      class="absolute top-md right-md inline-flex h-10 w-10 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface active:scale-95"
      style="margin-top: env(safe-area-inset-top)"
    >
      <Icon name="x" size={20} />
    </button>
    {#if shownSrc !== null}
      <img
        src={shownSrc}
        alt="Encrypted media from {msg.mine ? 'you' : 'your contact'}, full view"
        class="max-h-[85dvh] max-w-[95vw] rounded-md border border-outline object-contain"
      />
    {:else}
      <span class="font-mono text-mono-sm text-on-surface-muted">loading encrypted photo…</span>
    {/if}
    <div
      class="absolute bottom-md left-1/2 flex max-w-[calc(100%-2rem)] -translate-x-1/2 items-center gap-sm rounded-full border border-outline bg-surface-elevated py-xs pr-xs pl-md"
      style="margin-bottom: env(safe-area-inset-bottom)"
      aria-label="Photo details"
    >
      <span class="min-w-0 truncate font-mono text-mono-sm text-on-surface-muted tabular-nums">
        {downloadName} • {formatBytes(msg.sizeBytes ?? 0)}
      </span>
      {#if shownSrc !== null}
        <a
          href={shownSrc}
          download={downloadName}
          aria-label="Download photo"
          class="inline-flex h-8 shrink-0 items-center gap-xs rounded-full bg-primary px-sm font-label text-label-sm text-on-primary active:scale-95"
        >
          <Icon name="download" size={15} />
          <span>Download</span>
        </a>
      {/if}
    </div>
  </div>
{/if}
