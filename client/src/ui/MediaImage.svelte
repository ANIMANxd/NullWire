<script lang="ts">
  import { onDestroy } from 'svelte';

  import type { ChatStore, UiMessage } from '../state/chatStore.svelte';
  import { formatBubbleTime, formatBytes } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
    msg: UiMessage;
  }

  let { store, msg }: Props = $props();

  let mainUrl = $state<string | null>(null);
  let placeholderUrl = $state<string | null>(null);
  let nearView = $state(false);
  let lightbox = $state(false);
  let wrapperEl = $state<HTMLDivElement | null>(null);

  const pillLabel = $derived(
    `${(msg.contentType ?? '').includes('webp') ? 'WebP' : (msg.contentType ?? 'Image').includes('jpeg') ? 'JPEG' : 'Image'} • ${formatBytes(msg.sizeBytes ?? 0)} • E2EE`,
  );
  const shownUrl = $derived(msg.localPreviewUrl ?? mainUrl ?? placeholderUrl);

  function revoke(url: string | null): void {
    if (url !== null) URL.revokeObjectURL(url);
  }

  // Placeholder (24px, <600B): loads immediately, blurred under the photo.
  $effect(() => {
    const hash = msg.placeholderHash;
    placeholderUrl = null;
    if (hash === null || hash === undefined) return;
    let cancelled = false;
    let created: string | null = null;
    void store
      .loadMediaBytes(hash)
      .then((bytes) => {
        if (cancelled) return;
        created = URL.createObjectURL(new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
          type: msg.placeholderContentType ?? 'image/jpeg',
        }));
        placeholderUrl = created;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      revoke(created);
    };
  });

  // Full photo: lazy — only near the viewport, revoked when scrolled away
  // (keeps low-end RAM low on long histories) and reloaded on return.
  $effect(() => {
    const hash = msg.mediaHash;
    mainUrl = null;
    if (!nearView || hash === null || hash === undefined || msg.localPreviewUrl !== undefined) return;
    let cancelled = false;
    let created: string | null = null;
    void store
      .loadMediaBytes(hash)
      .then((bytes) => {
        if (cancelled) return;
        created = URL.createObjectURL(new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
          type: msg.contentType ?? 'image/webp',
        }));
        mainUrl = created;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      revoke(created);
    };
  });

  $effect(() => {
    const el = wrapperEl;
    if (el === null || typeof IntersectionObserver === 'undefined') {
      nearView = true;
      return;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          nearView = entry.isIntersecting;
        }
      },
      { rootMargin: '240px' },
    );
    observer.observe(el);
    return () => observer.disconnect();
  });

  onDestroy(() => {
    revoke(mainUrl);
    revoke(placeholderUrl);
  });
</script>

<div bind:this={wrapperEl} class="relative w-full">
  <button
    type="button"
    class="block w-full cursor-zoom-in text-left focus-visible:outline-2 focus-visible:outline-primary"
    aria-label="View encrypted photo"
    onclick={() => {
      lightbox = true;
    }}
  >
    <span class="relative block overflow-hidden rounded-sm border border-outline-subtle">
      {#if placeholderUrl !== null && mainUrl === null && msg.localPreviewUrl === undefined}
        <img
          src={placeholderUrl}
          alt=""
          aria-hidden="true"
          class="absolute inset-0 h-full w-full scale-110 object-cover blur-md"
        />
      {/if}
      {#if shownUrl !== null}
        <img
          src={shownUrl}
          alt="Encrypted media from {msg.mine ? 'you' : 'your contact'}"
          class="relative block w-full transition-opacity duration-state-change {mainUrl !== null || msg.localPreviewUrl !== undefined ? 'opacity-100' : 'opacity-0'}"
          loading="lazy"
        />
      {:else}
        <span class="flex h-40 w-full items-center justify-center bg-surface-card font-mono text-mono-sm text-on-surface-muted">
          loading encrypted photo…
        </span>
      {/if}
      <span class="absolute bottom-sm left-sm inline-flex items-center rounded-full border border-outline bg-surface px-sm py-xs font-mono text-mono-sm text-on-surface tabular-nums">
        {pillLabel}
      </span>
      <span class="absolute right-sm bottom-sm inline-flex items-center rounded-full border border-outline bg-surface px-sm py-xs font-mono text-mono-sm text-on-surface-muted tabular-nums">
        {formatBubbleTime(msg.createdAt)}
      </span>
    </span>
  </button>

  {#if lightbox}
    <div
      class="fixed inset-0 z-50 flex items-center justify-center p-md"
      style="background: rgba(0,0,0,0.92)"
      role="dialog"
      aria-modal="true"
      aria-label="Photo viewer"
    >
      <button
        type="button"
        aria-label="Close photo viewer"
        onclick={() => {
          lightbox = false;
        }}
        class="absolute top-md right-md inline-flex h-10 w-10 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface active:scale-95"
        style="margin-top: env(safe-area-inset-top)"
      >
        <Icon name="x" size={20} />
      </button>
      {#if shownUrl !== null}
        <img src={shownUrl} alt="Encrypted media from {msg.mine ? 'you' : 'your contact'}, full view" class="max-h-[92dvh] w-auto max-w-full rounded-md border border-outline object-contain" />
      {/if}
    </div>
  {/if}
</div>
