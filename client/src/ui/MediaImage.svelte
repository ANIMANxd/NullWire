<script lang="ts">
  import { onDestroy } from 'svelte';

  import type { ChatStore, UiMessage } from '../state/chatStore.svelte';
  import { formatBubbleTime, formatBytes } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
    msg: UiMessage;
    /** Show the WebP/size + time/ticks pill overlays (off for inspector thumbnails). */
    overlay?: boolean;
  }

  let { store, msg, overlay = true }: Props = $props();

  let mainUrl = $state<string | null>(null);
  let placeholderUrl = $state<string | null>(null);
  let nearView = $state(false);
  let wrapperEl = $state<HTMLDivElement | null>(null);

  const pillLabel = $derived(
    `${(msg.contentType ?? '').includes('webp') ? 'WebP' : (msg.contentType ?? 'Image').includes('jpeg') ? 'JPEG' : 'Image'} • ${formatBytes(msg.sizeBytes ?? 0)} • E2EE`,
  );
  const shownUrl = $derived(msg.localPreviewUrl ?? mainUrl ?? placeholderUrl);
  const statusIcon = $derived.by(() => {
    switch (msg.status) {
      case 'queued':
        return { name: 'clock' as const, cls: 'text-warning', label: 'Queued on this device' };
      case 'delivered':
        return { name: 'check-double' as const, cls: 'text-primary', label: 'Delivered' };
      case 'failed':
        return { name: 'alert' as const, cls: 'text-danger', label: 'Failed to send' };
      default:
        return { name: 'check' as const, cls: 'text-on-surface-muted', label: 'Sent to relay' };
    }
  });

  // Bug 3: the lightbox is NOT rendered here. `content-visibility: auto`
  // on message rows traps `position: fixed` descendants, so opening is
  // delegated to the store and a single top-level <ImageLightbox/> in
  // App.svelte renders it — with its own ObjectURL lifetime, separate
  // from this thumbnail's mainUrl/placeholderUrl.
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
    onclick={(e) => {
      e.stopPropagation();
      store.openLightbox(msg);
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
      {#if overlay}
        <span class="absolute bottom-sm left-sm inline-flex items-center rounded-full border border-outline bg-surface px-sm py-xs font-mono text-mono-sm text-on-surface tabular-nums">
          {pillLabel}
        </span>
        <!-- Sent time + delivery ticks together, inside the photo overlay. -->
        <span class="absolute right-sm bottom-sm inline-flex items-center gap-xs rounded-full border border-outline bg-surface px-sm py-xs font-mono text-mono-sm text-on-surface-muted tabular-nums">
          <span>{formatBubbleTime(msg.createdAt)}</span>
          {#if msg.mine}
            <Icon name={statusIcon.name} size={14} class="{statusIcon.cls} shrink-0" />
            <span class="sr-only">{statusIcon.label}</span>
          {/if}
        </span>
      {/if}
    </span>
  </button>
</div>
