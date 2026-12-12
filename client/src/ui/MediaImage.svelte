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
  let lightboxUrl = $state<string | null>(null);
  let nearView = $state(false);
  let lightbox = $state(false);
  let wrapperEl = $state<HTMLDivElement | null>(null);

  const pillLabel = $derived(
    `${(msg.contentType ?? '').includes('webp') ? 'WebP' : (msg.contentType ?? 'Image').includes('jpeg') ? 'JPEG' : 'Image'} • ${formatBytes(msg.sizeBytes ?? 0)} • E2EE`,
  );
  const shownUrl = $derived(msg.localPreviewUrl ?? mainUrl ?? placeholderUrl);
  const lightboxSrc = $derived(lightboxUrl ?? shownUrl);
  const downloadName = $derived(msg.filename ?? 'photo');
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

  function closeLightbox(): void {
    lightbox = false;
  }

  // Dedicated lightbox ObjectURL: created only while the lightbox is open
  // and revoked on close/unmount (effect cleanup), never revoking the
  // bubble's own URL out from under the thumbnail. Local optimistic
  // previews are owned by the store, so they are used as-is.
  $effect(() => {
    if (!lightbox) {
      lightboxUrl = null;
      return;
    }
    const hash = msg.mediaHash;
    if (hash === null || hash === undefined || msg.localPreviewUrl !== undefined) return;
    let cancelled = false;
    let created: string | null = null;
    void store
      .loadMediaBytes(hash)
      .then((bytes) => {
        if (cancelled) return;
        created = URL.createObjectURL(new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
          type: msg.contentType ?? 'image/webp',
        }));
        lightboxUrl = created;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      if (created !== null) URL.revokeObjectURL(created);
      lightboxUrl = null;
    };
  });

  // Escape closes the lightbox.
  $effect(() => {
    if (!lightbox || typeof window === 'undefined') return;
    const onKey = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') closeLightbox();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  });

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

  {#if lightbox}
    <div
      class="fixed inset-0 z-50 flex items-center justify-center p-md"
      style="background: rgba(0,0,0,0.92)"
      role="dialog"
      aria-modal="true"
      aria-label="Photo viewer"
      tabindex="-1"
      onclick={(e) => {
        if (e.target === e.currentTarget) closeLightbox();
      }}
      onkeydown={(e) => {
        if (e.key === 'Escape') closeLightbox();
      }}
    >
      <button
        type="button"
        aria-label="Close photo viewer"
        onclick={closeLightbox}
        class="absolute top-md right-md inline-flex h-10 w-10 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface active:scale-95"
        style="margin-top: env(safe-area-inset-top)"
      >
        <Icon name="x" size={20} />
      </button>
      {#if lightboxSrc !== null}
        <img src={lightboxSrc} alt="Encrypted media from {msg.mine ? 'you' : 'your contact'}, full view" class="max-h-[92dvh] w-auto max-w-full rounded-md border border-outline object-contain" />
      {/if}
      <div
        class="absolute bottom-md left-1/2 flex max-w-[calc(100%-2rem)] -translate-x-1/2 items-center gap-sm rounded-full border border-outline bg-surface-elevated py-xs pr-xs pl-md"
        style="margin-bottom: env(safe-area-inset-bottom)"
      >
        <span class="min-w-0 truncate font-mono text-mono-sm text-on-surface-muted tabular-nums">
          {downloadName} • {formatBytes(msg.sizeBytes ?? 0)}
        </span>
        {#if lightboxSrc !== null}
          <a
            href={lightboxSrc}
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
</div>
