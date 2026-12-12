<script lang="ts">
  import { onDestroy } from 'svelte';

  import type { ChatStore, UiMessage } from '../state/chatStore.svelte';
  import { formatBubbleTime, formatDurationMs, normalizedBarHeights } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
    msg: UiMessage;
  }

  let { store, msg }: Props = $props();

  const BAR_COUNT = 28;
  const SPEEDS = [1, 1.5, 2] as const;

  let audioEl = $state<HTMLAudioElement | null>(null);
  let audioUrl = $state<string | null>(null);
  let playing = $state(false);
  let currentMs = $state(0);
  let speedIndex = $state(0);

  const durationMs = $derived(msg.durationMs ?? 0);
  const progress = $derived(durationMs > 0 ? Math.min(1, currentMs / durationMs) : 0);
  // Peak-normalized heights (18–100% of the clip max) so quiet notes render clearly.
  const barHeights = $derived(normalizedBarHeights(msg.peaks ?? [], BAR_COUNT));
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

  $effect(() => {
    const hash = msg.mediaHash;
    audioUrl = null;
    if (hash === null || hash === undefined) return;
    let cancelled = false;
    let created: string | null = null;
    void store
      .loadMediaBytes(hash)
      .then((bytes) => {
        if (cancelled) return;
        created = URL.createObjectURL(new Blob([bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer], {
          type: msg.contentType ?? 'audio/webm',
        }));
        audioUrl = created;
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
      if (created !== null) URL.revokeObjectURL(created);
    };
  });

  onDestroy(() => {
    if (audioUrl !== null) URL.revokeObjectURL(audioUrl);
    audioEl?.pause();
  });

  function togglePlay(): void {
    const audio = audioEl;
    if (audio === null) return;
    if (playing) {
      audio.pause();
      playing = false;
    } else {
      void audio.play().catch(() => undefined);
      playing = true;
    }
  }

  function cycleSpeed(): void {
    speedIndex = (speedIndex + 1) % SPEEDS.length;
    if (audioEl !== null) {
      audioEl.playbackRate = SPEEDS[speedIndex] ?? 1;
    }
  }

  function seekFromEvent(event: MouseEvent): void {
    const audio = audioEl;
    if (audio === null || durationMs === 0) return;
    const rect = (event.currentTarget as HTMLElement).getBoundingClientRect();
    if (rect.width === 0) return;
    const ratio = Math.max(0, Math.min(1, (event.clientX - rect.left) / rect.width));
    audio.currentTime = (ratio * durationMs) / 1000;
    currentMs = ratio * durationMs;
  }

  function onKeydown(event: KeyboardEvent): void {
    const audio = audioEl;
    if (audio === null) return;
    if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
      event.preventDefault();
      const delta = event.key === 'ArrowRight' ? 5 : -5;
      audio.currentTime = Math.max(0, Math.min(durationMs / 1000, audio.currentTime + delta));
      currentMs = audio.currentTime * 1000;
    }
  }
</script>

<div class="flex w-72 max-w-full flex-col gap-sm">
  <div class="flex items-center gap-sm">
    <button
      type="button"
      aria-label={playing ? 'Pause voice note' : 'Play voice note'}
      onclick={togglePlay}
      disabled={audioUrl === null}
      class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-primary text-on-primary transition-opacity active:scale-95 disabled:opacity-50"
    >
      <Icon name={playing ? 'pause' : 'play'} size={18} filled />
    </button>
    <div
      role="slider"
      tabindex="0"
      aria-label="Seek voice note"
      aria-valuemin="0"
      aria-valuemax={Math.round(durationMs / 1000)}
      aria-valuenow={Math.round(currentMs / 1000)}
      onclick={seekFromEvent}
      onkeydown={onKeydown}
      class="flex h-7 flex-1 cursor-pointer items-center gap-[2px] rounded-sm focus-visible:outline-2 focus-visible:outline-primary"
    >
      {#each barHeights as heightPct, i (i)}
        {@const played = (i + 0.5) / BAR_COUNT <= progress}
        <span
          class="w-1 shrink-0 rounded-full {played ? 'bg-primary' : 'bg-outline'}"
          style="height: {heightPct}%"
        ></span>
      {/each}
    </div>
    <div class="flex shrink-0 items-center gap-xs">
      <span class="font-mono text-mono-sm text-on-surface tabular-nums">{formatDurationMs(currentMs > 0 ? currentMs : durationMs)}</span>
      <button
        type="button"
        aria-label="Playback speed"
        onclick={cycleSpeed}
        class="rounded-sm border border-outline bg-surface-card px-xs py-xs font-mono text-mono-sm text-on-surface tabular-nums transition-colors hover:border-on-surface-muted active:scale-95"
      >
        {(SPEEDS[speedIndex] ?? 1).toFixed(1)}x
      </button>
    </div>
  </div>
  <div class="flex items-center justify-between gap-sm">
    <span class="rounded-sm border border-outline bg-surface-elevated px-xs font-mono text-mono-sm text-on-surface-muted">
      {(msg.contentType ?? '').includes('opus') || (msg.contentType ?? '').includes('webm') ? 'Opus' : 'Audio'}
    </span>
    <!-- Bottom-right = actual sent time (+ delivery ticks), never the duration. -->
    <span class="flex items-center gap-xs">
      <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{formatBubbleTime(msg.createdAt)}</span>
      {#if msg.mine}
        <Icon name={statusIcon.name} size={15} class="{statusIcon.cls} shrink-0" />
        <span class="sr-only">{statusIcon.label}</span>
      {/if}
    </span>
  </div>
  {#if audioUrl !== null}
    <audio
      bind:this={audioEl}
      src={audioUrl}
      preload="metadata"
      ontimeupdate={() => {
        if (audioEl !== null) currentMs = audioEl.currentTime * 1000;
      }}
      onloadedmetadata={() => {
        if (audioEl !== null) audioEl.playbackRate = SPEEDS[speedIndex] ?? 1;
      }}
      onended={() => {
        playing = false;
        currentMs = 0;
      }}
    ></audio>
  {/if}
</div>
