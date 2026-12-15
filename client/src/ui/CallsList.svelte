<script lang="ts">
  import type { ChatStore, UiCallLog } from '../state/chatStore.svelte';
  import { formatCallDurationSec, formatChatTime } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
    onCallStarted?: () => void;
  }

  let { store, onCallStarted }: Props = $props();

  function outcomeLabel(log: UiCallLog): string {
    switch (log.outcome) {
      case 'completed':
        return formatCallDurationSec(log.durationSec);
      case 'missed':
        return 'Missed';
      case 'declined':
        return 'Declined';
      case 'failed':
        return 'Failed';
    }
  }

  function outcomeClass(log: UiCallLog): string {
    switch (log.outcome) {
      case 'completed':
        return 'text-primary';
      case 'missed':
        return 'text-danger';
      case 'failed':
        return 'text-warning';
      case 'declined':
        return 'text-on-surface-muted';
    }
  }

  function callBack(log: UiCallLog, video: boolean): void {
    onCallStarted?.();
    void store.startCallTo(log.peerUserId, video);
  }
</script>

<section aria-label="Recent calls" class="flex min-h-0 flex-1 flex-col gap-sm overflow-y-auto">
  {#if store.callLogs.length === 0}
    <div class="flex flex-col items-center gap-sm rounded-md border border-outline bg-surface-elevated px-md py-xl text-center">
      <Icon name="phone" size={24} class="text-on-surface-muted" />
      <p class="font-title text-title-md text-on-surface">No calls yet</p>
      <p class="max-w-[260px] font-body text-body-sm text-on-surface-muted">
        Open a chat and tap the phone or camera to start a call.
      </p>
    </div>
  {:else}
    <ul class="flex flex-col gap-sm">
      {#each store.callLogs as log (log.id)}
        <li class="flex items-center gap-sm rounded-md border border-outline bg-surface-elevated p-md">
          <span
            class="flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-card {outcomeClass(log)}"
            role="img"
            aria-label="{log.mediaType} call {log.outcome}"
          >
            <Icon name={log.mediaType === 'video' ? 'video' : 'phone'} size={20} />
          </span>
          <span class="flex min-w-0 flex-1 flex-col gap-xs">
            <span class="truncate font-title text-title-md text-on-surface">{log.title}</span>
            <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
              {log.direction === 'incoming' ? 'Incoming' : 'Outgoing'} • {outcomeLabel(log)} • {formatChatTime(log.createdAt)}
            </span>
          </span>
          <span class="flex shrink-0 items-center gap-xs">
            <button
              type="button"
              aria-label="Call {log.title} by voice"
              disabled={!store.isConnected}
              class:opacity-50={!store.isConnected}
              onclick={() => callBack(log, false)}
              class="inline-flex h-11 w-11 items-center justify-center rounded-full border border-outline bg-surface-card text-primary transition-colors hover:bg-surface-active-row active:scale-95"
            >
              <Icon name="phone" size={17} />
            </button>
            <button
              type="button"
              aria-label="Call {log.title} by video"
              disabled={!store.isConnected}
              class:opacity-50={!store.isConnected}
              onclick={() => callBack(log, true)}
              class="inline-flex h-11 w-11 items-center justify-center rounded-full border border-outline bg-surface-card text-primary transition-colors hover:bg-surface-active-row active:scale-95"
            >
              <Icon name="video" size={17} />
            </button>
          </span>
        </li>
      {/each}
    </ul>
  {/if}
</section>
