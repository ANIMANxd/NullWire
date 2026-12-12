<script lang="ts">
  import type { UiMessage } from '../state/chatStore.svelte';
  import type { TransferSnapshot } from '../rtc/fileTransfer';
  import { formatBubbleTime, formatBytes } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    msg: UiMessage;
    transfer?: TransferSnapshot;
    onCancel: (transferId: string) => void;
    onRetry: (transferId: string) => void;
  }

  let { msg, transfer, onCancel, onRetry }: Props = $props();

  const state = $derived(transfer?.state ?? msg.transferState ?? (msg.status === 'delivered' ? 'complete' : 'waiting'));
  const totalSize = $derived(transfer?.totalSize ?? msg.sizeBytes ?? 0);
  const doneBytes = $derived(
    state === 'complete'
      ? totalSize
      : transfer !== undefined
        ? transfer.direction === 'in'
          ? transfer.receivedBytes
          : transfer.sentBytes
        : 0,
  );
  const percent = $derived(totalSize > 0 ? Math.min(100, Math.round((doneBytes / totalSize) * 100)) : 0);
  const transferId = $derived(transfer?.transferId ?? msg.transferId ?? msg.id);
  const isP2p = $derived(state === 'transferring' || state === 'negotiating' || state === 'complete');

  const metaLine = $derived.by(() => {
    const size = formatBytes(totalSize);
    switch (state) {
      case 'waiting':
        return `${size} • Waiting for peer to come online...`;
      case 'negotiating':
        return `${size} • Direct P2P • connecting…`;
      case 'transferring':
        return `${size} • Direct P2P • ${percent}%`;
      case 'complete':
        return `${size} • Direct P2P • Complete`;
      case 'cancelled':
        return `${size} • Cancelled`;
      default:
        return `${size} • Failed`;
    }
  });
</script>

<div
  class="flex w-72 max-w-full flex-col gap-sm rounded-md p-md {msg.mine
    ? 'rounded-tr-sm border border-outline-outgoing bg-bubble-outgoing'
    : 'rounded-tl-sm border border-outline bg-bubble-incoming'}"
>
  <div class="flex items-start gap-sm">
    <div
      class="flex h-9 w-9 shrink-0 items-center justify-center rounded-sm border {msg.mine
        ? 'border-outline-outgoing bg-primary-container text-primary'
        : 'border-outline bg-surface-card text-on-surface-muted'}"
    >
      <Icon name="file" size={20} />
    </div>
    <div class="flex min-w-0 flex-1 flex-col gap-xs">
      <span class="truncate font-label text-label-md text-on-surface">{msg.filename ?? 'file'}</span>
      <span class="font-mono text-mono-sm tabular-nums {state === 'waiting' ? 'text-warning' : 'text-on-surface-muted'}">
        {metaLine}
      </span>
    </div>
    {#if state === 'waiting'}
      <Icon name="clock" size={16} class="shrink-0 text-warning" />
    {/if}
  </div>

  {#if state === 'transferring' || state === 'negotiating' || state === 'complete'}
    <div
      class="h-1.5 w-full overflow-hidden rounded-full border {msg.mine
        ? 'border-outline-outgoing bg-surface'
        : 'border-outline bg-surface'}"
      role="progressbar"
      aria-valuenow={percent}
      aria-valuemin="0"
      aria-valuemax="100"
      aria-label="File transfer progress"
    >
      <div class="h-full rounded-full bg-primary transition-[width] duration-state-change" style="width: {percent}%"></div>
    </div>
  {/if}

  <div class="flex items-center justify-between gap-sm">
    {#if isP2p}
      <span class="inline-flex items-center gap-xs rounded-full border border-outline-outgoing bg-primary-container px-sm py-xs font-mono text-mono-sm text-on-primary-container tabular-nums">
        <span class="h-1.5 w-1.5 rounded-full bg-primary" aria-hidden="true"></span>
        Direct P2P
      </span>
    {:else}
      <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{formatBubbleTime(msg.createdAt)}</span>
    {/if}
    <span class="flex items-center gap-sm">
      {#if state === 'transferring' || state === 'negotiating' || state === 'waiting'}
        <span class="font-mono text-mono-sm text-primary tabular-nums">{percent}%</span>
        <button
          type="button"
          onclick={() => onCancel(transferId)}
          class="font-label text-label-sm text-on-surface-muted transition-colors hover:text-on-surface active:scale-95"
        >
          Cancel
        </button>
      {:else if state === 'failed' || state === 'cancelled'}
        <button
          type="button"
          onclick={() => onRetry(transferId)}
          class="inline-flex items-center gap-xs rounded-full bg-primary px-sm py-xs font-label text-label-sm text-on-primary active:scale-95"
        >
          <Icon name={state === 'cancelled' ? 'play' : 'download'} size={13} />
          <span>Retry</span>
        </button>
      {/if}
    </span>
  </div>
</div>
