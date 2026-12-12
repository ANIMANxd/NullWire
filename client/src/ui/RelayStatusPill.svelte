<script lang="ts">
  interface Props {
    connected: boolean;
    connecting?: boolean;
    rttMs: number | null;
    /** Compact header form: dot + `3ms` only (full `RELAY • 3ms` stays on
     *  the tooltip/aria-label and in the sidebar footer + inspector). */
    compact?: boolean;
  }

  let { connected, connecting = false, rttMs, compact = false }: Props = $props();

  const fullLabel = $derived(
    connected
      ? rttMs !== null
        ? `RELAY • ${Math.round(rttMs)}ms`
        : 'RELAY'
      : connecting
        ? 'CONNECTING'
        : 'OFFLINE',
  );
  const compactLabel = $derived(
    connected
      ? rttMs !== null
        ? `${Math.round(rttMs)}ms`
        : ''
      : connecting
        ? 'SYNC'
        : 'OFFLINE',
  );
  const label = $derived(compact ? compactLabel : fullLabel);
</script>

<div
  class="inline-flex shrink-0 items-center gap-xs rounded-sm border border-outline bg-surface-elevated px-sm py-xs"
  role="status"
  aria-label={fullLabel}
  title={fullLabel}
>
  <span
    class="h-1.5 w-1.5 shrink-0 rounded-full {connected ? 'bg-primary relay-dot' : connecting ? 'bg-warning' : 'bg-on-surface-muted'}"
    aria-hidden="true"
  ></span>
  {#if label.length > 0}
    <span class="font-mono text-mono-sm whitespace-nowrap text-on-surface-muted tabular-nums">{label}</span>
  {/if}
</div>
