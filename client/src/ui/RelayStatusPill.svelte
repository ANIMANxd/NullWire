<script lang="ts">
  interface Props {
    connected: boolean;
    connecting?: boolean;
    rttMs: number | null;
  }

  let { connected, connecting = false, rttMs }: Props = $props();

  const label = $derived(
    connected
      ? rttMs !== null
        ? `RELAY • ${Math.round(rttMs)}ms`
        : 'RELAY'
      : connecting
        ? 'CONNECTING'
        : 'OFFLINE',
  );
</script>

<div
  class="inline-flex shrink-0 items-center gap-xs rounded-sm border border-outline bg-surface-elevated px-sm py-xs"
  role="status"
  aria-label={label}
>
  <span
    class="h-1.5 w-1.5 shrink-0 rounded-full {connected ? 'bg-primary relay-dot' : connecting ? 'bg-warning' : 'bg-on-surface-muted'}"
    aria-hidden="true"
  ></span>
  <span class="font-mono text-mono-sm whitespace-nowrap text-on-surface-muted tabular-nums">{label}</span>
</div>
