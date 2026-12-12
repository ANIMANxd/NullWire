<script lang="ts">
  import Icon from './icons/Icon.svelte';

  interface Props {
    text: string;
    label?: string;
  }

  let { text, label = 'NullWire contact QR code' }: Props = $props();

  let qrUrl = $state<string | null>(null);
  let failed = $state(false);

  // Lazy-loaded: the QR encoder chunk is fetched only when a card is shown,
  // keeping the initial bundle lean (AGENTS.md §6).
  $effect(() => {
    const value = text;
    qrUrl = null;
    failed = false;
    if (value.length === 0) return;
    let cancelled = false;
    void import('qrcode')
      .then((mod) => mod.default.toDataURL(value, { width: 512, margin: 2, errorCorrectionLevel: 'M' }))
      .then((url) => {
        if (!cancelled) qrUrl = url;
      })
      .catch(() => {
        if (!cancelled) failed = true;
      });
    return () => {
      cancelled = true;
    };
  });
</script>

<div class="flex items-center justify-center rounded-md bg-qr-frame p-lg">
  {#if qrUrl !== null}
    <img src={qrUrl} alt={label} width="176" height="176" class="block h-[176px] w-[176px]" />
  {:else if failed}
    <div class="flex h-[176px] w-[176px] flex-col items-center justify-center gap-sm text-center">
      <Icon name="qr" size={32} class="text-on-qr-frame" />
      <span class="px-md font-mono text-mono-sm text-on-qr-frame">QR unavailable — copy the link below</span>
    </div>
  {:else}
    <div
      class="flex h-[176px] w-[176px] items-center justify-center font-mono text-mono-sm text-on-qr-frame"
      role="status"
    >
      generating…
    </div>
  {/if}
</div>
