<script lang="ts">
  import Icon from './icons/Icon.svelte';

  interface Props {
    text: string;
    label?: string;
    size?: number;
  }

  let { text, label = 'NullWire contact QR code', size = 208 }: Props = $props();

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
      .then((mod) => mod.default.toDataURL(value, { scale: 6, margin: 4, errorCorrectionLevel: 'M' }))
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

<span class="flex aspect-square max-w-full items-center justify-center overflow-hidden rounded-md bg-qr-frame" style:width={size + 'px'}>
  {#if qrUrl !== null}
    <img src={qrUrl} alt={label} width={size} height={size} class="block w-full [image-rendering:pixelated]" />
  {:else if failed}
    <span class="flex flex-col items-center justify-center gap-sm text-center">
      <Icon name="qr" size={32} class="text-on-qr-frame" />
      <span class="px-md font-mono text-mono-sm text-on-qr-frame">QR unavailable — copy the link below</span>
    </span>
  {:else}
    <span
      class="font-mono text-mono-sm text-on-qr-frame"
      role="status"
    >
      generating…
    </span>
  {/if}
</span>
