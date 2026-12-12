<script lang="ts">
  import { formatSafetyDigits } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    /** 60-digit safety number, or null when peer keys are not known yet. */
    digits: string | null;
    verified: boolean;
    peerName: string;
    onToggleVerified: (verified: boolean) => void;
  }

  let { digits, verified, peerName, onToggleVerified }: Props = $props();

  const groups = $derived(digits !== null ? formatSafetyDigits(digits) : []);
</script>

<section aria-label="Safety number verification" class="flex flex-col gap-md">
  <div class="flex items-center gap-sm">
    <Icon name="shield-check" size={18} filled class="shrink-0 text-primary" />
    <h3 class="font-title text-title-md text-on-surface">60-Digit Safety Number</h3>
  </div>
  <p class="font-body text-body-sm text-on-surface-muted">
    Compare these digits with {peerName} in person or on a trusted call. They change only if a
    device key changes.
  </p>
  {#if digits !== null}
    <div
      class="grid grid-cols-4 gap-sm rounded-md border border-outline-subtle bg-surface p-md text-center"
      aria-label={`Safety number ${digits}`}
    >
      {#each groups as group, i (i)}
        <span class="font-mono text-mono-md text-on-surface tabular-nums">{group}</span>
      {/each}
    </div>
    <button
      type="button"
      aria-pressed={verified}
      onclick={() => onToggleVerified(!verified)}
      class="inline-flex min-h-[44px] w-full items-center justify-center gap-xs rounded-full border font-label text-label-md transition-colors duration-state-change ease-state-change active:scale-95 {verified
        ? 'border-primary bg-primary text-on-primary'
        : 'border-outline bg-surface text-on-surface hover:bg-surface-card'}"
    >
      <Icon name="check" size={16} />
      <span>{verified ? 'Verified on this device' : 'Mark Contact as Verified'}</span>
    </button>
  {:else}
    <p class="rounded-md border border-outline bg-surface p-md font-mono text-mono-sm text-on-surface-muted">
      Safety number unavailable until identity keys are exchanged.
    </p>
  {/if}
</section>
