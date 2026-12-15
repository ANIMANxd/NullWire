<script lang="ts">
  import type { ChatStore } from '../state/chatStore.svelte';
  import { initialsOf } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
  }

  let { store }: Props = $props();

  const call = $derived(store.call);
  const displayName = $derived(
    call === null
      ? ''
      : (store.conversations.find((c) => c.peerDeviceIdHex === call.peerHex)?.title ?? call.peerName),
  );

  let nowMs = $state(Date.now());
  let remoteVideoEl = $state<HTMLVideoElement | HTMLAudioElement | null>(null);
  let localVideoEl = $state<HTMLVideoElement | null>(null);

  const active = $derived(
    call !== null && (call.state === 'active' || call.state === 'connecting' || call.state === 'outgoing-ringing'),
  );
  const elapsedMs = $derived.by(() => {
    if (call === null) return 0;
    if (call.endedAt !== null && call.startedAt !== null) return call.endedAt - call.startedAt;
    if (call.startedAt !== null) return Math.max(0, nowMs - call.startedAt);
    return 0;
  });
  const timerText = $derived.by(() => {
    const totalSec = Math.floor(elapsedMs / 1000);
    const mm = String(Math.floor(totalSec / 60)).padStart(2, '0');
    const ss = String(totalSec % 60).padStart(2, '0');
    return `${mm}:${ss}`;
  });
  const qualityText = $derived.by(() => {
    if (call === null) return '';
    const transport = call.usingTurn === null ? 'CONNECTING' : call.usingTurn ? 'TURN' : 'P2P';
    const rtt = call.rttMs !== null ? `${call.rttMs}ms` : '--ms';
    return call.rttMs === null ? transport : `${transport} • ${rtt}`;
  });

  $effect(() => {
    if (call === null) return;
    nowMs = Date.now();
    const timer = setInterval(() => {
      nowMs = Date.now();
    }, 250);
    return () => clearInterval(timer);
  });

  $effect(() => {
    if (remoteVideoEl !== null) {
      remoteVideoEl.srcObject = store.remoteStream;
    }
    if (localVideoEl !== null) {
      localVideoEl.srcObject = store.localStream;
    }
  });

  $effect(() => {
    const callId = call?.callId;
    if (callId !== undefined && callId.length > 0) {
      void store.refreshAudioOutputs();
    }
  });

  $effect(() => {
    const el = remoteVideoEl as (HTMLMediaElement & { setSinkId?: (id: string) => Promise<void> }) | null;
    const deviceId = call?.audioOutputId ?? '';
    if (el !== null && typeof el.setSinkId === 'function' && el.sinkId !== deviceId) {
      void el.setSinkId(deviceId).catch(() => undefined);
    }
  });

  const dockButton =
    'inline-flex items-center justify-center rounded-full border border-outline bg-surface-card text-on-surface transition-colors duration-state-change ease-state-change hover:border-on-surface-muted active:scale-95';
</script>

{#if call !== null && call.state === 'incoming-ringing'}
  <div
    class="fixed inset-0 z-[60] flex items-center justify-center overflow-y-auto p-md"
    style="background: rgba(0,0,0,0.65)"
    role="dialog"
    aria-modal="true"
    aria-label="Incoming encrypted call"
  >
    <section class="my-auto flex w-full max-w-[340px] [overflow-wrap:anywhere] flex-col items-center gap-md rounded-xl border border-outline bg-surface-elevated p-xl text-center">
      <div class="flex h-20 w-20 items-center justify-center rounded-full border border-outline bg-surface-card" role="img" aria-label="{displayName} avatar">
        <span class="font-headline text-headline-lg text-on-surface">{initialsOf(displayName)}</span>
      </div>
      <div class="flex max-w-full flex-col gap-xs">
        <h2 class="truncate font-title text-title-md text-on-surface">{displayName}</h2>
        <span class="font-mono text-mono-sm tracking-wider text-on-surface-muted tabular-nums">
          ENCRYPTED {call.video ? 'VIDEO' : 'VOICE'} CALL
        </span>
      </div>
      <div class="flex items-center justify-center gap-md">
        <button
          type="button"
          aria-label="Decline call"
          onclick={() => store.declineCall()}
          class="inline-flex items-center justify-center rounded-full bg-danger text-on-danger active:scale-95 h-11 w-11 sm:h-[52px] sm:w-[52px]"
        >
          <span class="inline-flex" style="transform: rotate(135deg)"><Icon name="phone" size={22} /></span>
        </button>
        <button
          type="button"
          aria-label="Accept voice call"
          onclick={() => void store.acceptCall(false)}
          class="inline-flex items-center justify-center rounded-full bg-primary text-on-primary active:scale-95 h-11 w-11 sm:h-[52px] sm:w-[52px]"
        >
          <Icon name="phone" size={22} />
        </button>
        <button
          type="button"
          aria-label="Accept video call"
          onclick={() => void store.acceptCall(true)}
          class="inline-flex items-center justify-center rounded-full bg-primary-container text-primary active:scale-95 h-11 w-11 sm:h-[52px] sm:w-[52px]"
        >
          <Icon name="video" size={22} />
        </button>
      </div>
    </section>
  </div>
{:else if call !== null && call.state === 'ended'}
  <div
    class="fixed inset-0 z-[60] flex items-center justify-center overflow-y-auto p-md"
    style="background: rgba(0,0,0,0.65)"
    role="dialog"
    aria-modal="true"
    aria-label="Call ended"
  >
    <section class="my-auto flex w-full max-w-[340px] [overflow-wrap:anywhere] flex-col items-center gap-md rounded-xl border border-outline bg-surface-elevated p-xl text-center">
      <div class="flex h-16 w-16 items-center justify-center rounded-full border border-outline bg-surface-card">
        <Icon name="phone" size={26} class="text-on-surface-muted" />
      </div>
      <div class="flex max-w-full flex-col gap-xs">
        <h2 class="font-title text-title-md text-on-surface">Call ended</h2>
        <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
          {displayName} • {timerText}{call.failureReason ? ` • ${call.failureReason}` : call.endReason !== null ? ` • ${call.endReason}` : ''}
        </span>
      </div>
      <button
        type="button"
        onclick={() => store.dismissCall()}
        class="inline-flex min-h-[44px] items-center justify-center rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
      >
        Close
      </button>
    </section>
  </div>
{:else if call !== null && active}
  <div
    class="fixed inset-0 z-[60] flex flex-col justify-between bg-gradient-to-b from-surface-video via-surface-elevated to-surface p-lg"
    style="padding-top: max(env(safe-area-inset-top), 16px); padding-bottom: max(env(safe-area-inset-bottom), 16px)"
    role="dialog"
    aria-modal="true"
    aria-label="Encrypted call in progress"
  >
    <!-- Remote surface -->
    {#if call.video}
      <video
        bind:this={remoteVideoEl}
        class="absolute inset-0 h-full w-full object-cover"
        autoplay
        playsinline
        aria-label="Remote video"
      ></video>
    {:else}
      <div class="pointer-events-none absolute inset-0 flex flex-col items-center justify-center pb-20 select-none">
        <div class="mb-md flex h-28 w-28 items-center justify-center rounded-full border border-outline bg-surface-card">
          <span class="font-headline text-headline-lg text-on-surface-muted">{initialsOf(displayName)}</span>
        </div>
        <span class="max-w-full truncate px-lg font-title text-title-md text-on-surface">{displayName}</span>
        <span class="mt-xs font-mono text-mono-sm text-on-surface-muted tabular-nums">Encrypted voice call</span>
      </div>
      <audio bind:this={remoteVideoEl} autoplay aria-label="Remote audio"></audio>
    {/if}

    <!-- Top status + PiP -->
    <div class="relative z-10 flex flex-col gap-sm">
      <header class="flex items-center justify-between gap-sm">
        <div class="inline-flex min-w-0 items-center gap-xs rounded-full border border-outline bg-surface px-md py-xs" style="opacity: 0.92">
          <Icon name="lock" size={14} class="shrink-0 text-primary" />
          <span class="truncate font-label text-label-sm whitespace-nowrap text-on-surface">E2EE • {displayName}</span>
          <span class="text-outline" aria-hidden="true">|</span>
          <span class="shrink-0 font-mono text-mono-sm whitespace-nowrap text-on-surface-muted tabular-nums">{timerText}</span>
        </div>
        <div class="inline-flex shrink-0 items-center gap-xs rounded-full border border-outline bg-surface px-md py-xs" style="opacity: 0.92">
          <span
            class="h-1.5 w-1.5 shrink-0 rounded-full {call.usingTurn === true ? 'bg-warning' : 'bg-primary relay-dot'}"
            aria-hidden="true"
          ></span>
          <span class="font-mono text-mono-sm whitespace-nowrap text-on-surface-muted tabular-nums">{qualityText}</span>
        </div>
      </header>

      {#if call.video}
        <div class="flex justify-end">
          <div
            class="relative flex flex-col items-center justify-center overflow-hidden rounded-lg border border-outline-pip bg-surface-card"
            style="height: min(136px, 26dvh); aspect-ratio: 12/17;"
            aria-label="Your camera preview"
          >
            {#if call.cameraOff}
              <Icon name="video" size={28} class="text-on-surface-muted" />
            {:else}
              <video bind:this={localVideoEl} class="h-full w-full object-cover" autoplay muted playsinline aria-label="Self view"></video>
            {/if}
            <div class="absolute bottom-sm left-sm">
              <span class="inline-flex items-center rounded-sm border border-outline bg-surface px-sm py-xs font-label text-label-sm text-on-surface">You</span>
            </div>
          </div>
        </div>
      {/if}

      {#if call.state === 'outgoing-ringing'}
        <p class="text-center font-mono text-mono-sm text-on-surface-muted tabular-nums" role="status">CALLING…</p>
      {:else if call.state === 'connecting'}
        <p class="text-center font-mono text-mono-sm text-on-surface-muted tabular-nums" role="status">CONNECTING…</p>
      {/if}
    </div>

    <!-- Bottom control dock -->
    <footer class="relative z-10 flex shrink-0 justify-center">
      <div role="toolbar" aria-label="Call controls" class="inline-flex items-center justify-center gap-sm rounded-full border border-outline bg-surface-elevated p-sm">
        <button
          type="button"
          aria-label={call.muted ? 'Unmute microphone' : 'Mute microphone'}
          aria-pressed={call.muted}
          onclick={() => store.toggleCallMute()}
          class="{dockButton} relative h-11 w-11 sm:h-[52px] sm:w-[52px]"
        >
          <Icon name="mic" size={22} class={call.muted ? 'text-danger' : 'text-on-surface'} />
          {#if call.muted}
            <span aria-hidden="true" class="absolute h-0.5 w-7 rotate-45 bg-danger"></span>
          {/if}
        </button>
        <button
          type="button"
          aria-label={call.cameraOff ? 'Turn camera on' : 'Turn camera off'}
          aria-pressed={!call.cameraOff}
          onclick={() => store.toggleCallCamera()}
          class="relative inline-flex items-center justify-center rounded-full border transition-colors duration-state-change ease-state-change active:scale-95 {call.cameraOff
            ? 'border-outline bg-surface-card text-on-surface'
            : 'border-outline-outgoing bg-primary-container text-primary'} h-11 w-11 sm:h-[52px] sm:w-[52px]"
        >
          <Icon name="video" size={22} filled={!call.cameraOff} />
          {#if call.cameraOff}
            <span aria-hidden="true" class="absolute h-0.5 w-7 rotate-45 bg-on-surface"></span>
          {/if}
        </button>
        {#if call.video && !call.cameraOff}
          <button
            type="button"
            aria-label="Flip front or back camera"
            onclick={() => store.flipCallCamera()}
            class="{dockButton} h-11 w-11 sm:h-[52px] sm:w-[52px]"
          >
            <Icon name="flip" size={22} />
          </button>
        {/if}
        {#if remoteVideoEl && typeof remoteVideoEl.setSinkId === 'function' && store.audioOutputs.length > 0}
        <label class="relative inline-flex h-11 w-11 items-center justify-center gap-xs rounded-full border border-outline bg-surface-card text-on-surface focus-within:border-primary sm:h-[52px] sm:w-auto sm:px-md">
          <span class="sr-only">Audio output device</span>
          <Icon name="volume" size={20} class="shrink-0" />
          <select
            aria-label="Audio output device"
            class="absolute inset-0 w-full max-w-[130px] bg-surface-card font-label text-label-sm text-on-surface opacity-0 sm:static sm:w-auto sm:opacity-100"
            value={call.audioOutputId}
            onchange={(e) => store.setCallAudioOutput((e.currentTarget as HTMLSelectElement).value)}
          >
            <option value="">Default output</option>
            {#each store.audioOutputs as device (device.deviceId)}
              <option value={device.deviceId}>{device.label || 'Audio output'}</option>
            {/each}
          </select>
        </label>
        {/if}
        <button
          type="button"
          aria-label="End encrypted call"
          onclick={() => store.endActiveCall()}
          class="inline-flex items-center justify-center rounded-full bg-danger text-on-danger transition-transform duration-state-change ease-state-change active:scale-95 h-11 w-11 sm:h-[52px] sm:w-[52px]"
        >
          <span class="inline-flex" style="transform: rotate(135deg)"><Icon name="phone" size={22} /></span>
        </button>
      </div>
    </footer>
  </div>
{/if}
