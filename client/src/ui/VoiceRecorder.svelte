<script lang="ts">
  import { onDestroy, onMount } from 'svelte';

  import type { VoiceNoteInfo } from '../state/chatStore.svelte';
  import { formatDurationMs } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    connected: boolean;
    onSend: (info: VoiceNoteInfo) => void;
    onCancel: () => void;
  }

  let pending = $state.raw<VoiceNoteInfo | null>(null);
  let { connected, onSend, onCancel }: Props = $props();

  const MAX_DURATION_MS = 5 * 60 * 1000;
  const MIME_CANDIDATES = [
    'audio/webm;codecs=opus',
    'audio/mp4;codecs=opus',
    'audio/webm',
    'audio/mp4',
    'audio/ogg;codecs=opus',
  ] as const;

  let disposed = false;
  let recording = $state(false);
  let elapsedMs = $state(0);
  let peaks = $state<number[]>([]);
  let error = $state<string | null>(null);

  let stream: MediaStream | null = null;
  let recorder: MediaRecorder | null = null;
  let audioCtx: AudioContext | null = null;
  let chunks: Blob[] = [];
  let startedAt = 0;
  let mimeType = '';
  let rafId = 0;
  let timer: ReturnType<typeof setInterval> | null = null;
  let lastSampleAt = 0;
  let finishing: 'send' | 'cancel' | null = null;
  let analyser: AnalyserNode | null = null;

  // Last 28 live bars, peak-normalized against the whole clip's max (18–100%).
  const visiblePeaks = $derived(peaks.slice(-28));
  const visibleHeights = $derived.by(() => {
    const window = peaks.slice(-28);
    if (window.length === 0) return [] as number[];
    let max = 0;
    for (const p of peaks) if (p > max) max = p;
    if (max <= 0) return window.map(() => 18);
    return window.map((p) => Math.round(18 + 82 * (p / max)));
  });

  function pickMimeType(): string {
    if (typeof MediaRecorder === 'undefined') return '';
    for (const candidate of MIME_CANDIDATES) {
      try {
        if (MediaRecorder.isTypeSupported(candidate)) return candidate;
      } catch {
        // try next candidate
      }
    }
    return '';
  }

  function cleanupAudio(): void {
    cancelAnimationFrame(rafId);
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
    stream?.getTracks().forEach((track) => track.stop());
    stream = null;
    recorder = null;
    analyser = null;
    if (audioCtx !== null) {
      void audioCtx.close().catch(() => undefined);
      audioCtx = null;
    }
    recording = false;
  }

  function measureLoop(): void {
    if (!recording || analyser === null) return;
    const now = performance.now();
    if (now - lastSampleAt >= 180) {
      lastSampleAt = now;
      const buffer = new Uint8Array(analyser.fftSize);
      analyser.getByteTimeDomainData(buffer);
      let sum = 0;
      for (const v of buffer) {
        const centered = (v - 128) / 128;
        sum += centered * centered;
      }
      const rms = Math.sqrt(sum / buffer.length);
      const peak = Math.max(0.04, Math.min(1, rms * 3.2));
      peaks = [...peaks, peak].slice(-1500);
    }
    rafId = requestAnimationFrame(measureLoop);
  }

  function stop(intent: 'send' | 'cancel'): void {
    if (pending && intent === 'send') {
      if (connected) onSend(pending);
      return;
    }
    if (recorder === null || recorder.state === 'inactive') {
      cleanupAudio();
      if (intent === 'cancel') onCancel();
      return;
    }
    finishing = intent;
    recorder.stop();
  }

  async function start(): Promise<void> {
    error = null;
    const nav = navigator as Navigator & { mediaDevices?: MediaDevices };
    if (typeof MediaRecorder === 'undefined' || nav.mediaDevices?.getUserMedia === undefined) {
      error = 'Voice notes are not supported in this browser.';
      return;
    }
    mimeType = pickMimeType();
    try {
      stream = await nav.mediaDevices.getUserMedia({ audio: true });
      if (disposed) return cleanupAudio();
    } catch {
      error = 'Microphone permission denied.';
      return;
    }
    try {
      const AudioCtor = (globalThis as unknown as { AudioContext?: typeof AudioContext; webkitAudioContext?: typeof AudioContext }).AudioContext
        ?? (globalThis as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (AudioCtor !== undefined) {
        audioCtx = new AudioCtor();
        await audioCtx.resume().catch(() => undefined);
        if (disposed) return;
        const source = audioCtx.createMediaStreamSource(stream);
        analyser = audioCtx.createAnalyser();
        analyser.fftSize = 256;
        source.connect(analyser);
      }
    } catch {
      analyser = null; // meter is decorative; recording still works
    }
    chunks = [];
    peaks = [];
    elapsedMs = 0;
    lastSampleAt = 0;
    recorder = new MediaRecorder(stream, {
      ...(mimeType.length > 0 ? { mimeType } : {}),
      audioBitsPerSecond: 20_000,
    });
    recorder.ondataavailable = (event) => {
      if (event.data.size > 0) chunks.push(event.data);
    };
    recorder.onstop = () => {
      const durationMs = Math.min(MAX_DURATION_MS, Date.now() - startedAt);
      const blob = new Blob(chunks, { type: mimeType || recorder?.mimeType || 'audio/webm' });
      const intent = finishing;
      const capturedPeaks = peaks.slice();
      const capturedType = mimeType || blob.type;
      cleanupAudio();
      finishing = null;
      if (intent === 'send' && blob.size > 0) {
        const info = { blob, durationMs, peaks: capturedPeaks, contentType: capturedType };
        if (connected) onSend(info);
        else pending = info;
      } else if (intent === 'cancel') {
        onCancel();
      }
    };
    recording = true;
    startedAt = Date.now();
    recorder.start(250);
    rafId = requestAnimationFrame(measureLoop);
    timer = setInterval(() => {
      elapsedMs = Date.now() - startedAt;
      if (elapsedMs >= MAX_DURATION_MS) {
        stop('send'); // hard cap: finalize and send at 5 minutes
      }
    }, 100);
  }

  onMount(() => {
    void start().catch(() => {
      cleanupAudio();
      error = 'Could not start recording. Check your microphone and try again.';
    });
  });

  onDestroy(() => {
    disposed = true;
    finishing = null;
    try {
      if (recorder !== null && recorder.state !== 'inactive') {
        recorder.stop();
      }
    } catch {
      // already stopped
    }
    cleanupAudio();
  });
</script>

<div class="flex flex-col gap-sm" role="group" aria-label="Record voice note">
  {#if error !== null}
    <p role="alert" class="font-body text-body-sm text-danger">{error}</p>
    <div class="flex justify-end">
      <button
        type="button"
        onclick={onCancel}
        class="inline-flex min-h-[40px] items-center justify-center rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-95"
      >
        Close
      </button>
    </div>
  {:else}
    <div class="flex items-center gap-sm">
      <span class="h-2.5 w-2.5 shrink-0 rounded-full bg-danger {recording ? 'relay-dot' : ''}" aria-hidden="true"></span>
      <span class="shrink-0 font-mono text-mono-md text-on-surface tabular-nums">{formatDurationMs(elapsedMs)}</span>
      <div class="flex h-8 flex-1 items-center gap-[2px] overflow-hidden" aria-hidden="true">
        {#each visibleHeights as heightPct, i (i)}
          <span
            class="w-1 shrink-0 rounded-full bg-primary"
            style="height: {heightPct}%"
          ></span>
        {/each}
        {#if visiblePeaks.length === 0}
          <span class="font-mono text-mono-sm text-on-surface-muted">listening…</span>
        {/if}
      </div>
      <button
        type="button"
        aria-label="Cancel voice note"
        onclick={() => stop('cancel')}
        class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-danger transition-colors hover:bg-surface-card active:scale-95"
      >
        <Icon name="trash" size={18} />
      </button>
      <button
        type="button"
        aria-label={recording && !connected ? 'Stop recording and keep voice note' : 'Send voice note'}
        disabled={pending ? !connected : !recording}
        onclick={() => stop('send')}
        class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-primary text-on-primary transition-opacity active:scale-95 disabled:opacity-50"
      >
        {#if recording && !connected}
          <span class="h-3 w-3 rounded-sm bg-on-primary"></span>
        {:else}
          <Icon name="send" size={18} />
        {/if}
      </button>
    </div>
    <p class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{pending ? (connected ? 'Voice note ready. Tap send.' : 'Voice note paused. Stay here to send after reconnecting.') : 'OPUS • 20 KBPS • MAX 5:00 • LOCAL ENCRYPTION'}</p>
  {/if}
</div>
