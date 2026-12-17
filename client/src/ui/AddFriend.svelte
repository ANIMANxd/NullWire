<script lang="ts">
  import { onDestroy } from 'svelte';

  import type { ChatStore } from '../state/chatStore.svelte';
  import { compactContactQr, contactLink, shortDeviceId } from '../state/contactCard';
  import Icon from './icons/Icon.svelte';
  import QrCode from './QrCode.svelte';

  interface Props {
    open: boolean;
    store: ChatStore;
    onClose: () => void;
    onAdded: (peerDeviceIdHex: string) => void;
  }

  let { open, store, onClose, onAdded }: Props = $props();

  let tab = $state<'card' | 'scan'>('card');
  let copied = $state(false);
  let manualCopy = $state(false);
  const card = $derived(open ? store.ownContactCard() : '');
  const qr = $derived.by(() => {
    try { return compactContactQr(card); } catch { return card; }
  });
  let enlarged = $state(false);
  const link = $derived.by(() => {
    if (!card) return '';
    // A packaged webview's local origin isn't reachable from a friend's phone.
    const configured: unknown = import.meta.env['VITE_PUBLIC_APP_ORIGIN'];
    const localDev = import.meta.env.DEV && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
    const hosted = location.protocol === 'https:' && location.hostname !== 'tauri.localhost';
    const origin = typeof configured === 'string' && configured ? configured :
      (hosted || localDev ? location.origin : 'https://nullwire-relay.aniruddha05bhide321.workers.dev');
    return contactLink(card, origin);
  });
  let friendName = $state('');
  let pasteText = $state('');
  let scanError = $state<string | null>(null);
  let busy = $state(false);
  let scanning = $state(false);
  let videoEl = $state<HTMLVideoElement | null>(null);

  let cameraRequest = 0;
  let stream: MediaStream | null = null;
  let scanTimer: ReturnType<typeof setInterval> | null = null;
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  function stopCamera(): void {
    cameraRequest++;
    scanning = false;
    if (scanTimer !== null) {
      clearInterval(scanTimer);
      scanTimer = null;
    }
    stream?.getTracks().forEach((track) => track.stop());
    stream = null;
    if (videoEl !== null) {
      videoEl.srcObject = null;
    }
  }

  onDestroy(() => {
    stopCamera();
    if (copyTimer !== null) clearTimeout(copyTimer);
  });

  $effect(() => {
    if (!open) {
      enlarged = false;
      copied = false;
      manualCopy = false;
      stopCamera();
    }
  });

  async function copyLink(): Promise<void> {
    try {
      await navigator.clipboard.writeText(link);
    } catch {
      // Clipboard API unavailable (permissions/insecure context): select-and-copy fallback.
      const ta = document.createElement('textarea');
      ta.value = link;
      document.body.appendChild(ta);
      ta.select();
      try {
        if (!document.execCommand('copy')) throw new Error();
      } catch {
        manualCopy = true;
        ta.remove();
        return;
      }
      ta.remove();
    }
    manualCopy = false;
    copied = true;
    if (copyTimer !== null) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => {
      copied = false;
    }, 2000);
  }

  async function shareCard(): Promise<void> {
    if (typeof navigator.share === 'function') {
      try {
        await navigator.share({ title: 'Add me on NullWire', url: link });
        return;
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') return;
      }
    }
    await copyLink();
  }

  async function handleAdd(text: string): Promise<void> {
    scanError = null;
    busy = true;
    try {
      const peerId = await store.addContactFromText(text, friendName.trim().length > 0 ? friendName : undefined);
      stopCamera();
      pasteText = '';
      friendName = '';
      if (open) onAdded(peerId);
    } catch (e) {
      scanError = e instanceof Error ? e.message : 'Could not add that contact. Check the card and try again.';
    } finally {
      busy = false;
    }
  }

  interface DetectedCode {
    rawValue: string;
  }
  type BarcodeDetectorCtor = new (options: { formats: string[] }) => {
    detect: (source: HTMLVideoElement) => Promise<DetectedCode[]>;
  };

  async function startCamera(): Promise<void> {
    scanError = null;
    const nav = navigator as Navigator & { mediaDevices?: MediaDevices };
    if (nav.mediaDevices?.getUserMedia === undefined) {
      scanError = 'Camera access is not available here — paste the contact link below instead.';
      return;
    }
    const Detector = (globalThis as unknown as { BarcodeDetector?: BarcodeDetectorCtor }).BarcodeDetector;
    let detector: InstanceType<BarcodeDetectorCtor>;
    try {
      if (!Detector) throw new Error();
      detector = new Detector({ formats: ['qr_code'] });
    } catch {
      scanError = 'QR scanning is unavailable. Paste the contact link below.';
      return;
    }
    stopCamera();
    const request = cameraRequest;
    try {
      const acquired = await nav.mediaDevices.getUserMedia({ video: { facingMode: 'environment' }, audio: false });
      if (request !== cameraRequest) {
        acquired.getTracks().forEach((track) => track.stop());
        return;
      }
      stream = acquired;
    } catch {
      if (request !== cameraRequest) return;
      scanError = 'Camera permission denied — paste the contact link below instead.';
      return;
    }
    scanning = true;
    // Wait a tick so the <video> element is mounted before attaching.
    await new Promise((resolve) => setTimeout(resolve, 0));
    if (videoEl !== null) {
      videoEl.srcObject = stream;
      await videoEl.play().catch(() => undefined);
    }
    if (request !== cameraRequest) return;
    scanTimer = setInterval(() => {
      if (videoEl === null || !scanning) return;
      void detector
        .detect(videoEl)
        .then((codes) => {
          if (busy || request !== cameraRequest) return;
          const first = codes[0];
          if (first !== undefined && first.rawValue.length > 0) {
            stopCamera();
            pasteText = first.rawValue;
            void handleAdd(first.rawValue);
          }
        })
        .catch(() => undefined);
    }, 350);
  }
</script>

{#if open}
  <div
    class="fixed inset-0 z-50 flex items-end justify-center md:items-center"
    style="background: rgba(0,0,0,0.65)"
    role="dialog"
    aria-modal="true"
    aria-label="Add friend"
  >
    <div
      class="flex max-h-[min(94dvh,calc(100dvh-env(safe-area-inset-top)))] [&>*]:shrink-0 w-full flex-col gap-lg overflow-y-auto rounded-t-xl border border-outline bg-surface p-lg md:max-w-[32rem] md:rounded-xl"
      style="padding-bottom: max(env(safe-area-inset-bottom), 16px)"
    >
      <header class="sticky -top-lg z-10 -my-lg flex items-center bg-surface py-lg gap-sm">
        <button
          type="button"
          aria-label="Close add friend"
          onclick={() => {
            stopCamera();
            onClose();
          }}
          class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors hover:bg-surface-card active:scale-95"
        >
          <Icon name="chevron-left" size={20} />
        </button>
        <div class="flex min-w-0 flex-1 flex-col gap-xs">
          <h2 class="font-headline text-headline-lg leading-tight text-on-surface">Add Friend</h2>
          <p class="font-body text-body-sm text-on-surface-muted">
            Exchange keys directly — no phone number or email required
          </p>
        </div>
      </header>

      <div role="tablist" aria-label="Add friend mode" class="grid grid-cols-2 gap-xs rounded-full border border-outline bg-surface-elevated p-xs">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'card'}
          onclick={() => {
            tab = 'card';
            stopCamera();
          }}
          class="min-h-10 rounded-full font-label text-label-md transition-colors {tab === 'card'
            ? 'bg-surface-segment-active text-on-surface'
            : 'text-on-surface-muted hover:text-on-surface'}"
        >
          My QR Card
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'scan'}
          onclick={() => {
            tab = 'scan';
          }}
          class="min-h-10 rounded-full font-label text-label-md transition-colors {tab === 'scan'
            ? 'bg-surface-segment-active text-on-surface'
            : 'text-on-surface-muted hover:text-on-surface'}"
        >
          Scan Friend
        </button>
      </div>

      {#if tab === 'card'}
        <section aria-label="Your NullWire QR identity card" class="flex flex-col items-center gap-lg rounded-xl border border-outline bg-surface-elevated p-xl">
          <button type="button" class="flex max-w-full flex-col items-center gap-xs text-label-sm text-on-surface-muted"
            aria-pressed={enlarged} aria-label="Enlarge QR code" onclick={() => enlarged = !enlarged}>
            <QrCode text={qr} label="Your NullWire public key QR code" size={enlarged ? 296 : 176} />
            {enlarged ? 'Show smaller' : 'Tap to enlarge'}
          </button>
          <div class="flex max-w-full flex-col items-center gap-xs">
            <h3 class="max-w-full text-center font-headline text-headline-lg [overflow-wrap:anywhere] text-on-surface">{store.displayName || 'You'}</h3>
            {#if store.own !== null}
              <span class="inline-flex items-center rounded-sm border border-outline bg-surface-card px-sm py-xs font-mono text-mono-sm text-on-surface-muted tabular-nums">
                {shortDeviceId(store.own.deviceIdHex)}
              </span>
            {/if}
          </div>
          <div class="grid w-full grid-cols-2 gap-sm">
            <button
              type="button"
              onclick={() => void copyLink()}
              class="inline-flex min-h-[44px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-sm font-label text-label-md text-on-surface transition-colors hover:border-on-surface-muted active:scale-95"
            >
              <Icon name="copy" size={16} />
              <span class="min-w-0">{copied ? 'Copied' : 'Copy link'}</span>
            </button>
            <button
              type="button"
              onclick={() => void shareCard()}
              class="inline-flex min-h-[44px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface transition-colors hover:border-on-surface-muted active:scale-95"
            >
              <Icon name="share" size={16} />
              <span class="min-w-0">Share link</span>
            </button>
          </div>
          <p class="text-center font-body text-body-sm text-on-surface-muted" role="status">
            {#if manualCopy}
              Select and copy your link below.
            {:else}
              Friends can tap your link to open a chat with you. Share it privately.
            {/if}
          </p>
          {#if manualCopy}
            <textarea aria-label="Your contact link" readonly rows="3" value={link}
              onfocus={(event) => event.currentTarget.select()}
              class="w-full rounded-md border border-outline bg-surface p-sm font-mono text-mono-sm text-on-surface"></textarea>
          {/if}
        </section>
      {:else}
        <div class="flex flex-col gap-lg">
          <section aria-label="Scan a friend's QR card" class="flex flex-col items-center gap-lg rounded-xl border border-outline bg-surface-elevated p-xl">
            {#if scanning}
              <video
                bind:this={videoEl}
                class="h-56 w-56 rounded-md border border-outline bg-surface object-cover"
                autoplay
                playsinline
                muted
                aria-label="Camera preview for QR scanning"
              ></video>
              <button
                type="button"
                onclick={stopCamera}
                class="inline-flex min-h-[44px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-lg font-label text-label-md text-on-surface active:scale-95"
              >
                <Icon name="camera" size={16} />
                <span>Stop camera</span>
              </button>
            {:else}
              <div class="flex h-56 w-56 flex-col items-center justify-center gap-sm rounded-md border border-outline bg-surface">
                <Icon name="qr" size={40} class="text-primary" />
                <span class="px-md text-center font-body text-body-sm text-on-surface-muted">
                  Point the camera at a friend's NullWire QR card
                </span>
              </div>
              <button
                type="button"
                onclick={() => void startCamera()}
                class="inline-flex min-h-[44px] items-center justify-center gap-xs rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
              >
                <Icon name="camera" size={16} />
                <span>Scan with camera</span>
              </button>
            {/if}
            <span class="font-mono text-mono-sm text-on-surface-muted">Local camera • Zero telemetry</span>
          </section>

          <section aria-label="Or paste a contact link" class="flex flex-col gap-md rounded-xl border border-outline bg-surface-elevated p-lg">
            <h3 class="font-title text-title-md text-on-surface">Paste their contact link</h3>
            <div class="flex flex-col gap-xs">
              <label class="font-label text-label-md text-on-surface" for="addfriend-name">Their display name (optional)</label>
              <input
                id="addfriend-name"
                type="text"
                maxlength="40"
                placeholder="Name on their card"
                class="w-full rounded-md border border-outline bg-surface px-md py-sm font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none"
                bind:value={friendName}
              />
            </div>
            <div class="flex flex-col gap-xs">
              <label class="font-label text-label-md text-on-surface" for="addfriend-paste">Contact link or card text</label>
              <textarea
                id="addfriend-paste"
                rows="3"
                spellcheck="false"
                placeholder="Paste a NullWire link or card"
                class="w-full resize-y rounded-md border border-outline bg-surface px-md py-sm font-mono text-mono-sm break-all text-on-surface placeholder:text-on-surface-muted focus:border-on-surface-muted focus:outline-none"
                bind:value={pasteText}
              ></textarea>
            </div>
            {#if scanError !== null}
              <p role="alert" class="font-body text-body-sm text-danger">{scanError}</p>
            {/if}
            <button
              type="button"
              disabled={busy || pasteText.trim().length === 0}
              onclick={() => void handleAdd(pasteText)}
              class="inline-flex min-h-[44px] w-full items-center justify-center gap-xs rounded-full bg-primary font-label text-label-md text-on-primary active:scale-95 disabled:opacity-50"
            >
              <Icon name="user-plus" size={16} />
              <span>{busy ? 'Adding…' : 'Add contact'}</span>
            </button>
          </section>
        </div>
      {/if}
    </div>
  </div>
{/if}
