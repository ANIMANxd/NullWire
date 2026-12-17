<script lang="ts">
  import type { DemoStore } from '../demo/demoStore.svelte';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: DemoStore;
  }

  let { store }: Props = $props();

  const panelTitle = $derived.by(() => {
    switch (store.panel) {
      case 'settings':
        return 'Demo settings';
      case 'vault':
        return 'Vault & privacy';
      case 'calls':
        return 'Calls';
      case 'add-friend':
        return 'Add friend';
      case 'create-group':
        return 'Create group';
      default:
        return '';
    }
  });
</script>

{#if store.lightbox !== null}
  <div
    class="fixed inset-0 z-[80] flex items-center justify-center p-md"
    style="background: rgba(0,0,0,0.92)"
    role="dialog"
    aria-modal="true"
    aria-label="Demo media preview"
    tabindex="-1"
    onclick={(event) => {
      if (event.target === event.currentTarget) store.closeLightbox();
    }}
    onkeydown={(event) => {
      if (event.key === 'Escape') store.closeLightbox();
    }}
  >
    <button
      type="button"
      aria-label="Close demo preview"
      onclick={() => store.closeLightbox()}
      class="absolute top-md right-md inline-flex h-10 w-10 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface active:scale-95"
      style="margin-top: env(safe-area-inset-top)"
    >
      <Icon name="x" size={20} />
    </button>

    {#if store.lightbox.kind === 'image'}
      <div class="flex max-h-full max-w-full flex-col items-center gap-sm">
        <img
          src={store.lightbox.src}
          alt={store.lightbox.alt}
          class="max-h-[78dvh] max-w-[95vw] rounded-md border border-outline object-contain"
        />
        <div class="flex max-w-[calc(100%-2rem)] items-center gap-sm rounded-full border border-outline bg-surface-elevated px-md py-xs">
          <span class="min-w-0 truncate font-mono text-mono-sm text-on-surface-muted tabular-nums">
            {store.lightbox.name} • {store.lightbox.sizeLabel} • LOCAL DEMO SAMPLE
          </span>
        </div>
        <p class="max-w-[30rem] text-center font-body text-body-sm text-on-surface-muted">
          Demo image bundled locally — not uploaded, encrypted, or fetched from a network.
        </p>
      </div>
    {:else}
      <div class="flex max-h-[85dvh] w-full max-w-[32rem] flex-col gap-md rounded-xl border border-outline bg-surface p-lg">
        <header class="flex items-start justify-between gap-sm">
          <div class="flex min-w-0 items-center gap-sm">
            <span class="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-outline bg-surface-elevated text-primary">
              <Icon name="file" size={19} />
            </span>
            <div class="flex min-w-0 flex-col">
              <span class="truncate font-title text-title-md text-on-surface">{store.lightbox.name}</span>
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{store.lightbox.sizeLabel} • LOCAL DEMO ATTACHMENT</span>
            </div>
          </div>
          <button
            type="button"
            aria-label="Close demo file preview"
            onclick={() => store.closeLightbox()}
            class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface active:scale-95"
          >
            <Icon name="x" size={16} />
          </button>
        </header>
        <pre class="min-h-0 overflow-y-auto whitespace-pre-wrap rounded-md border border-outline bg-surface-elevated p-md font-mono text-body-sm text-on-surface">{store.lightbox.content}</pre>
        <p class="font-body text-body-sm text-on-surface-muted">
          Local demo text attachment — no file was uploaded, transferred, or saved.
        </p>
      </div>
    {/if}
  </div>
{/if}

{#if store.dialog !== null}
  <div
    class="fixed inset-0 z-[70] flex items-end justify-center p-0 md:items-center md:p-lg"
    style="background: rgba(0,0,0,0.65)"
    role="dialog"
    aria-modal="true"
    aria-label={store.dialog.title}
    tabindex="-1"
    onclick={(event) => {
      if (event.target === event.currentTarget) store.closeDialog();
    }}
    onkeydown={(event) => {
      if (event.key === 'Escape') store.closeDialog();
    }}
  >
    <div
      class="flex w-full max-w-[32rem] flex-col gap-md rounded-t-xl border border-outline bg-surface p-lg md:rounded-xl"
      style="padding-bottom: max(env(safe-area-inset-bottom), 16px)"
    >
      <header class="flex items-start justify-between gap-sm">
        <h2 class="font-headline text-headline-lg text-on-surface">{store.dialog.title}</h2>
        <button
          type="button"
          aria-label="Close demo explanation"
          onclick={() => store.closeDialog()}
          class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface active:scale-95"
        >
          <Icon name="x" size={18} />
        </button>
      </header>
      <p class="font-body text-body-sm text-on-surface-muted">{store.dialog.body}</p>
      <div class="flex flex-col gap-sm sm:flex-row sm:justify-end">
        <button
          type="button"
          onclick={() => store.closeDialog()}
          class="inline-flex min-h-[44px] items-center justify-center rounded-full border border-outline bg-surface-elevated px-lg font-label text-label-md text-on-surface active:scale-95"
        >
          Back to demo
        </button>
        <a
          href="/"
          class="inline-flex min-h-[44px] items-center justify-center rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
        >
          Open Real App
        </a>
      </div>
    </div>
  </div>
{/if}

{#if store.panel !== 'none'}
  <div
    class="fixed inset-0 z-[60] flex items-end justify-center md:items-center"
    style="background: rgba(0,0,0,0.65)"
    role="dialog"
    aria-modal="true"
    aria-label={panelTitle}
    tabindex="-1"
    onclick={(event) => {
      if (event.target === event.currentTarget) store.closePanel();
    }}
    onkeydown={(event) => {
      if (event.key === 'Escape') store.closePanel();
    }}
  >
    <div
      class="flex max-h-[calc(100dvh-2rem)] w-full flex-col gap-lg overflow-y-auto rounded-t-xl border border-outline bg-surface p-lg md:max-w-[32rem] md:rounded-xl"
      style="padding-bottom: max(env(safe-area-inset-bottom), 16px)"
    >
      <header class="flex items-center justify-between gap-sm">
        <h2 class="font-headline text-headline-lg text-on-surface">{panelTitle}</h2>
        <button
          type="button"
          aria-label="Close demo panel"
          onclick={() => store.closePanel()}
          class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface hover:bg-surface-card active:scale-95"
        >
          <Icon name="x" size={18} />
        </button>
      </header>

      {#if store.panel === 'settings' || store.panel === 'vault'}
        <section class="flex flex-col gap-sm" aria-label="Theme">
          <span id="demo-theme-label" class="font-label text-label-md text-on-surface">Theme</span>
          <div role="group" aria-labelledby="demo-theme-label" class="grid grid-cols-2 gap-xs rounded-full border border-outline bg-surface-elevated p-xs">
            <button
              type="button"
              aria-pressed={store.theme === 'dark'}
              onclick={() => store.setTheme('dark')}
              class="inline-flex min-h-10 items-center justify-center gap-xs rounded-full font-label text-label-md transition-colors {store.theme === 'dark' ? 'bg-primary text-on-primary' : 'text-on-surface-muted hover:text-on-surface'}"
            >
              <Icon name="moon" size={15} />
              <span>Dark</span>
            </button>
            <button
              type="button"
              aria-pressed={store.theme === 'light'}
              onclick={() => store.setTheme('light')}
              class="inline-flex min-h-10 items-center justify-center gap-xs rounded-full font-label text-label-md transition-colors {store.theme === 'light' ? 'bg-primary text-on-primary' : 'text-on-surface-muted hover:text-on-surface'}"
            >
              <Icon name="sun" size={15} />
              <span>Light</span>
            </button>
          </div>
        </section>

        <section class="flex flex-col gap-sm rounded-lg border border-outline bg-surface-elevated p-md" aria-label="Privacy in the real NullWire">
          <h3 class="font-title text-title-md text-on-surface">Privacy in the real NullWire</h3>
          <ul class="flex flex-col gap-sm">
            <li class="flex items-start gap-sm">
              <Icon name="lock" size={16} class="mt-0.5 shrink-0 text-primary" />
              <span class="font-body text-body-sm text-on-surface-muted"><span class="text-on-surface">Zero-disk relay</span> — encrypted frames stay in RAM only and are wiped when acked.</span>
            </li>
            <li class="flex items-start gap-sm">
              <Icon name="shield-check" size={16} filled class="mt-0.5 shrink-0 text-primary" />
              <span class="font-body text-body-sm text-on-surface-muted"><span class="text-on-surface">End-to-end encryption</span> — X3DH and Double Ratchet with XChaCha20-Poly1305.</span>
            </li>
            <li class="flex items-start gap-sm">
              <Icon name="smartphone" size={16} class="mt-0.5 shrink-0 text-primary" />
              <span class="font-body text-body-sm text-on-surface-muted"><span class="text-on-surface">Encrypted local vault</span> — messages and media live on your devices, never as plaintext at rest.</span>
            </li>
            <li class="flex items-start gap-sm">
              <Icon name="bell" size={16} class="mt-0.5 shrink-0 text-primary" />
              <span class="font-body text-body-sm text-on-surface-muted"><span class="text-on-surface">Generic push wake</span> — notifications never contain sender names or message text.</span>
            </li>
            <li class="flex items-start gap-sm">
              <Icon name="download" size={16} class="mt-0.5 shrink-0 text-primary" />
              <span class="font-body text-body-sm text-on-surface-muted"><span class="text-on-surface">Optional encrypted backup</span> — local .vault export or Google Drive appdata chunks.</span>
            </li>
          </ul>
          <div class="flex flex-col gap-xs pt-xs">
            <button
              type="button"
              onclick={() => store.showDeviceLinkExplanation()}
              class="inline-flex min-h-[40px] w-full items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-md font-label text-label-md text-on-surface active:scale-95"
            >
              <Icon name="laptop" size={15} />
              <span>Link a device (demo explanation)</span>
            </button>
            <div class="grid grid-cols-2 gap-xs">
              <button
                type="button"
                onclick={() => store.showNotificationExplanation()}
                class="inline-flex min-h-[40px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-sm font-label text-label-sm text-on-surface active:scale-95"
              >
                <Icon name="bell" size={14} />
                <span>Notifications</span>
              </button>
              <button
                type="button"
                onclick={() => store.showBackupExplanation()}
                class="inline-flex min-h-[40px] items-center justify-center gap-xs rounded-full border border-outline bg-surface-card px-sm font-label text-label-sm text-on-surface active:scale-95"
              >
                <Icon name="upload" size={14} />
                <span>Backup</span>
              </button>
            </div>
          </div>
        </section>

        <section class="flex flex-col gap-sm rounded-lg border border-outline bg-surface-elevated p-md" aria-label="Demo Mode limits">
          <h3 class="font-title text-title-md text-on-surface">Demo Mode guarantees</h3>
          <ul class="flex list-disc flex-col gap-xs pl-md font-body text-body-sm text-on-surface-muted">
            <li>All conversations are fictional and live only in this tab’s memory.</li>
            <li>No WebSocket, relay, health check, API, push, backup, media upload, STUN, or TURN requests.</li>
            <li>No real identity keys, IndexedDB, OPFS, localStorage, or service worker caches are touched.</li>
            <li>Reset Demo restores the original samples; refresh or closing discards changes.</li>
          </ul>
        </section>

        <div class="flex flex-col gap-sm sm:flex-row">
          <button
            type="button"
            onclick={() => store.reset()}
            class="inline-flex min-h-[44px] flex-1 items-center justify-center gap-xs rounded-full border border-outline bg-surface-elevated px-lg font-label text-label-md text-on-surface active:scale-95"
          >
            <Icon name="trash" size={15} />
            <span>Reset Demo</span>
          </button>
          <a
            href="/"
            class="inline-flex min-h-[44px] flex-1 items-center justify-center gap-xs rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
          >
            <span>Open Real App</span>
          </a>
        </div>
      {:else if store.panel === 'calls'}
        <section class="flex flex-col gap-sm rounded-lg border border-outline bg-surface-elevated p-md" aria-label="Calls in Demo Mode">
          <div class="flex items-start gap-sm">
            <Icon name="phone" size={18} class="mt-0.5 shrink-0 text-primary" />
            <div class="flex flex-col gap-xs">
              <span class="font-title text-title-md text-on-surface">Calls are disabled in Demo Mode</span>
              <span class="font-body text-body-sm text-on-surface-muted">
                Voice and video calls use direct WebRTC with STUN/TURN in the real app. Demo Mode never requests camera or microphone access, never creates peer connections, and never contacts STUN or TURN servers.
              </span>
            </div>
          </div>
        </section>
        <section class="flex flex-col gap-sm" aria-label="Sample call history">
          <h3 class="font-label text-label-sm tracking-wider text-on-surface-muted uppercase">Sample call history</h3>
          <ul class="divide-y divide-outline-subtle rounded-md border border-outline bg-surface-elevated">
            <li class="flex items-center justify-between gap-sm px-md py-sm">
              <span class="flex items-center gap-sm">
                <Icon name="phone" size={15} class="shrink-0 text-primary" />
                <span class="font-body text-body-sm text-on-surface">Aarav Sharma</span>
              </span>
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">Voice • 04:12 • Yesterday</span>
            </li>
            <li class="flex items-center justify-between gap-sm px-md py-sm">
              <span class="flex items-center gap-sm">
                <Icon name="video" size={15} class="shrink-0 text-on-surface-muted" />
                <span class="font-body text-body-sm text-on-surface">Mira Kapoor</span>
              </span>
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">Missed video • Yesterday</span>
            </li>
          </ul>
          <p class="font-mono text-mono-sm text-on-surface-muted">Fictional sample rows — no call was placed.</p>
        </section>
        <a
          href="/"
          class="inline-flex min-h-[44px] items-center justify-center rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
        >Open Real App for calls</a>
      {:else if store.panel === 'add-friend'}
        <section class="flex flex-col items-center gap-md rounded-lg border border-outline bg-surface-elevated p-lg text-center">
          <span class="flex h-14 w-14 items-center justify-center rounded-full border border-outline bg-surface-card text-primary">
            <Icon name="qr" size={26} />
          </span>
          <h3 class="font-title text-title-md text-on-surface">Fictional contacts only</h3>
          <p class="max-w-[24rem] font-body text-body-sm text-on-surface-muted">
            Adding a friend in NullWire exchanges signed device cards and creates real encryption keys. Demo Mode never creates identities, opens the camera, or modifies your real contacts. Open the real app to add someone.
          </p>
          <p class="font-mono text-mono-sm text-on-surface-muted">No QR camera · no keys · no network</p>
        </section>
        <a
          href="/"
          class="inline-flex min-h-[44px] items-center justify-center rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
        >Open Real App</a>
      {:else if store.panel === 'create-group'}
        <section class="flex flex-col items-center gap-md rounded-lg border border-outline bg-surface-elevated p-lg text-center">
          <span class="flex h-14 w-14 items-center justify-center rounded-full border border-outline bg-surface-card text-primary">
            <Icon name="users" size={26} />
          </span>
          <h3 class="font-title text-title-md text-on-surface">Sample groups only</h3>
          <p class="max-w-[24rem] font-body text-body-sm text-on-surface-muted">
            Group creation needs real signed device directories and encrypted invitations. Try the two sample groups in this demo, or open the real app to create a group with your friends.
          </p>
          <p class="font-mono text-mono-sm text-on-surface-muted">No invitations · no keys · no relay</p>
        </section>
        <a
          href="/"
          class="inline-flex min-h-[44px] items-center justify-center rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
        >Open Real App</a>
      {/if}
    </div>
  </div>
{/if}
