<script lang="ts">
  import { onMount } from 'svelte';

  import { ChatStore } from '../state/chatStore.svelte';
  import { shortDeviceId } from '../state/contactCard';
  import AddFriend from './AddFriend.svelte';
  import CallOverlay from './CallOverlay.svelte';
  import CallsList from './CallsList.svelte';
  import ChatView from './ChatView.svelte';
  import ConversationInspector from './ConversationInspector.svelte';
  import ConversationList from './ConversationList.svelte';
  import CreateGroupModal from './CreateGroupModal.svelte';
  import { detectInAppBrowser } from './format';
  import Icon from './icons/Icon.svelte';
  import ImageLightbox from './ImageLightbox.svelte';
  import Onboarding from './Onboarding.svelte';
  import SettingsSheet from './SettingsSheet.svelte';

  const store = new ChatStore();

  let showAddFriend = $state(false);
  let showCreateGroup = $state(false);
  let showSettings = $state(false);
  let mobilePanel = $state<'none' | 'calls' | 'vault'>('none');
  let confirmReset = $state(false);
  // Fix 3: restricted in-app browsers (Instagram/FB/WhatsApp/…) degrade
  // calls, push, and durable storage — warn with a one-tap URL copy.
  let showInAppBanner = $state(
    typeof navigator !== 'undefined' ? detectInAppBrowser(navigator.userAgent) : false,
  );

  async function copyPageUrl(): Promise<void> {
    const url = window.location.href;
    try {
      await navigator.clipboard.writeText(url);
      return;
    } catch {
      // fall through to the legacy path
    }
    try {
      const ta = document.createElement('textarea');
      ta.value = url;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    } catch {
      // clipboard unavailable in this WebView: nothing more we can do
    }
  }

  function focusLocalSearch(): void {
    if (store.chatOpenMobile && typeof window !== 'undefined' && window.innerWidth < 768) {
      store.backToList();
    }
    window.setTimeout(() => {
      const input = document.getElementById('conversation-search') as HTMLInputElement | null;
      input?.focus();
      input?.select();
    }, 30);
  }

  function onGlobalKeydown(event: KeyboardEvent): void {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      focusLocalSearch();
      return;
    }
    if (event.key === 'Escape') {
      if (showAddFriend) showAddFriend = false;
      if (showCreateGroup) showCreateGroup = false;
      if (showSettings) showSettings = false;
      if (mobilePanel !== 'none') mobilePanel = 'none';
    }
  }

  function onPageHide(): void {
    // Release the vault worker promptly so its Web Lock + OPFS handles
    // do not linger into the next page load (Bug 1 fix 1).
    store.close();
  }

  onMount(() => {
    void store.boot();
    if (typeof window !== 'undefined') {
      window.addEventListener('keydown', onGlobalKeydown);
      window.addEventListener('pagehide', onPageHide);
      window.addEventListener('beforeunload', onPageHide);
    }
    return () => {
      if (typeof window !== 'undefined') {
        window.removeEventListener('keydown', onGlobalKeydown);
        window.removeEventListener('pagehide', onPageHide);
        window.removeEventListener('beforeunload', onPageHide);
      }
      store.close();
    };
  });

  $effect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.dataset['theme'] = store.theme;
    }
  });

  function handleAdded(peerDeviceIdHex: string): void {
    showAddFriend = false;
    void store.selectConversation(peerDeviceIdHex);
    // Land on the safety-number screen so the exchange can be verified.
    store.inspectorOpen = true;
  }
</script>

{#if store.phase === 'loading'}
  <main class="flex h-dvh w-full items-center justify-center overflow-hidden bg-surface px-lg">
    <section class="flex flex-col items-center gap-md text-center" aria-label="Loading">
      <Icon name="lock" size={28} class="text-primary" />
      <p class="font-headline text-headline-lg text-on-surface">NullWire</p>
      <p class="font-mono text-mono-sm text-on-surface-muted tabular-nums" role="status">
        UNLOCKING ENCRYPTED VAULT…
      </p>
    </section>
  </main>
{:else if store.phase === 'error' && store.own === null}
  <main class="flex h-dvh w-full items-center justify-center overflow-hidden bg-surface px-lg">
    <section class="flex w-full max-w-[28rem] flex-col items-center gap-md rounded-xl border border-outline bg-surface-elevated p-xl text-center">
      <Icon name="alert" size={24} class="text-danger" />
      <p class="font-body text-body-sm text-on-surface">
        {store.errorMessage ?? 'Something went wrong opening the vault.'}
      </p>
      {#if store.vaultErrorCode !== null}
        <p class="rounded-sm border border-outline bg-surface px-sm py-xs font-mono text-mono-sm text-on-surface-muted tabular-nums" role="status">
          {store.vaultErrorCode}
        </p>
      {/if}
      <button
        type="button"
        onclick={() => {
          confirmReset = false;
          void store.retryBoot();
        }}
        class="inline-flex min-h-[44px] w-full items-center justify-center rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
      >
        Retry Unlock
      </button>
      {#if confirmReset}
        <p class="font-body text-body-sm text-danger">
          Erase the local vault on this device? Local chats will be erased unless backed up.
        </p>
        <button
          type="button"
          onclick={() => {
            confirmReset = false;
            void store.resetLocalVault();
          }}
          class="inline-flex min-h-[44px] w-full items-center justify-center rounded-full border border-danger bg-surface-elevated px-lg font-label text-label-md text-danger active:scale-95"
        >
          Yes, erase local vault
        </button>
        <button
          type="button"
          onclick={() => (confirmReset = false)}
          class="inline-flex min-h-[40px] items-center justify-center rounded-full px-lg font-label text-label-md text-on-surface-muted active:scale-95"
        >
          Keep my vault
        </button>
      {:else}
        <button
          type="button"
          onclick={() => (confirmReset = true)}
          class="inline-flex min-h-[40px] items-center justify-center rounded-full px-lg font-label text-label-md text-on-surface-muted active:scale-95"
        >
          Reset Local Vault
        </button>
      {/if}
    </section>
  </main>
{:else if store.phase === 'onboarding'}
  <Onboarding {store} />
{:else}
  <div class="flex h-dvh w-full min-h-0 flex-col overflow-hidden bg-surface">
    {#if showInAppBanner}
      <div
        class="flex shrink-0 items-center gap-sm border-b border-outline bg-warning-container px-md py-xs text-on-warning-container"
        style="padding-top: max(env(safe-area-inset-top), 4px)"
        role="status"
      >
        <p class="min-w-0 flex-1 font-body text-body-sm">
          Opened inside an in-app browser — tap ⋮ → Open in Chrome/Safari for calls, notifications, and permanent vault storage.
        </p>
        <button
          type="button"
          onclick={() => void copyPageUrl()}
          class="inline-flex h-8 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated px-sm font-label text-label-sm text-on-surface active:scale-95"
        >
          Copy URL
        </button>
        <button
          type="button"
          aria-label="Dismiss in-app browser banner"
          onclick={() => (showInAppBanner = false)}
          class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-on-warning-container active:scale-95"
        >
          <Icon name="x" size={16} />
        </button>
      </div>
    {/if}
    <!-- Responsive shell: mobile single-pane, tablet 2-pane, desktop 3-column -->
    <div
      class="flex min-h-0 w-full flex-1 flex-col overflow-hidden bg-surface text-on-surface md:grid md:grid-cols-[300px_minmax(0,1fr)] {store.inspectorOpen
        ? 'xl:grid-cols-[300px_minmax(0,1fr)_300px]'
        : 'xl:grid-cols-[300px_minmax(0,1fr)]'}"
    >
    <aside
      class="flex min-h-0 w-full min-w-0 flex-1 flex-col overflow-hidden bg-surface md:w-auto md:border-r md:border-outline-desktop md:bg-surface-sidebar {store.chatOpenMobile
        ? 'hidden md:flex'
        : 'flex'}"
      aria-label="Conversations"
    >
      <ConversationList
        {store}
        onAddFriend={() => {
          showAddFriend = true;
        }}
        onCreateGroup={() => {
          showCreateGroup = true;
        }}
        onOpenSettings={() => {
          showSettings = true;
        }}
        onTab={(tab) => {
          mobilePanel = tab;
        }}
      />
    </aside>

    <main class="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden {store.chatOpenMobile ? 'flex' : 'hidden md:flex'}" aria-label="Active chat">
      {#if store.activeConversation !== null}
        <ChatView {store} />
      {:else}
        <div class="flex min-h-0 flex-1 flex-col items-center justify-center gap-md px-lg text-center">
          <Icon name="lock" size={28} class="text-on-surface-muted" />
          <p class="font-title text-title-md text-on-surface">No conversation selected</p>
          <p class="max-w-[320px] font-body text-body-sm text-on-surface-muted">
            Pick a conversation on the left, or add a friend with their QR card to start your first
            end-to-end encrypted chat.
          </p>
          <button
            type="button"
            onclick={() => {
              showAddFriend = true;
            }}
            class="inline-flex min-h-[44px] items-center justify-center gap-xs rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
          >
            <Icon name="user-plus" size={16} />
            <span>Add friend</span>
          </button>
        </div>
      {/if}
    </main>

    {#if store.inspectorOpen && store.activeConversation !== null}
      <aside
        class="fixed inset-y-0 right-0 z-40 flex h-full min-h-0 w-full max-w-[300px] flex-col overflow-hidden border-l border-outline bg-surface-sidebar xl:static xl:inset-auto xl:z-auto xl:h-full xl:w-auto xl:max-w-none xl:border-outline-desktop"
        aria-label="Conversation security inspector"
      >
        <ConversationInspector
          {store}
          onClose={() => {
            store.inspectorOpen = false;
          }}
        />
      </aside>
    {/if}
    </div>
  </div>

  {#if store.errorMessage !== null}
    <div
      role="alert"
      class="fixed top-3 left-1/2 z-50 flex w-[calc(100%-2rem)] max-w-[28rem] -translate-x-1/2 items-center gap-sm rounded-md border border-outline bg-surface-elevated px-md py-sm"
      style="margin-top: env(safe-area-inset-top)"
    >
      <Icon name="alert" size={16} class="shrink-0 text-warning" />
      <p class="min-w-0 flex-1 font-body text-body-sm text-on-surface">{store.errorMessage}</p>
      <button
        type="button"
        aria-label="Dismiss message"
        onclick={() => {
          store.errorMessage = null;
        }}
        class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-on-surface-muted hover:bg-surface-card"
      >
        <Icon name="x" size={16} />
      </button>
    </div>
  {/if}
{/if}

<CreateGroupModal
  open={showCreateGroup}
  {store}
  onClose={() => {
    showCreateGroup = false;
  }}
  onCreated={(groupIdHex) => {
    showCreateGroup = false;
    void store.selectConversation(groupIdHex);
  }}
/>

<AddFriend
  open={showAddFriend}
  {store}
  onClose={() => {
    showAddFriend = false;
  }}
  onAdded={handleAdded}
/>

<SettingsSheet
  open={showSettings}
  {store}
  onClose={() => {
    showSettings = false;
  }}
/>

<CallOverlay {store} />

<ImageLightbox {store} />

{#if mobilePanel !== 'none'}
  <div
    class="fixed inset-0 z-50 flex items-end justify-center md:hidden"
    style="background: rgba(0,0,0,0.65)"
    role="dialog"
    aria-modal="true"
    aria-label={mobilePanel === 'calls' ? 'Calls' : 'Vault'}
  >
    <div
      class="flex max-h-[calc(100dvh-2rem)] w-full flex-col gap-lg overflow-y-auto rounded-t-xl border border-outline bg-surface p-lg"
      style="padding-bottom: max(env(safe-area-inset-bottom), 16px)"
    >
      <header class="flex items-center justify-between gap-sm">
        <h2 class="font-headline text-headline-lg text-on-surface">
          {mobilePanel === 'calls' ? 'Calls' : 'Vault'}
        </h2>
        <button
          type="button"
          aria-label="Close panel"
          onclick={() => {
            mobilePanel = 'none';
          }}
          class="inline-flex h-9 w-9 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface hover:bg-surface-card active:scale-95"
        >
          <Icon name="x" size={18} />
        </button>
      </header>
      {#if mobilePanel === 'calls'}
        <CallsList
          {store}
          onCallStarted={() => {
            mobilePanel = 'none';
          }}
        />
      {:else}
        <section class="flex flex-col gap-xs rounded-md border border-outline bg-surface-elevated p-md" aria-label="Vault status">
          <span class="font-label text-label-md text-on-surface">{store.displayName || 'You'}</span>
          {#if store.own !== null}
            <span class="font-mono text-mono-sm break-all text-on-surface-muted tabular-nums">{shortDeviceId(store.own.deviceIdHex)}</span>
          {/if}
          <span class="font-body text-body-sm text-on-surface-muted">
            Identity, sessions, and messages are encrypted at rest on this device only.
          </span>
        </section>
        <button
          type="button"
          onclick={() => store.setTheme(store.theme === 'dark' ? 'light' : 'dark')}
          aria-pressed={store.theme === 'light'}
          class="inline-flex min-h-[44px] w-full items-center justify-center gap-xs rounded-full border border-outline bg-surface-card font-label text-label-md text-on-surface active:scale-95"
        >
          <Icon name={store.theme === 'dark' ? 'sun' : 'moon'} size={16} />
          <span>{store.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}</span>
        </button>
        <button
          type="button"
          onclick={() => {
            mobilePanel = 'none';
            showSettings = true;
          }}
          class="inline-flex min-h-[44px] w-full items-center justify-center gap-xs rounded-full border border-outline bg-surface-card font-label text-label-md text-on-surface active:scale-95"
        >
          <Icon name="settings" size={16} />
          <span>Relay & theme settings</span>
        </button>
      {/if}
    </div>
  </div>
{/if}
