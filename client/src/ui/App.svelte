<script lang="ts">
  import { onMount } from 'svelte';

  import { ChatStore } from '../state/chatStore.svelte';
  import { shortDeviceId } from '../state/contactCard';
  import AddFriend from './AddFriend.svelte';
  import CallOverlay from './CallOverlay.svelte';
  import ChatView from './ChatView.svelte';
  import ConversationInspector from './ConversationInspector.svelte';
  import ConversationList from './ConversationList.svelte';
  import CreateGroupModal from './CreateGroupModal.svelte';
  import Icon from './icons/Icon.svelte';
  import Onboarding from './Onboarding.svelte';
  import SettingsSheet from './SettingsSheet.svelte';

  const store = new ChatStore();

  let showAddFriend = $state(false);
  let showCreateGroup = $state(false);
  let showSettings = $state(false);
  let mobilePanel = $state<'none' | 'calls' | 'vault'>('none');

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

  onMount(() => {
    void store.boot();
    if (typeof window !== 'undefined') {
      window.addEventListener('keydown', onGlobalKeydown);
    }
    return () => {
      if (typeof window !== 'undefined') {
        window.removeEventListener('keydown', onGlobalKeydown);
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
    <section class="flex max-w-[28rem] flex-col items-center gap-md rounded-xl border border-outline bg-surface-elevated p-xl text-center">
      <Icon name="alert" size={24} class="text-danger" />
      <p class="font-body text-body-sm text-on-surface">
        {store.errorMessage ?? 'Something went wrong opening the vault.'}
      </p>
      <button
        type="button"
        onclick={() => window.location.reload()}
        class="inline-flex min-h-[44px] items-center justify-center rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
      >
        Reload
      </button>
    </section>
  </main>
{:else if store.phase === 'onboarding'}
  <Onboarding {store} />
{:else}
  <!-- Responsive shell: mobile single-pane, tablet 2-pane, desktop 3-column -->
  <div
    class="flex h-dvh w-full min-h-0 flex-col overflow-hidden bg-surface text-on-surface md:grid md:grid-cols-[300px_minmax(0,1fr)] {store.inspectorOpen
      ? 'xl:grid-cols-[300px_minmax(0,1fr)_300px]'
      : 'xl:grid-cols-[300px_minmax(0,1fr)]'}"
  >
    <aside
      class="h-full min-h-0 w-full min-w-0 flex-col overflow-hidden bg-surface md:w-auto md:border-r md:border-outline-desktop md:bg-surface-sidebar {store.chatOpenMobile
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

    <main class="h-full min-h-0 min-w-0 flex-col overflow-hidden {store.chatOpenMobile ? 'flex' : 'hidden md:flex'}" aria-label="Active chat">
      {#if store.activeConversation !== null}
        <ChatView {store} />
      {:else}
        <div class="flex h-full flex-col items-center justify-center gap-md px-lg text-center">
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
        <p class="rounded-md border border-outline bg-surface-elevated p-md font-body text-body-sm text-on-surface-muted">
          Start voice and video calls from the phone and camera buttons in a chat header. Calls
          are end-to-end encrypted; media flows direct P2P or via TURN — never through the relay
          mailbox.
        </p>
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
