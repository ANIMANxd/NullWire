<script lang="ts">
  import type { ChatStore } from '../state/chatStore.svelte';
  import { formatChatTime, initialsOf } from './format';
  import Icon from './icons/Icon.svelte';
  import RelayStatusPill from './RelayStatusPill.svelte';

  interface Props {
    store: ChatStore;
    onAddFriend: () => void;
    onCreateGroup: () => void;
    onOpenSettings: () => void;
    onTab: (tab: 'calls' | 'vault') => void;
  }

  let { store, onAddFriend, onCreateGroup, onOpenSettings, onTab }: Props = $props();

  let query = $state('');

  const visible = $derived(
    store.conversations.filter((c) => {
      const q = query.trim().toLowerCase();
      if (q.length === 0) return true;
      return (
        c.title.toLowerCase().includes(q) ||
        (c.lastMessagePreview ?? '').toLowerCase().includes(q)
      );
    }),
  );
</script>

<div class="relative flex min-h-0 w-full min-w-0 flex-1 flex-col overflow-hidden bg-surface text-on-surface md:bg-surface-sidebar">
  <!-- Top app bar (56px) + safe area: compact so nothing overlaps in 300px -->
  <header class="shrink-0 border-b border-outline bg-surface px-md md:border-outline-desktop md:bg-surface-sidebar" style="padding-top: var(--chat-top-inset, env(safe-area-inset-top))">
    <div class="flex h-14 items-center justify-between gap-1.5">
      <div class="flex min-w-0 items-center gap-1.5">
        <h1 class="shrink-0 font-headline text-headline-lg tracking-tight whitespace-nowrap text-on-surface">NullWire</h1>
        <RelayStatusPill
          compact
          connected={store.isConnected}
          connecting={store.isConnecting}
          rttMs={store.rttMs}
        />
      </div>
      <div class="flex shrink-0 items-center gap-1.5">
        <button
          type="button"
          aria-label="Create group"
          onclick={onCreateGroup}
          class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors duration-state-change ease-state-change hover:bg-surface-card focus-visible:outline-2 focus-visible:outline-primary active:scale-95"
        >
          <Icon name="users" size={17} />
        </button>
        <button
          type="button"
          aria-label="Add friend or scan QR code"
          onclick={onAddFriend}
          class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors duration-state-change ease-state-change hover:bg-surface-card focus-visible:outline-2 focus-visible:outline-primary active:scale-95"
        >
          <Icon name="qr" size={17} />
        </button>
        <button
          type="button"
          aria-label="Settings"
          onclick={onOpenSettings}
          class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors duration-state-change ease-state-change hover:bg-surface-card focus-visible:outline-2 focus-visible:outline-primary active:scale-95"
        >
          <Icon name="settings" size={17} />
        </button>
      </div>
    </div>
  </header>

  <!-- Local encrypted search (Ctrl/Cmd+K focuses this input) -->
  <section class="shrink-0 px-lg pt-md pb-sm" aria-label="Local encrypted search">
    <div class="flex h-10 w-full items-center gap-sm rounded-full border border-outline bg-surface-elevated px-md focus-within:border-on-surface-muted">
      <Icon name="search" size={18} class="shrink-0 text-on-surface-muted" />
      <input
        id="conversation-search"
        type="search"
        aria-label="Search encrypted chats locally"
        placeholder="Search chats..."
        class="w-full min-w-0 border-none bg-transparent p-0 font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none"
        bind:value={query}
      />
      <Icon name="lock" size={16} class="shrink-0 text-on-surface-muted" />
    </div>
  </section>

  <!-- Conversation rows -->
  <section aria-label="Encrypted conversations" class="min-h-0 flex-1 overflow-y-auto pb-20 md:pb-0">
    {#if visible.length === 0 && query.trim()}
      <div class="flex flex-col items-center gap-sm px-lg py-xl text-center">
        <p role="status" class="font-title text-title-md">No matching chats</p>
        <button type="button" class="min-h-11 px-md text-primary"
          onclick={() => {
            query = '';
            document.getElementById('conversation-search')?.focus();
          }}>Clear search</button>
      </div>
    {:else if visible.length === 0}
      <div class="flex flex-col items-center gap-md px-lg py-2xl text-center">
        <Icon name="lock" size={28} class="text-on-surface-muted" />
        <p class="font-title text-title-md text-on-surface">No conversations yet</p>
        <p class="max-w-[260px] font-body text-body-sm text-on-surface-muted">
          Add a friend by scanning their QR card. Keys are exchanged device-to-device — the relay
          never sees them.
        </p>
        <button
          type="button"
          onclick={onAddFriend}
          class="inline-flex min-h-[44px] items-center justify-center gap-xs rounded-full bg-primary px-lg font-label text-label-md text-on-primary active:scale-95"
        >
          <Icon name="user-plus" size={16} />
          <span>Add friend</span>
        </button>
      </div>
    {:else}
      <ul class="divide-y divide-outline-subtle">
        {#each visible as conv (conv.id)}
          {@const active = conv.id === store.activeConversationId}
          <li>
            <button
              type="button"
              aria-current={active ? 'page' : undefined}
              onclick={() => void store.selectConversation(conv.id)}
              class="flex min-h-[68px] w-full items-center gap-md px-lg py-md text-left transition-colors duration-state-change ease-state-change hover:bg-surface-elevated active:bg-surface-card {active
                ? 'border-l-2 border-primary bg-surface-active-row'
                : ''}"
            >
              <span
                class="flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-card"
                role="img"
                aria-label="{conv.title} avatar"
              >
                <span class="font-label text-label-md text-on-surface">{initialsOf(conv.title)}</span>
              </span>
              <span class="flex min-w-0 flex-1 flex-col gap-xs">
                <span class="flex items-center justify-between gap-sm">
                  <span class="flex min-w-0 items-center gap-xs">
                    <span class="truncate font-title text-title-md text-on-surface">{conv.title}</span>
                    {#if conv.kind === 'group'}
                      <Icon name="users" size={15} class="shrink-0 text-on-surface-muted" />
                    {:else if conv.verified}
                      <Icon name="shield-check" size={15} filled class="shrink-0 text-primary" />
                    {/if}
                  </span>
                  <span class="shrink-0 font-mono text-mono-sm tabular-nums {conv.unreadCount > 0 ? 'text-primary' : 'text-on-surface-muted'}">
                    {formatChatTime(conv.lastMessageAt ?? conv.updatedAt)}
                  </span>
                </span>
                <span class="flex items-center justify-between gap-sm">
                  <span class="truncate font-body text-body-sm text-on-surface-muted">
                    {conv.lastMessagePreview ?? 'Say hello — encrypted end-to-end'}
                  </span>
                  {#if conv.unreadCount > 0}
                    <span
                      role="status"
                      aria-label="{conv.unreadCount} unread messages"
                      class="inline-flex h-5 min-w-[20px] shrink-0 items-center justify-center rounded-full bg-primary px-1.5 font-mono text-mono-sm text-on-primary tabular-nums"
                    >
                      {conv.unreadCount}
                    </span>
                  {/if}
                </span>
              </span>
            </button>
          </li>
        {/each}
      </ul>
    {/if}
  </section>

  <!-- Desktop pinned mini status: short local copy + full relay status -->
  <!-- Relay/Latency status lives in the header pill above; the footer
       carries only the local-storage line so nothing truncates (Fix 4). -->
  <footer class="hidden shrink-0 items-center gap-xs border-t border-outline-desktop bg-surface-sidebar px-md py-md md:flex">
    <Icon name="lock" size={14} class="shrink-0 text-primary" />
    <span class="min-w-0 flex-1 truncate font-mono text-mono-sm whitespace-nowrap text-on-surface-muted">
      Encrypted locally
    </span>
    <button type="button" onclick={() => onTab('calls')} aria-label="Recent calls"
      class="inline-flex h-10 items-center gap-xs rounded-full px-sm font-label text-label-md hover:bg-surface-card">
      <Icon name="phone" size={16} /> Calls
    </button>
  </footer>

  {#if visible.length > 0}
  <button
    type="button"
    aria-label="Add friend to start a conversation"
    onclick={onAddFriend}
    class="absolute right-4 bottom-[calc(4.5rem+env(safe-area-inset-bottom))] z-30 inline-flex h-14 w-14 items-center justify-center rounded-full bg-primary text-on-primary transition-transform duration-state-change ease-state-change hover:opacity-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary active:scale-95 md:hidden"
  >
    <Icon name="compose" size={24} />
  </button>

  {/if}
  <nav aria-label="Primary navigation" class="shrink-0 border-t border-outline bg-surface md:hidden" style="padding-bottom: env(safe-area-inset-bottom)">
    <div class="grid h-14 grid-cols-3">
      <button
        type="button"
        aria-current="page"
        onclick={() => { query = ''; document.getElementById('conversation-search')?.blur(); }}
        class="flex flex-col items-center justify-center gap-0.5 text-primary"
      >
        <Icon name="chats" size={20} filled />
        <span class="font-label text-label-sm">Chats</span>
      </button>
      <button
        type="button"
        onclick={() => onTab('calls')}
        class="flex flex-col items-center justify-center gap-0.5 text-on-surface-muted transition-colors hover:text-on-surface"
      >
        <Icon name="phone" size={20} />
        <span class="font-label text-label-sm">Calls</span>
      </button>
      <button
        type="button"
        onclick={() => onTab('vault')}
        class="flex flex-col items-center justify-center gap-0.5 text-on-surface-muted transition-colors hover:text-on-surface"
      >
        <Icon name="lock" size={20} />
        <span class="font-label text-label-sm">Vault</span>
      </button>
    </div>
  </nav>
</div>
