<script lang="ts">
  import { tick } from 'svelte';

  import type { ChatStore, UiMessage } from '../state/chatStore.svelte';
  import { formatBubbleTime, initialsOf } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: ChatStore;
  }

  let { store }: Props = $props();

  let draft = $state('');
  let scrollEl = $state<HTMLElement | null>(null);
  let lastActiveId: string | null = null;
  let lastBottomId: string | null = null;

  const active = $derived(store.activeConversation);

  // Stick to the bottom on conversation change / new tail message while
  // the user is near the bottom (or sent the message themselves).
  $effect(() => {
    const activeId = store.activeConversationId;
    const messages = store.messages;
    const last = messages[messages.length - 1];
    if (activeId === null || last === undefined) return;
    const conversationChanged = activeId !== lastActiveId;
    const tailChanged = last.id !== lastBottomId;
    lastActiveId = activeId;
    if (!tailChanged && !conversationChanged) return;
    lastBottomId = last.id;
    const el = scrollEl;
    if (el === null) return;
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 160;
    if (conversationChanged || nearBottom || last.mine) {
      void tick().then(() => {
        if (scrollEl !== null) {
          scrollEl.scrollTop = scrollEl.scrollHeight;
        }
      });
    }
  });

  async function handleScroll(): Promise<void> {
    const el = scrollEl;
    if (el === null || el.scrollTop > 80 || store.loadingOlder || !store.hasMoreOlder) {
      return;
    }
    const beforeHeight = el.scrollHeight;
    const beforeTop = el.scrollTop;
    await store.loadOlder();
    await tick();
    if (scrollEl !== null) {
      // Preserve the reading position across the prepend.
      scrollEl.scrollTop = beforeTop + (scrollEl.scrollHeight - beforeHeight);
    }
  }

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    const text = draft;
    if (text.trim().length === 0) return;
    draft = '';
    void store.sendText(text);
  }

  function statusIcon(msg: UiMessage): { name: 'clock' | 'check' | 'check-double' | 'alert'; cls: string; label: string } {
    switch (msg.status) {
      case 'queued':
        return { name: 'clock', cls: 'text-warning', label: 'Queued on this device' };
      case 'delivered':
        return { name: 'check-double', cls: 'text-primary', label: 'Delivered' };
      case 'failed':
        return { name: 'alert', cls: 'text-danger', label: 'Failed to send' };
      default:
        return { name: 'check', cls: 'text-on-surface-muted', label: 'Sent to relay' };
    }
  }
</script>

<div class="flex h-full min-h-0 flex-col bg-surface text-on-surface">
  <!-- Chat header (56px) + safe area -->
  <header class="border-b border-outline bg-surface px-sm md:border-outline-desktop" style="padding-top: env(safe-area-inset-top)">
    <div class="flex h-14 items-center justify-between gap-xs">
      <div class="flex min-w-0 items-center gap-xs">
        <button
          type="button"
          aria-label="Back to encrypted chats"
          onclick={() => store.backToList()}
          class="inline-flex h-9 w-8 shrink-0 items-center justify-center rounded-full text-on-surface transition-colors hover:bg-surface-elevated active:scale-95 md:hidden"
        >
          <Icon name="chevron-left" size={20} />
        </button>
        <span
          class="mr-xs flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-card"
          role="img"
          aria-label="{active?.title ?? ''} avatar"
        >
          <span class="font-label text-label-sm text-on-surface">{initialsOf(active?.title ?? '?')}</span>
        </span>
        <div class="flex min-w-0 flex-col">
          <span class="truncate font-title text-title-md leading-tight text-on-surface">{active?.title ?? '—'}</span>
          <span class="flex items-center gap-xs">
            <Icon name="shield-check" size={13} filled class="shrink-0 text-primary" />
            <span class="font-mono text-mono-sm whitespace-nowrap text-on-surface-muted tabular-nums">
              {active?.verified ? 'E2EE VERIFIED' : 'E2EE'} • {store.isConnected ? 'RELAY CONNECTED' : 'QUEUED OFFLINE'}
            </span>
          </span>
        </div>
      </div>
      <div class="flex shrink-0 items-center">
        <button
          type="button"
          aria-label="Voice call (coming in a later milestone)"
          title="Voice calls arrive in a later milestone"
          disabled
          class="inline-flex h-9 w-8 items-center justify-center rounded-full text-on-surface-muted opacity-50"
        >
          <Icon name="phone" size={18} />
        </button>
        <button
          type="button"
          aria-label="Video call (coming in a later milestone)"
          title="Video calls arrive in a later milestone"
          disabled
          class="inline-flex h-9 w-8 items-center justify-center rounded-full text-on-surface-muted opacity-50"
        >
          <Icon name="video" size={19} />
        </button>
        <button
          type="button"
          aria-label="Conversation info and safety numbers"
          aria-pressed={store.inspectorOpen}
          onclick={() => store.toggleInspector()}
          class="inline-flex h-9 w-8 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface {store.inspectorOpen ? 'bg-surface-active-row text-on-surface' : ''}"
        >
          <Icon name="panel" size={18} />
        </button>
      </div>
    </div>
  </header>

  <!-- Message stream (cursor-paginated windows, content-visibility skips offscreen rows) -->
  <main
    bind:this={scrollEl}
    onscroll={() => void handleScroll()}
    aria-label="Encrypted messages"
    class="flex min-h-0 flex-1 flex-col gap-md overflow-y-auto px-lg pt-md pb-md"
  >
    <div class="flex justify-center pb-xs">
      <div class="inline-flex items-center gap-xs rounded-full border border-outline bg-surface-elevated px-md py-xs">
        <Icon name="lock" size={13} class="shrink-0 text-on-surface-muted" />
        <span class="font-label text-label-sm text-on-surface-muted">
          Messages live only on your devices. Zero server storage.
        </span>
      </div>
    </div>

    {#if store.loadingOlder}
      <p class="text-center font-mono text-mono-sm text-on-surface-muted" role="status">loading older…</p>
    {/if}

    {#if store.messages.length === 0}
      <div class="flex flex-1 flex-col items-center justify-center gap-md text-center">
        <Icon name="lock" size={28} class="text-on-surface-muted" />
        <p class="font-body text-body-sm text-on-surface-muted">No messages yet. Say hello — it is encrypted end-to-end.</p>
      </div>
    {:else}
      {#each store.messages as msg (msg.id)}
        {@const status = statusIcon(msg)}
        <div class="flex {msg.mine ? 'justify-end' : 'justify-start'} [content-visibility:auto]">
          <div
            class="flex max-w-[82%] flex-col gap-xs px-md py-sm {msg.mine
              ? 'rounded-md rounded-tr-sm border border-outline-outgoing bg-bubble-outgoing'
              : 'rounded-md rounded-tl-sm border border-outline bg-bubble-incoming'}"
          >
            <p class="font-body text-body-md break-words whitespace-pre-wrap text-on-surface">{msg.text}</p>
            <div class="flex items-center justify-end gap-xs">
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{formatBubbleTime(msg.createdAt)}</span>
              {#if msg.mine}
                <Icon name={status.name} size={15} class="{status.cls} shrink-0" />
                <span class="sr-only">{status.label}</span>
              {/if}
            </div>
          </div>
        </div>
      {/each}
    {/if}
  </main>

  <!-- Composer -->
  <footer class="border-t border-outline bg-surface px-md py-sm md:border-outline-desktop" style="padding-bottom: max(env(safe-area-inset-bottom), 8px)">
    <form class="flex items-center gap-sm" onsubmit={submit}>
      <button
        type="button"
        aria-label="Attach encrypted file (coming in a later milestone)"
        title="Attachments arrive in a later milestone"
        disabled
        class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-on-surface-muted opacity-50"
      >
        <Icon name="paperclip" size={20} />
      </button>
      <div class="flex h-10 flex-1 items-center rounded-full border border-outline bg-surface-elevated px-lg focus-within:border-on-surface-muted">
        <input
          type="text"
          aria-label="Encrypted message"
          placeholder="Encrypted message..."
          autocomplete="off"
          class="w-full border-none bg-transparent p-0 font-body text-body-sm text-on-surface placeholder:text-on-surface-muted focus:outline-none"
          bind:value={draft}
        />
      </div>
      <button
        type="submit"
        aria-label={draft.trim().length > 0 ? 'Send encrypted message' : 'Voice notes arrive in a later milestone'}
        disabled={draft.trim().length === 0}
        class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full border transition-colors duration-state-change ease-state-change active:scale-95 disabled:border-outline disabled:bg-surface-elevated disabled:text-on-surface-muted {draft.trim().length > 0
          ? 'border-primary bg-primary text-on-primary'
          : ''}"
      >
        <Icon name={draft.trim().length > 0 ? 'send' : 'mic'} size={20} />
      </button>
    </form>
  </footer>
</div>
