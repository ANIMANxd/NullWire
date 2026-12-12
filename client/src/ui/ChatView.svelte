<script lang="ts">
  import { tick } from 'svelte';

  import type { ChatStore, UiMessage } from '../state/chatStore.svelte';
  import { formatBubbleTime, initialsOf, memberColorClass } from './format';
  import FileTransferCard from './FileTransferCard.svelte';
  import Icon from './icons/Icon.svelte';
  import MediaImage from './MediaImage.svelte';
  import VoiceNotePlayer from './VoiceNotePlayer.svelte';
  import VoiceRecorder from './VoiceRecorder.svelte';

  interface Props {
    store: ChatStore;
  }

  let { store }: Props = $props();

  let draft = $state('');
  let showAttach = $state(false);
  let showRecorder = $state(false);
  let photoInputEl = $state<HTMLInputElement | null>(null);
  let fileInputEl = $state<HTMLInputElement | null>(null);
  let scrollEl = $state<HTMLElement | null>(null);
  let lastActiveId: string | null = null;
  let lastBottomId: string | null = null;

  const active = $derived(store.activeConversation);

  const groupSubtitle = $derived(
    active?.kind === 'group'
      ? `${active.memberCount ?? 0} members • ${active.deviceCount ?? 0} linked devices • Client Fan-Out E2EE`
      : null,
  );

  /** Colored sender attribution for group messages from other members. */
  function senderAttribution(msg: UiMessage): { name: string; colorClass: string } | null {
    if (active?.kind !== 'group' || msg.mine) return null;
    const meta = store.activeGroup;
    if (meta === null) return null;
    let senderUser = msg.senderUserIdHex?.toLowerCase();
    if (senderUser === undefined) {
      senderUser = store.deviceDirectory?.users.find((u) =>
        u.devices.some((d) => d.deviceIdHex.toLowerCase() === msg.senderDeviceIdHex.toLowerCase()),
      )?.userIdHex.toLowerCase();
    }
    if (senderUser === undefined) return null;
    const idx = meta.members.findIndex((m) => m.userIdHex.toLowerCase() === senderUser);
    if (idx < 0) return null;
    const member = meta.members[idx] as (typeof meta.members)[number];
    return { name: member.displayName, colorClass: memberColorClass(idx) };
  }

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

  function onPhotoPicked(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    showAttach = false;
    if (file !== undefined) {
      void store.sendImage(file);
    }
  }

  function onFilePicked(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    showAttach = false;
    if (file !== undefined) {
      void store.sendFile(file);
    }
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
          {#if groupSubtitle !== null}
            <span class="font-mono text-mono-sm whitespace-nowrap text-on-surface-muted tabular-nums">
              {groupSubtitle}
            </span>
          {:else}
            <span class="flex items-center gap-xs">
              <Icon name="shield-check" size={13} filled class="shrink-0 text-primary" />
              <span class="font-mono text-mono-sm whitespace-nowrap text-on-surface-muted tabular-nums">
                {active?.verified ? 'E2EE VERIFIED' : 'E2EE'} • {store.isConnected ? 'RELAY CONNECTED' : 'QUEUED OFFLINE'}
              </span>
            </span>
          {/if}
        </div>
      </div>
      <div class="flex shrink-0 items-center">
        {#if active?.kind !== 'group'}
          <button
            type="button"
            aria-label="Start encrypted voice call"
            onclick={() => void store.startVoiceCall()}
            class="inline-flex h-9 w-8 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95"
          >
            <Icon name="phone" size={18} />
          </button>
          <button
            type="button"
            aria-label="Start encrypted video call"
            onclick={() => void store.startVideoCall()}
            class="inline-flex h-9 w-8 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95"
          >
            <Icon name="video" size={19} />
          </button>
        {/if}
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
        {@const attribution = senderAttribution(msg)}
        <div class="flex {msg.mine ? 'justify-end' : 'justify-start'} [content-visibility:auto]">
          {#if msg.kind === 'image'}
            <div
              class="flex w-72 max-w-[86%] flex-col gap-xs rounded-md p-xs {msg.mine
                ? 'rounded-tr-sm border border-outline-outgoing bg-bubble-outgoing'
                : 'rounded-tl-sm border border-outline bg-bubble-incoming'}"
            >
              {#if attribution !== null}
                <span class="px-xs font-label text-label-md {attribution.colorClass}">{attribution.name}</span>
              {/if}
              <MediaImage {store} {msg} />
              {#if msg.mine}
                <div class="flex items-center justify-end gap-xs px-xs pb-xs">
                  <Icon name={status.name} size={15} class="{status.cls} shrink-0" />
                  <span class="sr-only">{status.label}</span>
                </div>
              {/if}
            </div>
          {:else if msg.kind === 'voice'}
            <div
              class="flex flex-col gap-xs rounded-md px-md py-sm {msg.mine
                ? 'rounded-tr-sm border border-outline-outgoing bg-bubble-outgoing'
                : 'rounded-tl-sm border border-outline bg-bubble-incoming'}"
            >
              {#if attribution !== null}
                <span class="font-label text-label-md {attribution.colorClass}">{attribution.name}</span>
              {/if}
              <VoiceNotePlayer {store} {msg} />
              {#if msg.mine}
                <div class="flex items-center justify-end gap-xs">
                  <Icon name={status.name} size={15} class="{status.cls} shrink-0" />
                  <span class="sr-only">{status.label}</span>
                </div>
              {/if}
            </div>
          {:else if msg.kind === 'file'}
            <FileTransferCard
              {msg}
              transfer={msg.transferId !== undefined ? store.transfers[msg.transferId] : undefined}
              onCancel={(id) => void store.cancelTransfer(id)}
              onRetry={(id) => void store.retryTransfer(id)}
            />
          {:else}
            <div
              class="flex max-w-[82%] flex-col gap-xs px-md py-sm {msg.mine
                ? 'rounded-md rounded-tr-sm border border-outline-outgoing bg-bubble-outgoing'
                : 'rounded-md rounded-tl-sm border border-outline bg-bubble-incoming'}"
            >
              {#if attribution !== null}
                <span class="font-label text-label-md {attribution.colorClass}">{attribution.name}</span>
              {/if}
              <p class="font-body text-body-md break-words whitespace-pre-wrap text-on-surface">{msg.text}</p>
              <div class="flex items-center justify-end gap-xs">
                <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{formatBubbleTime(msg.createdAt)}</span>
                {#if msg.mine}
                  <Icon name={status.name} size={15} class="{status.cls} shrink-0" />
                  <span class="sr-only">{status.label}</span>
                {/if}
              </div>
            </div>
          {/if}
        </div>
      {/each}
    {/if}
  </main>

  <!-- Composer -->
  <footer class="border-t border-outline bg-surface px-md py-sm md:border-outline-desktop" style="padding-bottom: max(env(safe-area-inset-bottom), 8px)">
    {#if showRecorder}
      <VoiceRecorder
        onSend={(info) => {
          showRecorder = false;
          void store.sendVoice(info);
        }}
        onCancel={() => {
          showRecorder = false;
        }}
      />
    {:else}
      {#if showAttach}
        <div class="grid grid-cols-3 gap-sm pb-sm" role="group" aria-label="Attach encrypted media">
          <button
            type="button"
            onclick={() => photoInputEl?.click()}
            class="flex flex-col items-center justify-center gap-xs rounded-md border border-outline bg-surface-elevated px-sm py-md text-on-surface transition-colors hover:bg-surface-card active:scale-95"
          >
            <Icon name="image" size={22} class="text-primary" />
            <span class="font-label text-label-sm">Photo</span>
          </button>
          <button
            type="button"
            onclick={() => {
              showAttach = false;
              showRecorder = true;
            }}
            class="flex flex-col items-center justify-center gap-xs rounded-md border border-outline bg-surface-elevated px-sm py-md text-on-surface transition-colors hover:bg-surface-card active:scale-95"
          >
            <Icon name="mic" size={22} class="text-primary" />
            <span class="font-label text-label-sm">Voice note</span>
          </button>
          <button
            type="button"
            onclick={() => fileInputEl?.click()}
            class="flex flex-col items-center justify-center gap-xs rounded-md border border-outline bg-surface-elevated px-sm py-md text-on-surface transition-colors hover:bg-surface-card active:scale-95"
          >
            <Icon name="file" size={22} class="text-primary" />
            <span class="font-label text-label-sm">File</span>
          </button>
        </div>
      {/if}
      <form class="flex items-center gap-sm" onsubmit={submit}>
        <button
          type="button"
          aria-label="Attach encrypted photo, voice note, or file"
          aria-pressed={showAttach}
          onclick={() => {
            showAttach = !showAttach;
          }}
          class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95 {showAttach ? 'bg-surface-active-row text-on-surface' : ''}"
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
        {#if draft.trim().length > 0}
          <button
            type="submit"
            aria-label="Send encrypted message"
            class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-primary bg-primary text-on-primary transition-colors duration-state-change ease-state-change active:scale-95"
          >
            <Icon name="send" size={20} />
          </button>
        {:else}
          <button
            type="button"
            aria-label="Record voice note"
            onclick={() => {
              showAttach = false;
              showRecorder = true;
            }}
            class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors duration-state-change ease-state-change hover:bg-surface-card active:scale-95"
          >
            <Icon name="mic" size={20} />
          </button>
        {/if}
      </form>
      <input bind:this={photoInputEl} type="file" accept="image/*" class="hidden" aria-label="Choose a photo to compress and send" onchange={onPhotoPicked} />
      <input bind:this={fileInputEl} type="file" class="hidden" aria-label="Choose a file to send" onchange={onFilePicked} />
    {/if}
  </footer>
</div>
