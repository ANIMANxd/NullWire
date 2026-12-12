<script lang="ts">
  import { onDestroy, tick } from 'svelte';

  import type { ChatStore, UiMessage } from '../state/chatStore.svelte';
  import {
    formatBubbleTime,
    formatBytes,
    formatMessageDayDivider,
    initialsOf,
    isSameCalendarDay,
    memberColorClass,
    messagePreviewText,
  } from './format';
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
  let textareaEl = $state<HTMLTextAreaElement | null>(null);
  let attachWrapEl = $state<HTMLDivElement | null>(null);
  let lastActiveId: string | null = null;
  let lastBottomId: string | null = null;
  let resetSeenId: string | null = null;

  let isNearBottom = $state(true);
  let unreadBelow = $state(0);
  let replyToMsg = $state<UiMessage | null>(null);
  let highlightedId = $state<string | null>(null);
  let pastedImage = $state<{ file: File; url: string } | null>(null);
  let dragOver = $state(false);
  let dragCounter = 0;

  const active = $derived(store.activeConversation);

  const groupSubtitle = $derived(
    active?.kind === 'group'
      ? `${active.memberCount ?? 0} members • ${active.deviceCount ?? 0} linked devices • Client Fan-Out E2EE`
      : null,
  );

  const hasActiveP2p = $derived.by(() => {
    const activeId = store.activeConversationId?.toLowerCase();
    if (activeId === undefined || activeId === null) return false;
    const transferActive = Object.values(store.transfers).some(
      (snap) =>
        snap.peerHex.toLowerCase() === activeId &&
        (snap.state === 'transferring' || snap.state === 'negotiating'),
    );
    const call = store.call;
    const callActive =
      call !== null &&
      call.peerHex.toLowerCase() === activeId &&
      (call.state === 'active' || call.state === 'connecting');
    return transferActive || callActive;
  });

  // Short header transport label: "Verified • Relay" / "Verified • P2P".
  const directSubtitle = $derived.by(() => {
    const trust = active?.verified ? 'Verified' : 'E2EE';
    const transport = hasActiveP2p ? 'P2P' : store.isConnected ? 'Relay' : 'Offline';
    return `${trust} • ${transport}`;
  });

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

  // Reset per-conversation composer state (reply/paste/draft do not leak).
  $effect(() => {
    const id = store.activeConversationId;
    if (id === null) return;
    if (resetSeenId !== null && id !== resetSeenId) {
      replyToMsg = null;
      clearPastedImage();
      showAttach = false;
      dragOver = false;
      dragCounter = 0;
      unreadBelow = 0;
      isNearBottom = true;
      draft = '';
    }
    resetSeenId = id;
  });

  // Smart auto-scroll: stick to the bottom on conversation change, when we
  // sent the tail message, or while the reader is already near the bottom
  // (<120px). Otherwise leave the scroll position alone and count unread
  // below for the floating jump pill.
  $effect(() => {
    const activeId = store.activeConversationId;
    const messages = store.messages;
    const last = messages[messages.length - 1];
    if (activeId === null || last === undefined) return;
    const conversationChanged = activeId !== lastActiveId;
    const tailChanged = last.id !== lastBottomId;
    const prevBottomId = lastBottomId;
    lastActiveId = activeId;
    if (!tailChanged && !conversationChanged) return;
    lastBottomId = last.id;
    if (conversationChanged) {
      unreadBelow = 0;
      isNearBottom = true;
      void tick().then(() => {
        if (scrollEl !== null) {
          scrollEl.scrollTop = scrollEl.scrollHeight;
        }
      });
      return;
    }
    if (last.mine || isNearBottom) {
      void tick().then(() => {
        if (scrollEl !== null) {
          scrollEl.scrollTo({ top: scrollEl.scrollHeight, behavior: 'smooth' });
          unreadBelow = 0;
          isNearBottom = true;
        }
      });
    } else {
      const idx = prevBottomId !== null ? messages.findIndex((m) => m.id === prevBottomId) : -1;
      const incoming = messages.slice(idx + 1).filter((m) => !m.mine).length;
      unreadBelow += Math.max(1, incoming);
    }
  });

  function updateNearBottom(): boolean {
    const el = scrollEl;
    if (el === null) return true;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    isNearBottom = distance < 120;
    // Fix 4: within 60px of the bottom there is nothing unread below.
    if (distance < 60) unreadBelow = 0;
    if (isNearBottom) unreadBelow = 0;
    return isNearBottom;
  }

  async function handleScroll(): Promise<void> {
    updateNearBottom();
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

  function jumpToBottom(): void {
    if (scrollEl === null) return;
    scrollEl.scrollTo({ top: scrollEl.scrollHeight, behavior: 'smooth' });
    unreadBelow = 0;
    isNearBottom = true;
  }

  // --- grouping / date dividers -------------------------------------------------

  function sameSender(a: UiMessage, b: UiMessage): boolean {
    return a.senderDeviceIdHex.toLowerCase() === b.senderDeviceIdHex.toLowerCase();
  }

  function groupedWithPrev(idx: number): boolean {
    const messages = store.messages;
    const cur = messages[idx];
    const prev = messages[idx - 1];
    if (cur === undefined || prev === undefined) return false;
    if (!isSameCalendarDay(prev.createdAt, cur.createdAt)) return false;
    return sameSender(prev, cur) && cur.createdAt - prev.createdAt < 120_000;
  }

  function groupedWithNext(idx: number): boolean {
    const messages = store.messages;
    const cur = messages[idx];
    const next = messages[idx + 1];
    if (cur === undefined || next === undefined) return false;
    if (!isSameCalendarDay(cur.createdAt, next.createdAt)) return false;
    return sameSender(cur, next) && next.createdAt - cur.createdAt < 120_000;
  }

  function showDivider(idx: number): boolean {
    const messages = store.messages;
    const cur = messages[idx];
    const prev = messages[idx - 1];
    if (cur === undefined) return false;
    return prev === undefined || !isSameCalendarDay(prev.createdAt, cur.createdAt);
  }

  function rowMarginClass(idx: number): string {
    if (showDivider(idx)) return idx === 0 ? 'mt-0' : 'mt-4';
    return groupedWithPrev(idx) ? 'mt-1' : 'mt-3';
  }

  // --- reply-to-message -----------------------------------------------------------

  function replyTarget(msg: UiMessage): UiMessage | undefined {
    return msg.replyToId !== undefined ? store.messages.find((m) => m.id === msg.replyToId) : undefined;
  }

  function replyQuoteLabel(msg: UiMessage): { name: string; preview: string } | null {
    if (msg.replyToId === undefined) return null;
    const target = replyTarget(msg);
    if (target === undefined) return { name: 'Message', preview: 'Original message' };
    const name = target.mine ? 'You' : (senderAttribution(target)?.name ?? active?.title ?? 'Message');
    const preview = messagePreviewText(target);
    return { name, preview: preview.length > 0 ? preview : 'Message' };
  }

  async function jumpToMessage(id: string): Promise<void> {
    highlightedId = id;
    let el = document.getElementById(`msg-${id}`);
    let guard = 0;
    while (el === null && store.hasMoreOlder && guard < 12) {
      await store.loadOlder();
      await tick();
      el = document.getElementById(`msg-${id}`);
      guard += 1;
    }
    el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
    window.setTimeout(() => {
      if (highlightedId === id) highlightedId = null;
    }, 1600);
  }

  function startReply(msg: UiMessage): void {
    replyToMsg = msg;
    void tick().then(() => textareaEl?.focus());
  }

  // --- composer: auto-grow, paste, drag-drop -------------------------------------

  function autoGrowTextarea(): void {
    const el = textareaEl;
    if (el === null) return;
    el.style.height = 'auto';
    const max = 120; // 5 lines × 24px leading
    el.style.height = `${Math.min(el.scrollHeight, max)}px`;
    el.style.overflowY = el.scrollHeight > max ? 'auto' : 'hidden';
  }

  $effect(() => {
    void draft;
    void tick().then(autoGrowTextarea);
  });

  function clearPastedImage(): void {
    if (pastedImage !== null) {
      URL.revokeObjectURL(pastedImage.url);
      pastedImage = null;
    }
  }

  onDestroy(() => {
    clearPastedImage();
  });

  function setPastedImage(file: File): void {
    clearPastedImage();
    pastedImage = { file, url: URL.createObjectURL(file) };
  }

  function onComposerPaste(event: ClipboardEvent): void {
    const items = Array.from(event.clipboardData?.items ?? []);
    const fromItem = items.find((i) => i.type.startsWith('image/'))?.getAsFile();
    const file = fromItem ?? Array.from(event.clipboardData?.files ?? []).find((f) => f.type.startsWith('image/'));
    if (file === null || file === undefined) return;
    event.preventDefault();
    const named =
      file.name.length > 0 && file.name !== 'image.png'
        ? file
        : new File([file], `screenshot-${new Date().toISOString().replace(/[:.]/g, '-')}.${file.type.split('/')[1] ?? 'png'}`, {
            type: file.type,
          });
    setPastedImage(named);
  }

  function sendPastedImage(): void {
    if (pastedImage === null) return;
    const file = pastedImage.file;
    const reply = replyToMsg;
    clearPastedImage();
    replyToMsg = null;
    showAttach = false;
    void store.sendImage(file, reply !== null ? { replyToId: reply.id } : undefined);
  }

  function hasFiles(event: DragEvent): boolean {
    return event.dataTransfer?.types.includes('Files') ?? false;
  }

  function onChatDragEnter(event: DragEvent): void {
    if (!hasFiles(event)) return;
    event.preventDefault();
    dragCounter += 1;
    dragOver = true;
  }

  function onChatDragLeave(event: DragEvent): void {
    if (!hasFiles(event)) return;
    dragCounter -= 1;
    if (dragCounter <= 0) {
      dragCounter = 0;
      dragOver = false;
    }
  }

  function onChatDragOver(event: DragEvent): void {
    if (hasFiles(event)) event.preventDefault();
  }

  function onChatDrop(event: DragEvent): void {
    event.preventDefault();
    dragCounter = 0;
    dragOver = false;
    const file = event.dataTransfer?.files?.[0];
    if (file === undefined) return;
    const reply = replyToMsg;
    replyToMsg = null;
    const opts = reply !== null ? { replyToId: reply.id } : undefined;
    if (file.type.startsWith('image/')) {
      void store.sendImage(file, opts);
    } else {
      void store.sendFile(file, opts);
    }
  }

  // Escape closes attach popover / reply bar / paste chip / drop frame first
  // (capture phase, so App-level modal Escape does not also fire).
  $effect(() => {
    if (typeof window === 'undefined') return;
    const handler = (event: KeyboardEvent): void => {
      if (event.key !== 'Escape') return;
      if (showAttach || replyToMsg !== null || pastedImage !== null || dragOver) {
        event.preventDefault();
        event.stopPropagation();
        showAttach = false;
        replyToMsg = null;
        clearPastedImage();
        dragOver = false;
        dragCounter = 0;
      }
    };
    window.addEventListener('keydown', handler, true);
    return () => window.removeEventListener('keydown', handler, true);
  });

  // Outside-click closes the attachment popover.
  $effect(() => {
    if (!showAttach || typeof window === 'undefined') return;
    const handler = (event: PointerEvent): void => {
      const wrap = attachWrapEl;
      if (wrap !== null && event.target instanceof Node && !wrap.contains(event.target)) {
        showAttach = false;
      }
    };
    window.addEventListener('pointerdown', handler, true);
    return () => window.removeEventListener('pointerdown', handler, true);
  });

  function sendDraft(): void {
    if (draft.trim().length > 0) {
      const text = draft;
      const reply = replyToMsg;
      draft = '';
      replyToMsg = null;
      unreadBelow = 0;
      void store.sendText(text, reply !== null ? { replyToId: reply.id } : undefined);
      // Fix 2: keep the soft keyboard up for the next message — refocus
      // the textarea (never disabled) and reset its auto-height.
      void tick().then(() => {
        autoGrowTextarea();
        textareaEl?.focus({ preventScroll: true });
      });
      return;
    }
    sendPastedImage();
  }

  function onComposerKeydown(event: KeyboardEvent): void {
    if (event.key !== 'Enter' || event.shiftKey) return;
    // Desktop (fine pointer): Enter sends, Shift+Enter newline. Touch
    // keyboards keep Enter as newline; the explicit Send button sends.
    const finePointer =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(pointer: fine)').matches;
    if (!finePointer) return;
    event.preventDefault();
    sendDraft();
  }

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    sendDraft();
  }

  function onPhotoPicked(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    showAttach = false;
    if (file !== undefined) {
      const reply = replyToMsg;
      replyToMsg = null;
      void store.sendImage(file, reply !== null ? { replyToId: reply.id } : undefined);
    }
  }

  function onFilePicked(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    showAttach = false;
    if (file !== undefined) {
      const reply = replyToMsg;
      replyToMsg = null;
      void store.sendFile(file, reply !== null ? { replyToId: reply.id } : undefined);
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

{#snippet quoteBlock(msg: UiMessage)}
  {@const quote = replyQuoteLabel(msg)}
  {#if quote !== null && msg.replyToId !== undefined}
    <button
      type="button"
      onclick={() => void jumpToMessage(msg.replyToId as string)}
      aria-label="Go to original message"
      class="flex w-full min-w-0 items-center gap-xs rounded-sm border-l-2 border-l-primary bg-surface-elevated px-sm py-xs text-left active:scale-[0.99]"
    >
      <Icon name="reply" size={13} class="shrink-0 text-primary" />
      <span class="min-w-0 truncate font-label text-label-sm text-on-surface-muted"
        ><span class="text-on-surface">{quote.name}:</span>
        {quote.preview}</span
      >
    </button>
  {/if}
{/snippet}

{#snippet replyButton(msg: UiMessage)}
  <button
    type="button"
    aria-label="Reply to this message"
    title="Reply"
    onclick={() => startReply(msg)}
    class="inline-flex h-8 w-8 shrink-0 items-center justify-center self-center rounded-full border border-outline bg-surface-elevated text-on-surface-muted opacity-70 transition-opacity duration-state-change ease-state-change hover:text-on-surface hover:opacity-100 focus-visible:opacity-100 active:scale-95 md:opacity-0 md:group-hover/msg:opacity-100 md:focus-visible:opacity-100"
  >
    <Icon name="reply" size={15} />
  </button>
{/snippet}

<div
  class="relative flex min-h-0 w-full flex-1 flex-col overflow-hidden bg-surface text-on-surface"
  role="region"
  aria-label="Encrypted chat"
  tabindex="-1"
  ondragenter={onChatDragEnter}
  ondragover={onChatDragOver}
  ondragleave={onChatDragLeave}
  ondrop={onChatDrop}
>
  <!-- Chat header (56px) + safe area -->
  <header class="shrink-0 border-b border-outline bg-surface px-sm md:border-outline-desktop" style="padding-top: env(safe-area-inset-top)">
    <div class="flex h-14 items-center justify-between gap-xs">
      <div class="mr-xs flex min-w-0 flex-1 items-center gap-xs">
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
        <div class="flex min-w-0 flex-1 flex-col">
          <span class="truncate font-title text-title-md leading-tight text-on-surface">{active?.title ?? '—'}</span>
          {#if groupSubtitle !== null}
            <span class="block truncate font-mono text-mono-sm text-on-surface-muted tabular-nums">
              {groupSubtitle}
            </span>
          {:else}
            <span class="flex min-w-0 items-center gap-xs">
              <Icon name="shield-check" size={13} filled class="shrink-0 text-primary" />
              <span class="min-w-0 truncate font-mono text-mono-sm text-on-surface-muted tabular-nums">
                {directSubtitle}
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

  <!-- Message stream: only this pane scrolls; column centered on desktop -->
  <div class="relative flex min-h-0 flex-1 flex-col">
    <main
      bind:this={scrollEl}
      onscroll={() => void handleScroll()}
      aria-label="Encrypted messages"
      class="min-h-0 flex-1 overflow-y-auto px-lg pt-md pb-md"
    >
      <div class="mx-auto flex w-full max-w-[54rem] flex-col">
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
          {#each store.messages as msg, idx (msg.id)}
            {@const status = statusIcon(msg)}
            {@const attribution = senderAttribution(msg)}
            {@const groupedPrev = groupedWithPrev(idx)}
            {@const groupedNext = groupedWithNext(idx)}
            {#if showDivider(idx)}
              <div class="flex justify-center {idx === 0 ? 'mt-xs' : 'mt-4'}">
                <span class="inline-flex items-center rounded-full border border-outline bg-surface-elevated px-md py-xs font-mono text-mono-sm text-on-surface-muted tabular-nums">
                  {formatMessageDayDivider(msg.createdAt)}
                </span>
              </div>
            {/if}
            <div
              id={`msg-${msg.id}`}
              class="group/msg flex items-center gap-xs [content-visibility:auto] {msg.kind === 'call'
                ? 'justify-center'
                : msg.mine
                  ? 'justify-end'
                  : 'justify-start'} {rowMarginClass(idx)} {highlightedId === msg.id
                ? 'rounded-md ring-2 ring-primary'
                : ''}"
            >
              {#if msg.kind === 'call'}
                <div
                  class="inline-flex items-center gap-xs rounded-full border border-outline bg-surface-elevated px-md py-xs"
                  role="status"
                >
                  <Icon name={msg.callMediaType === 'video' ? 'video' : 'phone'} size={14} class="shrink-0 text-on-surface-muted" />
                  <span class="font-label text-label-sm whitespace-nowrap text-on-surface-muted">{msg.text}</span>
                  <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{formatBubbleTime(msg.createdAt)}</span>
                </div>
              {:else if msg.kind === 'image'}
                <div
                  class="flex w-72 max-w-[86%] flex-col gap-xs rounded-md p-xs {msg.mine
                    ? `${groupedPrev ? 'rounded-tr-md' : 'rounded-tr-sm'} ${groupedNext ? 'rounded-br-md' : ''} border border-outline-outgoing bg-bubble-outgoing`
                    : `${groupedPrev ? 'rounded-tl-md' : 'rounded-tl-sm'} ${groupedNext ? 'rounded-bl-md' : ''} border border-outline bg-bubble-incoming`}"
                >
                  {#if attribution !== null}
                    <span class="px-xs font-label text-label-md {attribution.colorClass}">{attribution.name}</span>
                  {/if}
                  {@render quoteBlock(msg)}
                  <MediaImage {store} {msg} />
                </div>
              {:else if msg.kind === 'voice'}
                <div
                  class="flex flex-col gap-xs rounded-md px-md py-sm {msg.mine
                    ? `${groupedPrev ? 'rounded-tr-md' : 'rounded-tr-sm'} ${groupedNext ? 'rounded-br-md' : ''} border border-outline-outgoing bg-bubble-outgoing`
                    : `${groupedPrev ? 'rounded-tl-md' : 'rounded-tl-sm'} ${groupedNext ? 'rounded-bl-md' : ''} border border-outline bg-bubble-incoming`}"
                >
                  {#if attribution !== null}
                    <span class="font-label text-label-md {attribution.colorClass}">{attribution.name}</span>
                  {/if}
                  {@render quoteBlock(msg)}
                  <VoiceNotePlayer {store} {msg} />
                </div>
              {:else if msg.kind === 'file'}
                <div class="flex max-w-full flex-col gap-xs {msg.mine ? 'items-end' : 'items-start'}">
                  {@render quoteBlock(msg)}
                  <FileTransferCard
                    {msg}
                    transfer={msg.transferId !== undefined ? store.transfers[msg.transferId] : undefined}
                    onCancel={(id) => void store.cancelTransfer(id)}
                    onRetry={(id) => void store.retryTransfer(id)}
                  />
                </div>
              {:else}
                <div
                  class="flex max-w-[82%] flex-col gap-xs px-md py-sm {msg.mine
                    ? `rounded-md ${groupedPrev ? 'rounded-tr-md' : 'rounded-tr-sm'} ${groupedNext ? 'rounded-br-md' : ''} border border-outline-outgoing bg-bubble-outgoing`
                    : `rounded-md ${groupedPrev ? 'rounded-tl-md' : 'rounded-tl-sm'} ${groupedNext ? 'rounded-bl-md' : ''} border border-outline bg-bubble-incoming`}"
                >
                  {#if attribution !== null}
                    <span class="font-label text-label-md {attribution.colorClass}">{attribution.name}</span>
                  {/if}
                  {@render quoteBlock(msg)}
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
              {#if msg.kind !== 'call'}
                {@render replyButton(msg)}
              {/if}
            </div>
          {/each}
        {/if}
      </div>
    </main>

    {#if !isNearBottom && store.messages.length > 0}
      <button
        type="button"
        aria-label="Jump to latest messages"
        onclick={jumpToBottom}
        class="absolute bottom-3 left-1/2 z-30 inline-flex h-10 min-w-10 -translate-x-1/2 items-center justify-center gap-xs rounded-full border border-outline bg-surface-elevated px-sm text-on-surface transition-colors hover:bg-surface-card active:scale-95"
      >
        <Icon name="chevron-down" size={18} />
        {#if unreadBelow > 0}
          <span
            role="status"
            aria-label="{unreadBelow} unread below"
            class="inline-flex h-5 min-w-[20px] items-center justify-center rounded-full bg-primary px-1.5 font-mono text-mono-sm text-on-primary tabular-nums"
          >
            {unreadBelow}
          </span>
        {/if}
        <span class="sr-only">Jump to bottom</span>
      </button>
    {/if}
  </div>

  <!-- Composer (never scrolls off-screen; centered column on desktop) -->
  <footer class="shrink-0 border-t border-outline bg-surface px-md py-sm md:border-outline-desktop" style="padding-bottom: max(env(safe-area-inset-bottom), 8px)">
    <div class="mx-auto flex w-full max-w-[54rem] flex-col gap-sm">
      {#if showRecorder}
        <VoiceRecorder
          onSend={(info) => {
            showRecorder = false;
            const reply = replyToMsg;
            replyToMsg = null;
            void store.sendVoice(info, reply !== null ? { replyToId: reply.id } : undefined);
          }}
          onCancel={() => {
            showRecorder = false;
          }}
        />
      {:else}
        {#if replyToMsg !== null}
          {@const quote = replyToMsg}
          <div
            class="flex items-center gap-sm rounded-md border border-outline border-l-2 border-l-primary bg-surface-elevated px-md py-xs"
            role="group"
            aria-label="Replying to a message"
          >
            <Icon name="reply" size={15} class="shrink-0 text-primary" />
            <div class="flex min-w-0 flex-1 flex-col">
              <span class="truncate font-label text-label-sm text-on-surface">
                {quote.mine ? 'You' : (senderAttribution(quote)?.name ?? active?.title ?? 'Message')}
              </span>
              <span class="truncate font-body text-body-sm text-on-surface-muted">{messagePreviewText(quote)}</span>
            </div>
            <button
              type="button"
              aria-label="Cancel reply"
              onclick={() => (replyToMsg = null)}
              class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-on-surface-muted hover:bg-surface-card hover:text-on-surface active:scale-95"
            >
              <Icon name="x" size={16} />
            </button>
          </div>
        {/if}

        {#if pastedImage !== null}
          <div class="flex items-center gap-sm rounded-md border border-outline bg-surface-elevated p-sm" role="group" aria-label="Pasted image preview">
            <img src={pastedImage.url} alt="" aria-hidden="true" class="h-12 w-12 shrink-0 rounded-sm border border-outline object-cover" />
            <div class="flex min-w-0 flex-1 flex-col">
              <span class="truncate font-body text-body-sm text-on-surface">{pastedImage.file.name}</span>
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                {formatBytes(pastedImage.file.size)} • Ready to encrypt
              </span>
            </div>
            <button
              type="button"
              aria-label="Send pasted image"
              onclick={sendPastedImage}
              class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-primary bg-primary text-on-primary active:scale-95"
            >
              <Icon name="send" size={17} />
            </button>
            <button
              type="button"
              aria-label="Remove pasted image"
              onclick={clearPastedImage}
              class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-on-surface-muted hover:bg-surface-card hover:text-on-surface active:scale-95"
            >
              <Icon name="x" size={16} />
            </button>
          </div>
        {/if}

        <form class="flex items-end gap-sm" onsubmit={submit} onpaste={onComposerPaste}>
          <div class="relative shrink-0" bind:this={attachWrapEl}>
            <button
              type="button"
              aria-label="Attach encrypted photo, voice note, or file"
              aria-pressed={showAttach}
              aria-haspopup="menu"
              onclick={() => {
                showAttach = !showAttach;
              }}
              class="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95 {showAttach ? 'bg-surface-active-row text-on-surface' : ''}"
            >
              <Icon name="paperclip" size={20} />
            </button>
            {#if showAttach}
              <div
                class="absolute bottom-full left-0 z-30 mb-sm w-48 rounded-md border border-outline bg-surface-elevated p-1.5"
                role="menu"
                aria-label="Attach encrypted media"
              >
                <button
                  type="button"
                  role="menuitem"
                  onclick={() => photoInputEl?.click()}
                  class="flex w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
                >
                  <Icon name="image" size={18} class="shrink-0 text-primary" />
                  <span>Photo</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onclick={() => {
                    showAttach = false;
                    showRecorder = true;
                  }}
                  class="flex w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
                >
                  <Icon name="mic" size={18} class="shrink-0 text-primary" />
                  <span>Voice note</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onclick={() => fileInputEl?.click()}
                  class="flex w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
                >
                  <Icon name="file" size={18} class="shrink-0 text-primary" />
                  <span>File</span>
                </button>
              </div>
            {/if}
          </div>
          <div class="flex min-h-[44px] min-w-0 flex-1 items-center rounded-xl border border-outline bg-surface-elevated px-lg py-2 focus-within:border-on-surface-muted">
            <textarea
              bind:this={textareaEl}
              aria-label="Encrypted message"
              placeholder="Encrypted message..."
              autocomplete="off"
              rows="1"
              class="max-h-[120px] w-full resize-none overflow-hidden border-none bg-transparent p-0 font-body text-[16px] leading-[24px] text-on-surface placeholder:text-on-surface-muted focus:outline-none"
              bind:value={draft}
              onkeydown={onComposerKeydown}
            ></textarea>
          </div>
          {#if draft.trim().length > 0 || pastedImage !== null}
            <button
              type="submit"
              aria-label="Send encrypted message"
              onpointerdown={(e) => e.preventDefault()}
              onmousedown={(e) => e.preventDefault()}
              class="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-primary bg-primary text-on-primary transition-colors duration-state-change ease-state-change active:scale-95"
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
              class="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface transition-colors duration-state-change ease-state-change hover:bg-surface-card active:scale-95"
            >
              <Icon name="mic" size={20} />
            </button>
          {/if}
        </form>
        <input bind:this={photoInputEl} type="file" accept="image/*" class="hidden" aria-label="Choose a photo to compress and send" onchange={onPhotoPicked} />
        <input bind:this={fileInputEl} type="file" class="hidden" aria-label="Choose a file to send" onchange={onFilePicked} />
      {/if}
    </div>
  </footer>

  {#if dragOver}
    <div
      class="pointer-events-none absolute inset-0 z-40 flex items-center justify-center p-lg"
      style="background: rgba(9,10,12,0.88)"
      aria-hidden="true"
    >
      <div class="flex flex-col items-center gap-sm rounded-md border-2 border-dashed border-primary bg-surface-elevated px-xl py-xl text-center">
        <Icon name="upload" size={28} class="text-primary" />
        <span class="font-title text-title-md text-on-surface">Drop to encrypt & send</span>
      </div>
    </div>
  {/if}
</div>
