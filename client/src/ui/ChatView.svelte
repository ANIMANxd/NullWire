<script lang="ts">
  import { onDestroy, tick, untrack } from 'svelte';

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
    drafts: Map<string, string>;
  }

  let { store, drafts }: Props = $props();

  // App keys this component by conversation. Only text survives navigation.
  const conversationId = untrack(() => store.activeConversationId);
  let draft = $state(untrack(() => conversationId ? drafts.get(conversationId) ?? '' : ''));
  let showAttach = $state(false);
  let showRecorder = $state(false);
  $effect(() => {
    if (store.call !== null) showRecorder = false;
    if (!store.isConnected) showAttach = false;
  });
  let photoInputEl = $state<HTMLInputElement | null>(null);
  let fileInputEl = $state<HTMLInputElement | null>(null);
  let messageList = $state<HTMLDivElement | null>(null);
  let scrollEl = $state<HTMLElement | null>(null);
  let chatEl = $state<HTMLDivElement | null>(null);
  let textareaEl = $state<HTMLTextAreaElement | null>(null);
  let attachWrapEl = $state<HTMLDivElement | null>(null);
  let lastBottomId: string | null = null;


  let isNearBottom = $state(true);
  let unreadBelow = $state(0);
  let replyToMsg = $state<UiMessage | null>(null);
  let highlightedId = $state<string | null>(null);
  let attachment = $state<{ file: File; url: string | null } | null>(null);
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

  const trust = $derived(active?.verified ? 'Verified' : 'E2EE');
  const transport = $derived(hasActiveP2p ? 'P2P' : store.isConnected ? 'Relay' : store.isConnecting ? 'Connecting' : 'Offline');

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
    const idx = meta.members.findIndex((m) => m.userIdHex === senderUser || m.userIdHex === msg.senderDeviceIdHex);
    if (idx < 0) return null;
    const member = meta.members[idx] as (typeof meta.members)[number];
    return { name: member.displayName, colorClass: memberColorClass(idx) };
  }

  // ChatView is keyed by conversation. The first page can arrive after
  // mount, and selecting the same chat again can briefly empty the list.
  $effect(() => {
    const messages = store.messages;
    const last = messages[messages.length - 1];
    const previous = lastBottomId;
    lastBottomId = last?.id ?? null;
    if (!last || previous === last.id) return;
    if (previous === null || last.mine || isNearBottom) {
      unreadBelow = 0;
      isNearBottom = true;
      if (scrollEl) scrollEl.scrollTop = scrollEl.scrollHeight;
    } else {
      const index = messages.findIndex((m) => m.id === previous);
      unreadBelow += messages.slice(index + 1).filter((m) => !m.mine).length;
    }
  });

  // The pane resizes with the keyboard and composer. The inner list also
  // changes independently as fonts, offscreen rows and images settle.
  $effect(() => {
    const el = scrollEl;
    const list = messageList;
    if (!el || !list) return;
    const observer = new ResizeObserver(() => {
      if (isNearBottom && !store.loadingOlder) el.scrollTop = el.scrollHeight;
    });
    observer.observe(el);
    observer.observe(list);
    return () => observer.disconnect();
  });

  async function handleScroll(): Promise<void> {
    const el = scrollEl;
    if (!el) return;
    const distance = el.scrollHeight - el.scrollTop - el.clientHeight;
    isNearBottom = distance < 120;
    if (isNearBottom) unreadBelow = 0;
    if (isNearBottom || el.scrollTop > 80 || store.loadingOlder || !store.hasMoreOlder) {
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
      if (store.activeConversationId !== conversationId) return;
      await tick();
      el = document.getElementById(`msg-${id}`);
      guard += 1;
    }
    if (!el) store.errorMessage = 'Original message unavailable in recent history.';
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
    const height = el.scrollHeight;
    el.style.height = Math.min(height, 120) + 'px';
    el.style.overflowY = height > el.clientHeight ? 'auto' : 'hidden';
    if (el.selectionStart === el.value.length) el.scrollTop = height;
  }

  $effect(() => {
    void draft;
    void replyToMsg;
    void attachment;
    void tick().then(autoGrowTextarea);
  });

  // Width changes rewrap drafts. A keyboard resize can also reduce the
  // composer to one line, so recalculate overflow and keep the caret visible.
  $effect(() => {
    if (!chatEl || !textareaEl) return;
    const observer = new ResizeObserver(autoGrowTextarea);
    observer.observe(chatEl);
    return () => observer.disconnect();
  });

  function clearAttachment(): void {
    if (attachment !== null) {
      if (attachment.url) URL.revokeObjectURL(attachment.url);
      attachment = null;
    }
  }

  onDestroy(() => {
    if (conversationId && store.own) {
      if (draft) drafts.set(conversationId, draft);
      else drafts.delete(conversationId);
    }
    clearAttachment();
  });

  function setAttachment(file: File): void {
    clearAttachment();
    attachment = { file, url: file.type.startsWith('image/') ? URL.createObjectURL(file) : null };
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
    setAttachment(named);
  }

  function sendAttachment(): void {
    if (!store.isConnected || attachment === null) return;
    const file = attachment.file;
    clearAttachment();
    sendOrStage(file);
  }

  // Returning from a native file picker can revalidate a suspended socket.
  // Keep the selection local until the user can explicitly send it.
  function sendOrStage(file: File): void {
    showAttach = false;
    if (!store.isConnected) {
      setAttachment(file);
      return;
    }
    const opts = replyToMsg ? { replyToId: replyToMsg.id } : undefined;
    replyToMsg = null;
    if (file.type.startsWith('image/')) void store.sendImage(file, opts);
    else void store.sendFile(file, opts);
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
    if (file) sendOrStage(file);
  }

  // Escape closes attach popover / reply bar / paste chip / drop frame first
  // (capture phase, so App-level modal Escape does not also fire).
  $effect(() => {
    if (typeof window === 'undefined') return;
    const handler = (event: KeyboardEvent): void => {
      if (event.key !== 'Escape' || event.isComposing || document.querySelector('[aria-modal="true"]')
        || (store.inspectorOpen && window.innerWidth < 1200)) return;
      if (showAttach || replyToMsg !== null || attachment !== null || dragOver || showRecorder) {
        event.preventDefault();
        event.stopPropagation();
        if (showAttach) { showAttach = false; return; }
        if (showRecorder) { showRecorder = false; return; }
        if (attachment) { clearAttachment(); return; }
        if (!dragOver) replyToMsg = null;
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
    if (!store.isConnected) return;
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
    sendAttachment();
  }

  function onComposerKeydown(event: KeyboardEvent): void {
    if (event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return;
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

  function onFilePicked(event: Event): void {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    showAttach = false;
    if (file) sendOrStage(file);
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
    class="inline-flex h-8 w-8 shrink-0 items-center justify-center self-center rounded-full border border-outline bg-surface-elevated text-on-surface-muted opacity-70 transition-opacity duration-state-change ease-state-change hover:text-on-surface hover:opacity-100 focus-visible:opacity-100 active:scale-95 pointer-fine:opacity-0 pointer-fine:group-hover/msg:opacity-100 pointer-fine:focus-visible:opacity-100"
  >
    <Icon name="reply" size={15} />
  </button>
{/snippet}

<div
  class="relative flex min-h-0 w-full flex-1 flex-col overflow-hidden bg-surface text-on-surface"
  bind:this={chatEl}
  role="region"
  aria-label="Encrypted chat"
  style="container: chat / size"
  tabindex="-1"
  ondragenter={onChatDragEnter}
  ondragover={onChatDragOver}
  ondragleave={onChatDragLeave}
  ondrop={onChatDrop}
>
  <!-- Chat header (56px) + safe area -->
  <header class="shrink-0 border-b border-outline bg-surface px-sm md:border-outline-desktop" style="padding-top: var(--chat-top-inset, env(safe-area-inset-top))">
    <div class="flex h-14 items-center justify-between gap-xs">
      <div class="mr-xs flex min-w-0 flex-1 items-center gap-xs">
        <button
          type="button"
          aria-label="Back to encrypted chats"
          onclick={() => store.backToList()}
          class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-on-surface transition-colors hover:bg-surface-elevated active:scale-95 md:hidden"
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
                <span class="full-status">{trust} • {transport}</span>
                <span class="compact-status">{transport === 'Relay' ? trust : transport}</span>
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
            disabled={!store.isConnected}
            onclick={() => void store.startVoiceCall()}
            class="inline-flex h-10 w-10 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95"
          >
            <Icon name="phone" size={18} />
          </button>
          <button
            type="button"
            aria-label="Start encrypted video call"
            disabled={!store.isConnected}
            onclick={() => void store.startVideoCall()}
            class="inline-flex h-10 w-10 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95"
          >
            <Icon name="video" size={19} />
          </button>
        {/if}
        <button
          type="button"
          aria-label="Conversation info and safety numbers"
          aria-pressed={store.inspectorOpen}
          onclick={() => store.toggleInspector()}
          class="inline-flex h-10 w-10 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface {store.inspectorOpen ? 'bg-surface-active-row text-on-surface' : ''}"
        >
          <Icon name="panel" size={18} />
        </button>
      </div>
    </div>
  </header>

  <!-- Message stream: only this pane scrolls; column centered on desktop -->
  <div class="relative flex min-h-0 flex-1 flex-col">
    <section
      bind:this={scrollEl}
      onscroll={() => void handleScroll()}
      aria-label="Encrypted messages"
      class="min-h-0 flex-1 overflow-y-auto px-lg pt-md pb-md"
    >
      <div bind:this={messageList} class="mx-auto flex w-full max-w-[54rem] flex-col">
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
              class="group/msg flex items-center gap-xs [content-visibility:auto] [contain-intrinsic-block-size:auto_64px] {msg.kind === 'call'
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
                  <p class="font-body text-body-md [overflow-wrap:anywhere] whitespace-pre-wrap text-on-surface">{msg.text}</p>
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
    </section>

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
          connected={store.isConnected}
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

        {#if attachment !== null}
          <div class="flex items-center gap-sm rounded-md border border-outline bg-surface-elevated p-sm" role="group" aria-label="Attachment preview">
            {#if attachment.url}
              <img src={attachment.url} alt="" aria-hidden="true" class="h-12 w-12 shrink-0 rounded-sm border border-outline object-cover" />
            {:else}
              <Icon name="file" size={22} class="shrink-0 text-primary" />
            {/if}
            <div class="flex min-w-0 flex-1 flex-col">
              <span class="truncate font-body text-body-sm text-on-surface">{attachment.file.name}</span>
              <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">
                {formatBytes(attachment.file.size)} • Ready to encrypt
              </span>
            </div>
            <button
              type="button"
              aria-label="Send attachment"
              disabled={!store.isConnected}
              onclick={sendAttachment}
              class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-primary bg-primary text-on-primary active:scale-95"
            >
              <Icon name="send" size={17} />
            </button>
            <button
              type="button"
              aria-label="Remove attachment"
              onclick={clearAttachment}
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
              disabled={!store.isConnected}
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
                  class="flex min-h-10 w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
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
                  class="flex min-h-10 w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
                >
                  <Icon name="mic" size={18} class="shrink-0 text-primary" />
                  <span>Voice note</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onclick={() => fileInputEl?.click()}
                  class="flex min-h-10 w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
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
              style:--preview-height={(replyToMsg ? 50 : 0) + (attachment ? 74 : 0) + 'px'}
              placeholder="Message…"
              autocomplete="off"
              rows="1"
              class="w-full resize-none overflow-hidden border-none bg-transparent p-0 font-body text-[16px] leading-[24px] text-on-surface placeholder:text-on-surface-muted focus:outline-none"
              bind:value={draft}
              onkeydown={onComposerKeydown}
            ></textarea>
          </div>
          {#if draft.trim().length > 0 || attachment !== null}
            <button
              type="submit"
              aria-label="Send encrypted message"
              disabled={!store.isConnected}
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
              disabled={!store.isConnected}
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
        <input bind:this={photoInputEl} type="file" accept="image/*" class="hidden" aria-label="Choose a photo to compress and send" onchange={onFilePicked} />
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
        <span class="font-title text-title-md text-on-surface">{store.isConnected ? 'Drop to encrypt & send' : 'Drop to attach'}</span>
      </div>
    </div>
  {/if}
</div>

<style>
  button:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  /* Reserve room for the header, composer padding and one message line. */
  textarea {
    max-height: clamp(24px, calc(100cqh - 140px - var(--preview-height) - env(safe-area-inset-top) - env(safe-area-inset-bottom)), 120px);
  }

  .compact-status {
    display: none;
  }

  @container chat (max-width: 359px) {
    .full-status {
      display: none;
    }
    .compact-status {
      display: inline;
    }
  }

  @container chat (max-height: 260px) {
    header > div {
      height: 40px;
    }
    [aria-label="Replying to a message"] > div {
      flex-direction: row;
      align-items: center;
      gap: var(--spacing-sm);
    }
    [aria-label="Attachment preview"] img {
      width: 32px;
      height: 32px;
    }
  }
</style>
