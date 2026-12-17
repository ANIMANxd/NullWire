<script lang="ts">
  import { DEMO_MEDIA } from '../demo/demoMedia';
  import type { DemoMessage } from '../demo/demoData';
  import type { DemoStore } from '../demo/demoStore.svelte';
  import {
    formatBubbleTime,
    formatMessageDayDivider,
    initialsOf,
    isSameCalendarDay,
    memberColorClass,
  } from './format';
  import Icon from './icons/Icon.svelte';

  interface Props {
    store: DemoStore;
  }

  let { store }: Props = $props();

  let showAttach = $state(false);
  let scrollEl = $state<HTMLElement | null>(null);
  let textareaEl = $state<HTMLTextAreaElement | null>(null);

  const active = $derived(store.activeConversation());
  const convId = $derived(store.activeConversationId);
  const messages = $derived(active?.messages ?? []);
  const draft = $derived(store.draftFor(store.activeConversationId));
  const replyTo = $derived(
    store.replyToId !== null ? messages.find((m) => m.id === store.replyToId) : undefined,
  );
  const typingName = $derived(active !== null ? (store.typing[active.id] ?? null) : null);

  function demoPreview(msg: DemoMessage): string {
    if (msg.kind === 'image') return 'Photo';
    if (msg.kind === 'file') return msg.fileName ?? 'File';
    const text = (msg.text ?? '').replace(/\s+/g, ' ').trim();
    return text.length > 90 ? `${text.slice(0, 90)}…` : text;
  }

  function replyTargetOf(msg: DemoMessage): DemoMessage | undefined {
    return msg.replyToId !== undefined ? messages.find((m) => m.id === msg.replyToId) : undefined;
  }

  function attribution(msg: DemoMessage): { name: string; colorClass: string } | null {
    if (active === null || active.kind !== 'group' || msg.senderId === 'me') return null;
    const idx = active.members.findIndex((m) => m.id === msg.senderId);
    if (idx < 0) return null;
    return { name: msg.senderName, colorClass: memberColorClass(idx) };
  }

  function sameSender(a: DemoMessage, b: DemoMessage): boolean {
    return a.senderId === b.senderId;
  }

  function groupedWithPrev(idx: number): boolean {
    const cur = messages[idx];
    const prev = messages[idx - 1];
    if (cur === undefined || prev === undefined) return false;
    return isSameCalendarDay(prev.createdAt, cur.createdAt) && sameSender(prev, cur) && cur.createdAt - prev.createdAt < 120_000;
  }

  function groupedWithNext(idx: number): boolean {
    const cur = messages[idx];
    const next = messages[idx + 1];
    if (cur === undefined || next === undefined) return false;
    return isSameCalendarDay(cur.createdAt, next.createdAt) && sameSender(cur, next) && next.createdAt - cur.createdAt < 120_000;
  }

  function showDivider(idx: number): boolean {
    const cur = messages[idx];
    const prev = messages[idx - 1];
    if (cur === undefined) return false;
    return prev === undefined || !isSameCalendarDay(prev.createdAt, cur.createdAt);
  }

  function rowMarginClass(idx: number): string {
    if (showDivider(idx)) return idx === 0 ? 'mt-0' : 'mt-4';
    return groupedWithPrev(idx) ? 'mt-1' : 'mt-3';
  }

  function statusFor(msg: DemoMessage): { name: 'clock' | 'check' | 'check-double'; cls: string; label: string } {
    switch (msg.status) {
      case 'queued':
        return { name: 'clock', cls: 'text-warning', label: 'Queued locally (demo)' };
      case 'delivered':
        return { name: 'check-double', cls: 'text-primary', label: 'Delivered (simulated)' };
      default:
        return { name: 'check', cls: 'text-on-surface-muted', label: 'Sent (simulated)' };
    }
  }

  function resizeTextarea(el: HTMLTextAreaElement): void {
    el.style.height = 'auto';
    const height = el.scrollHeight;
    el.style.height = `${Math.min(height, 120)}px`;
    el.style.overflowY = height > 120 ? 'auto' : 'hidden';
  }

  function setDraft(value: string): void {
    store.setDraft(convId, value);
  }

  function submit(event: SubmitEvent): void {
    event.preventDefault();
    const text = store.draftFor(convId);
    if (text.trim().length === 0) return;
    store.sendText(text);
    showAttach = false;
    if (textareaEl !== null) {
      textareaEl.style.height = 'auto';
      textareaEl.focus();
    }
  }

  function onComposerKeydown(event: KeyboardEvent): void {
    if (event.key !== 'Enter' || event.shiftKey || event.isComposing || event.keyCode === 229) return;
    const finePointer =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(pointer: fine)').matches;
    if (!finePointer) return;
    event.preventDefault();
    const text = store.draftFor(convId);
    if (text.trim().length > 0) store.sendText(text);
  }

  function jumpToMessage(id: string): void {
    if (typeof document === 'undefined') return;
    document.getElementById(`demo-msg-${id}`)?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  $effect(() => {
    const count = messages.length;
    const typing = typingName;
    if (scrollEl !== null && (count > 0 || typing !== null)) {
      scrollEl.scrollTop = scrollEl.scrollHeight;
    }
  });
</script>

{#if active !== null}
  <div class="flex min-h-0 w-full flex-1 flex-col overflow-hidden bg-surface text-on-surface" role="region" aria-label="Demo chat">
    <header class="shrink-0 border-b border-outline bg-surface px-sm md:border-outline-desktop">
      <div class="flex h-14 items-center justify-between gap-xs">
        <div class="mr-xs flex min-w-0 flex-1 items-center gap-xs">
          <button
            type="button"
            aria-label="Back to demo chats"
            onclick={() => store.backToList()}
            class="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full text-on-surface transition-colors hover:bg-surface-elevated active:scale-95 md:hidden"
          >
            <Icon name="chevron-left" size={20} />
          </button>
          <span
            class="mr-xs flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-outline bg-surface-card"
            role="img"
            aria-label="{active.title} avatar"
          >
            <span class="font-label text-label-sm text-on-surface">{initialsOf(active.title)}</span>
          </span>
          <div class="flex min-w-0 flex-1 flex-col">
            <span class="truncate font-title text-title-md leading-tight text-on-surface">{active.title}</span>
            {#if active.kind === 'group'}
              <span class="block truncate font-mono text-mono-sm text-on-surface-muted tabular-nums">
                {active.members.length} members • Demo group
              </span>
            {:else}
              <span class="flex min-w-0 items-center gap-xs">
                <Icon name="shield-check" size={13} filled class="shrink-0 text-primary" />
                <span class="min-w-0 truncate font-mono text-mono-sm text-on-surface-muted tabular-nums">
                  Simulated chat • no network
                </span>
              </span>
            {/if}
          </div>
        </div>
        <div class="flex shrink-0 items-center">
          {#if active.kind !== 'group'}
            <button
              type="button"
              aria-label="Voice call (demo explanation)"
              onclick={() => store.showCallsExplanation()}
              class="inline-flex h-10 w-10 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95"
            >
              <Icon name="phone" size={18} />
            </button>
            <button
              type="button"
              aria-label="Video call (demo explanation)"
              onclick={() => store.showCallsExplanation()}
              class="inline-flex h-10 w-10 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95"
            >
              <Icon name="video" size={19} />
            </button>
          {/if}
          <button
            type="button"
            aria-label="Conversation info and privacy"
            aria-pressed={store.inspectorOpen}
            onclick={() => store.toggleInspector()}
            class="inline-flex h-10 w-10 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface {store.inspectorOpen ? 'bg-surface-active-row text-on-surface' : ''}"
          >
            <Icon name="panel" size={18} />
          </button>
        </div>
      </div>
    </header>

    <div class="relative flex min-h-0 flex-1 flex-col">
      <section
        bind:this={scrollEl}
        aria-label="Simulated demo messages"
        class="min-h-0 flex-1 overflow-y-auto px-lg pt-md pb-md"
      >
        <div class="mx-auto flex w-full max-w-[54rem] flex-col">
          <div class="flex justify-center pb-xs">
            <div class="inline-flex max-w-full items-center gap-xs rounded-full border border-outline bg-surface-elevated px-md py-xs">
              <Icon name="lock" size={13} class="shrink-0 text-on-surface-muted" />
              <span class="truncate font-label text-label-sm text-on-surface-muted">
                Demo Mode — simulated messages, stored in memory only
              </span>
            </div>
          </div>

          {#each messages as msg, idx (msg.id)}
            {@const status = statusFor(msg)}
            {@const attributionInfo = attribution(msg)}
            {@const groupedPrev = groupedWithPrev(idx)}
            {@const groupedNext = groupedWithNext(idx)}
            {@const quoteTarget = replyTargetOf(msg)}
            {@const media = msg.mediaKey !== undefined ? DEMO_MEDIA[msg.mediaKey] : undefined}
            {#if showDivider(idx)}
              <div class="flex justify-center {idx === 0 ? 'mt-xs' : 'mt-4'}">
                <span class="inline-flex items-center rounded-full border border-outline bg-surface-elevated px-md py-xs font-mono text-mono-sm text-on-surface-muted tabular-nums">
                  {formatMessageDayDivider(msg.createdAt)}
                </span>
              </div>
            {/if}
            <div
              id={`demo-msg-${msg.id}`}
              class="group/msg flex items-start gap-xs {msg.mine ? 'justify-end' : 'justify-start'} {rowMarginClass(idx)}"
            >
              <div class="flex min-w-0 max-w-[86%] flex-col gap-xs {msg.mine ? 'items-end' : 'items-start'}">
                {#if msg.kind === 'image' && media !== undefined}
                  <div
                    class="flex w-72 max-w-full flex-col gap-xs rounded-md p-xs {msg.mine
                      ? `${groupedPrev ? 'rounded-tr-md' : 'rounded-tr-sm'} ${groupedNext ? 'rounded-br-md' : ''} border border-outline-outgoing bg-bubble-outgoing`
                      : `${groupedPrev ? 'rounded-tl-md' : 'rounded-tl-sm'} ${groupedNext ? 'rounded-bl-md' : ''} border border-outline bg-bubble-incoming`}"
                  >
                    {#if attributionInfo !== null}
                      <span class="px-xs font-label text-label-md {attributionInfo.colorClass}">{attributionInfo.name}</span>
                    {/if}
                    {#if quoteTarget !== undefined}
                      <button
                        type="button"
                        onclick={() => jumpToMessage(quoteTarget.id)}
                        aria-label="Go to original message"
                        class="flex w-full min-w-0 items-center gap-xs rounded-sm border-l-2 border-l-primary bg-surface-elevated px-sm py-xs text-left active:scale-[0.99]"
                      >
                        <Icon name="reply" size={13} class="shrink-0 text-primary" />
                        <span class="min-w-0 truncate font-label text-label-sm text-on-surface-muted">
                          <span class="text-on-surface">{quoteTarget.senderId === 'me' ? 'You' : quoteTarget.senderName}:</span>
                          {demoPreview(quoteTarget)}
                        </span>
                      </button>
                    {/if}
                    <button
                      type="button"
                      aria-label="Preview local sample image"
                      onclick={() => store.openImageLightbox(media.key)}
                      class="relative block w-full overflow-hidden rounded-sm border border-outline-subtle text-left focus-visible:outline-2 focus-visible:outline-primary"
                    >
                      <img src={media.src} alt={media.alt} class="block h-auto w-full" loading="lazy" />
                      <span class="absolute bottom-xs left-xs inline-flex items-center gap-xs rounded-full border border-outline bg-surface/90 px-sm py-0.5 font-mono text-mono-sm text-on-surface-muted tabular-nums">
                        <Icon name="image" size={12} class="shrink-0 text-primary" />
                        LOCAL SAMPLE • {media.sizeLabel}
                      </span>
                    </button>
                    <div class="flex items-center justify-end gap-xs px-xs">
                      <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{formatBubbleTime(msg.createdAt)}</span>
                      {#if msg.mine}
                        <Icon name={status.name} size={15} class="{status.cls} shrink-0" />
                        <span class="sr-only">{status.label}</span>
                      {/if}
                    </div>
                  </div>
                {:else if msg.kind === 'file'}
                  <div class="flex max-w-full flex-col gap-xs">
                    {#if quoteTarget !== undefined}
                      <button
                        type="button"
                        onclick={() => jumpToMessage(quoteTarget.id)}
                        aria-label="Go to original message"
                        class="flex w-full min-w-0 items-center gap-xs rounded-sm border-l-2 border-l-primary bg-surface-elevated px-sm py-xs text-left"
                      >
                        <Icon name="reply" size={13} class="shrink-0 text-primary" />
                        <span class="min-w-0 truncate font-label text-label-sm text-on-surface-muted">{demoPreview(quoteTarget)}</span>
                      </button>
                    {/if}
                    <div class="flex w-64 max-w-full items-center gap-sm rounded-md border border-outline-outgoing bg-bubble-outgoing p-sm">
                      <span class="flex h-10 w-10 shrink-0 items-center justify-center rounded-md border border-outline bg-surface-elevated text-primary">
                        <Icon name="file" size={19} />
                      </span>
                      <span class="flex min-w-0 flex-1 flex-col">
                        <span class="truncate font-label text-label-md text-on-surface">{msg.fileName ?? 'File'}</span>
                        <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{msg.fileSize ?? '2.1 KB'} • Local demo</span>
                      </span>
                      <button
                        type="button"
                        aria-label="Preview {msg.fileName ?? 'file'}"
                        onclick={() => store.openFileLightbox(msg)}
                        class="inline-flex h-9 shrink-0 items-center gap-xs rounded-full border border-outline bg-surface-elevated px-sm font-label text-label-sm text-on-surface active:scale-95"
                      >
                        <Icon name="eye" size={14} />
                        <span>Preview</span>
                      </button>
                    </div>
                    <div class="flex items-center justify-end gap-xs">
                      <span class="font-mono text-mono-sm text-on-surface-muted tabular-nums">{formatBubbleTime(msg.createdAt)}</span>
                      {#if msg.mine}
                        <Icon name={status.name} size={15} class="{status.cls} shrink-0" />
                        <span class="sr-only">{status.label}</span>
                      {/if}
                    </div>
                  </div>
                {:else}
                  <div
                    class="flex max-w-full flex-col gap-xs px-md py-sm {msg.mine
                      ? `rounded-md ${groupedPrev ? 'rounded-tr-md' : 'rounded-tr-sm'} ${groupedNext ? 'rounded-br-md' : ''} border border-outline-outgoing bg-bubble-outgoing`
                      : `rounded-md ${groupedPrev ? 'rounded-tl-md' : 'rounded-tl-sm'} ${groupedNext ? 'rounded-bl-md' : ''} border border-outline bg-bubble-incoming`}"
                  >
                    {#if attributionInfo !== null}
                      <span class="font-label text-label-md {attributionInfo.colorClass}">{attributionInfo.name}</span>
                    {/if}
                    {#if quoteTarget !== undefined}
                      <button
                        type="button"
                        onclick={() => jumpToMessage(quoteTarget.id)}
                        aria-label="Go to original message"
                        class="flex w-full min-w-0 items-center gap-xs rounded-sm border-l-2 border-l-primary bg-surface-elevated px-sm py-xs text-left active:scale-[0.99]"
                      >
                        <Icon name="reply" size={13} class="shrink-0 text-primary" />
                        <span class="min-w-0 truncate font-label text-label-sm text-on-surface-muted">
                          <span class="text-on-surface">{quoteTarget.senderId === 'me' ? 'You' : quoteTarget.senderName}:</span>
                          {demoPreview(quoteTarget)}
                        </span>
                      </button>
                    {/if}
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

                {#if msg.reactions.length > 0}
                  <div class="flex flex-wrap gap-xs {msg.mine ? 'justify-end' : 'justify-start'}">
                    {#each msg.reactions as reaction (reaction.emoji)}
                      <button
                        type="button"
                        aria-label="Toggle {reaction.emoji} reaction"
                        aria-pressed={reaction.mine}
                        onclick={() => store.toggleReaction(msg.id, reaction.emoji)}
                        class="inline-flex items-center gap-xs rounded-full border px-sm py-0.5 font-mono text-mono-sm tabular-nums transition-colors active:scale-95 {reaction.mine
                          ? 'border-primary bg-primary-container text-on-primary-container'
                          : 'border-outline bg-surface-elevated text-on-surface-muted'}"
                      >
                        <span>{reaction.emoji}</span><span>{reaction.count}</span>
                      </button>
                    {/each}
                  </div>
                {/if}

                {#if store.reactionPickerId === msg.id}
                  <div
                    class="flex items-center gap-xs rounded-full border border-outline bg-surface-elevated px-sm py-xs"
                    role="menu"
                    aria-label="Choose a reaction"
                  >
                    {#each store.reactionsFor() as emoji (emoji)}
                      <button
                        type="button"
                        role="menuitem"
                        aria-label="React with {emoji}"
                        onclick={() => store.toggleReaction(msg.id, emoji)}
                        class="inline-flex h-8 w-8 items-center justify-center rounded-full text-base hover:bg-surface-card active:scale-95"
                      >{emoji}</button>
                    {/each}
                  </div>
                {/if}
              </div>

              <div class="flex shrink-0 flex-col gap-xs self-center">
                <button
                  type="button"
                  aria-label="React to this message"
                  title="React"
                  onclick={() => store.toggleReactionPicker(msg.id)}
                  class="inline-flex h-8 w-8 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface-muted opacity-80 transition-opacity hover:text-on-surface hover:opacity-100 active:scale-95"
                >
                  <Icon name="smile" size={15} />
                </button>
                <button
                  type="button"
                  aria-label="Reply to this message"
                  title="Reply"
                  onclick={() => store.startReply(msg.id)}
                  class="inline-flex h-8 w-8 items-center justify-center rounded-full border border-outline bg-surface-elevated text-on-surface-muted opacity-80 transition-opacity hover:text-on-surface hover:opacity-100 active:scale-95"
                >
                  <Icon name="reply" size={15} />
                </button>
              </div>
            </div>
          {/each}

          {#if typingName !== null}
            <div class="mt-3 flex justify-start">
              <div class="flex items-center gap-xs rounded-md rounded-tl-sm border border-outline bg-bubble-incoming px-md py-sm" role="status" aria-live="polite">
                <span class="font-label text-label-sm text-on-surface-muted">{typingName} is typing</span>
                <span class="relay-dot font-mono text-mono-sm text-primary">•••</span>
              </div>
            </div>
          {/if}
        </div>
      </section>
    </div>

    <footer class="shrink-0 border-t border-outline bg-surface px-md py-sm md:border-outline-desktop" style="padding-bottom: max(env(safe-area-inset-bottom), 8px)">
      <div class="mx-auto flex w-full max-w-[54rem] flex-col gap-sm">
        {#if replyTo !== undefined}
          <div
            class="flex items-center gap-sm rounded-md border border-outline border-l-2 border-l-primary bg-surface-elevated px-md py-xs"
            role="group"
            aria-label="Replying to a message"
          >
            <Icon name="reply" size={15} class="shrink-0 text-primary" />
            <div class="flex min-w-0 flex-1 flex-col">
              <span class="truncate font-label text-label-sm text-on-surface">
                {replyTo.senderId === 'me' ? 'You' : replyTo.senderName}
              </span>
              <span class="truncate font-body text-body-sm text-on-surface-muted">{demoPreview(replyTo)}</span>
            </div>
            <button
              type="button"
              aria-label="Cancel reply"
              onclick={() => store.cancelReply()}
              class="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-full text-on-surface-muted hover:bg-surface-card hover:text-on-surface active:scale-95"
            >
              <Icon name="x" size={16} />
            </button>
          </div>
        {/if}

        <form class="flex items-end gap-sm" onsubmit={submit}>
          <div class="relative shrink-0">
            <button
              type="button"
              aria-label="Attach local demo sample"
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
                class="absolute bottom-full left-0 z-30 mb-sm w-56 rounded-md border border-outline bg-surface-elevated p-1.5"
                role="menu"
                aria-label="Demo sample attachments"
              >
                <p class="px-sm py-xs font-mono text-mono-sm text-on-surface-muted">Local samples only</p>
                <button
                  type="button"
                  role="menuitem"
                  onclick={() => {
                    showAttach = false;
                    store.sendSampleAttachment('image');
                  }}
                  class="flex min-h-10 w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
                >
                  <Icon name="image" size={18} class="shrink-0 text-primary" />
                  <span>Sample photo</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onclick={() => {
                    showAttach = false;
                    store.sendSampleAttachment('file');
                  }}
                  class="flex min-h-10 w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
                >
                  <Icon name="file" size={18} class="shrink-0 text-primary" />
                  <span>Sample file</span>
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onclick={() => {
                    showAttach = false;
                    store.openDialog(
                      'Voice notes in Demo Mode',
                      'Recording a voice note needs microphone access and encrypted media handling. Demo Mode never requests the microphone; seeded chats stay purely visual and local.',
                    );
                  }}
                  class="flex min-h-10 w-full items-center gap-sm rounded-sm px-sm py-xs text-left font-body text-body-sm text-on-surface transition-colors hover:bg-surface-card active:scale-[0.99]"
                >
                  <Icon name="mic" size={18} class="shrink-0 text-primary" />
                  <span>Voice note (demo info)</span>
                </button>
              </div>
            {/if}
          </div>

          <div class="flex min-h-[44px] min-w-0 flex-1 items-center rounded-xl border border-outline bg-surface-elevated px-lg py-2 focus-within:border-on-surface-muted">
            <textarea
              bind:this={textareaEl}
              aria-label="Demo message"
              placeholder="Message…"
              autocomplete="off"
              rows="1"
              class="w-full resize-none overflow-hidden border-none bg-transparent p-0 font-body text-[16px] leading-[24px] text-on-surface placeholder:text-on-surface-muted focus:outline-none"
              value={draft}
              oninput={(event) => {
                setDraft(event.currentTarget.value);
                resizeTextarea(event.currentTarget);
              }}
              onkeydown={onComposerKeydown}
            ></textarea>
          </div>

          {#if draft.trim().length > 0}
            <button
              type="submit"
              aria-label="Send demo message"
              onpointerdown={(e) => e.preventDefault()}
              onmousedown={(e) => e.preventDefault()}
              class="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-full border border-primary bg-primary text-on-primary transition-colors duration-state-change ease-state-change active:scale-95"
            >
              <Icon name="send" size={20} />
            </button>
          {:else}
            <button
              type="button"
              aria-label="Voice note (demo explanation)"
              onclick={() => store.openDialog(
                'Voice notes in Demo Mode',
                'Recording a voice note needs microphone access and encrypted media handling. Demo Mode never requests the microphone; seeded chats stay purely visual and local.',
              )}
              class="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-full text-on-surface-muted transition-colors hover:bg-surface-elevated hover:text-on-surface active:scale-95"
            >
              <Icon name="mic" size={20} />
            </button>
          {/if}
        </form>
      </div>
    </footer>
  </div>
{/if}
