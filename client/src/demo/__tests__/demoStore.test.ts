import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { createInitialDemoState, lastMessageOf, previewOf, sampleSafetyDigits } from '../demoData';
import { buildDemoReply, replyDelayMs } from '../demoLogic';
import { DEMO_MEDIA } from '../demoMedia';
import { isDemoPath } from '../route';
import { DemoStore } from '../demoStore.svelte';

const FIXED_NOW = new Date('2026-12-17T10:00:00.000Z').getTime();

let store: DemoStore | null = null;

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(FIXED_NOW);
});

afterEach(() => {
  store?.destroy();
  store = null;
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('demo route detection', () => {
  it('selects demo mode only for the /demo entry point', () => {
    expect(isDemoPath('/demo')).toBe(true);
    expect(isDemoPath('/demo/')).toBe(true);
    expect(isDemoPath('/')).toBe(false);
    expect(isDemoPath('/demo-other')).toBe(false);
    expect(isDemoPath('/demo/extra')).toBe(false);
    expect(isDemoPath('/index.html')).toBe(false);
  });
});

describe('in-memory demo data', () => {
  it('prepopulates fictional direct chats, two groups, history, media and attachments', () => {
    store = new DemoStore();
    const conversations = store.conversations;
    expect(conversations.filter((c) => c.kind === 'direct').length).toBeGreaterThanOrEqual(4);
    expect(conversations.filter((c) => c.kind === 'group')).toHaveLength(2);

    const allMessages = conversations.flatMap((c) => c.messages);
    expect(allMessages.some((m) => m.kind === 'image')).toBe(true);
    expect(allMessages.some((m) => m.kind === 'file')).toBe(true);
    expect(allMessages.some((m) => m.mine && m.status === 'delivered')).toBe(true);
    expect(allMessages.some((m) => m.replyToId !== undefined)).toBe(true);
    expect(allMessages.some((m) => m.reactions.length > 0)).toBe(true);

    // Every sample image is bundled locally as an SVG data URI.
    for (const asset of Object.values(DEMO_MEDIA)) {
      expect(asset.src.startsWith('data:image/svg+xml;charset=utf-8,')).toBe(true);
    }

    // Deterministic sample safety numbers are 60 digits and distinct per chat.
    const digits = conversations.map((c) => c.safetyDigits);
    expect(new Set(digits).size).toBe(conversations.length);
    for (const value of digits) expect(value).toMatch(/^\d{60}$/);
    expect(sampleSafetyDigits('same')).toBe(sampleSafetyDigits('same'));

    expect(conversations.every((c) => c.messages.every((m) => Number.isFinite(m.createdAt)))).toBe(true);
  });

  it('produces a readable last-message preview and sorts active conversation first', () => {
    const state = createInitialDemoState(FIXED_NOW);
    const aarav = state.conversations.find((c) => c.id === 'demo-aarav');
    expect(aarav).toBeDefined();
    expect(previewOf(lastMessageOf(aarav!))).toContain('8 pm');
    store = new DemoStore();
    expect(store.activeConversation()?.id).toBe('demo-aarav');
  });
});

describe('demo interactions', () => {
  it('sends a text message, transitions delivery states and emits a delayed contextual reply', () => {
    store = new DemoStore();
    const active = store.activeConversation()!;
    const before = active.messages.length;

    store.setDraft(active.id, 'Can we meet tomorrow?');
    expect(store.draftFor(active.id)).toBe('Can we meet tomorrow?');
    store.sendText(store.draftFor(active.id));

    expect(active.messages).toHaveLength(before + 1);
    const sent = active.messages[active.messages.length - 1]!;
    expect(sent.mine).toBe(true);
    expect(sent.status).toBe('queued');
    expect(store.draftFor(active.id)).toBe('');
    expect(store.typing[active.id]).toBe('Aarav Sharma');

    vi.advanceTimersByTime(220);
    expect(sent.status).toBe('sent');
    vi.advanceTimersByTime(420);
    expect(sent.status).toBe('delivered');

    vi.advanceTimersByTime(replyDelayMs(0));
    expect(store.typing[active.id]).toBeNull();
    expect(active.messages).toHaveLength(before + 2);
    const reply = active.messages[active.messages.length - 1]!;
    expect(reply.mine).toBe(false);
    expect(reply.senderId).toBe('aarav');
    expect(reply.text?.toLowerCase()).toContain('works for me');
    expect(active.unreadCount).toBe(0);
  });

  it('generates deterministic contextual replies and group senders locally', () => {
    const state = createInitialDemoState(FIXED_NOW);
    const group = state.conversations.find((c) => c.id === 'demo-trek')!;
    const first = buildDemoReply(group, 'Photo looks great', 0);
    const second = buildDemoReply(group, 'Photo looks great', 0);
    expect(first).toEqual(second);
    expect(first.sender.id).not.toBe('me');
    expect(first.senderName.length).toBeGreaterThan(0);
    expect(first.text).toContain('framing');

    const next = buildDemoReply(group, 'Photo looks great', 1);
    expect(next.sender.id).not.toBe(first.sender.id);
  });

  it('increments unread when a reply arrives after switching away', () => {
    store = new DemoStore();
    const aarav = store.activeConversation()!;
    store.sendText('Hello there');
    const mira = store.conversations.find((c) => c.id === 'demo-mira')!;
    store.selectConversation(mira.id);
    const before = aarav.unreadCount;
    vi.advanceTimersByTime(replyDelayMs(0) + 10);
    expect(aarav.unreadCount).toBe(before + 1);
  });

  it('supports reactions, replies, local sample attachments and media lightboxes', () => {
    store = new DemoStore();
    const active = store.activeConversation()!;
    const target = active.messages.find((m) => m.id === 'msg-aarav-4')!;

    store.toggleReactionPicker(target.id);
    expect(store.reactionPickerId).toBe(target.id);
    store.toggleReaction(target.id, '👍');
    expect(target.reactions.find((r) => r.emoji === '👍')).toEqual({ emoji: '👍', count: 1, mine: true });
    store.toggleReaction(target.id, '👍');
    expect(target.reactions.find((r) => r.emoji === '👍')).toBeUndefined();

    store.startReply('msg-aarav-1');
    expect(store.replyToId).toBe('msg-aarav-1');
    store.sendText('Thanks!');
    const sent = active.messages[active.messages.length - 1]!;
    expect(sent.replyToId).toBe('msg-aarav-1');
    expect(store.replyToId).toBeNull();

    const before = active.messages.length;
    store.sendSampleAttachment('image');
    const imageMsg = active.messages[before]!;
    expect(imageMsg.kind).toBe('image');
    expect(imageMsg.mediaKey).toBeDefined();
    expect(DEMO_MEDIA[imageMsg.mediaKey!]?.src).toContain('data:image/svg+xml');
    store.openImageLightbox(imageMsg.mediaKey!);
    expect(store.lightbox?.kind).toBe('image');
    expect(store.lightbox && 'src' in store.lightbox && store.lightbox.src.startsWith('data:image/svg+xml')).toBe(true);
    store.closeLightbox();
    expect(store.lightbox).toBeNull();

    store.sendSampleAttachment('file');
    const fileMsg = active.messages[active.messages.length - 1]!;
    expect(fileMsg.kind).toBe('file');
    expect(fileMsg.fileName).toBe('trek-packing-list.txt');
    store.openFileLightbox(fileMsg);
    expect(store.lightbox?.kind).toBe('file');
    expect(store.lightbox && 'content' in store.lightbox && store.lightbox.content).toContain('Weekend Trek');
    store.closeLightbox();
  });

  it('resets demo state and clears pending timers/replies', () => {
    store = new DemoStore();
    const initial = createInitialDemoState(FIXED_NOW);
    const active = store.activeConversation()!;
    const initialCount = initial.conversations.find((c) => c.id === active.id)!.messages.length;
    store.sendText('This should disappear');
    store.setTheme('light');
    store.setDraft(active.id, 'draft');
    store.startReply('msg-aarav-1');
    store.openPanel('settings');
    store.toggleInspector();

    store.reset();
    expect(store.theme).toBe('dark');
    expect(store.activeConversation()?.messages).toHaveLength(initialCount);
    expect(store.activeConversation()?.messages.some((m) => m.text === 'This should disappear')).toBe(false);
    expect(store.draftFor(active.id)).toBe('');
    expect(store.replyToId).toBeNull();
    expect(store.panel).toBe('none');
    expect(store.dialog).toBeNull();
    expect(store.lightbox).toBeNull();
    expect(store.chatOpenMobile).toBe(false);

    vi.advanceTimersByTime(10_000);
    expect(store.activeConversation()?.messages).toHaveLength(initialCount);
  });

  it('cleans up typing timers when the demo is destroyed', () => {
    store = new DemoStore();
    const active = store.activeConversation()!;
    store.sendText('Hello');
    const count = active.messages.length;
    expect(store.typing[active.id]).toBeDefined();
    store.destroy();
    vi.advanceTimersByTime(10_000);
    expect(active.messages).toHaveLength(count);
    store = null;
  });

  it('shows explicit demo explanations for calls, adding friends, groups and device linking', () => {
    store = new DemoStore();
    store.showCallsExplanation();
    expect(store.dialog?.title).toContain('Calls');
    expect(store.dialog?.body).toContain('never requests camera or microphone');
    store.showAddFriendExplanation();
    expect(store.dialog?.title).toContain('Add Friend');
    store.showCreateGroupExplanation();
    expect(store.dialog?.title).toContain('Create Group');
    store.showDeviceLinkExplanation();
    expect(store.dialog?.title).toContain('Link Device');
    store.openPanel('settings');
    expect(store.panel).toBe('settings');
    store.closePanel();
    expect(store.panel).toBe('none');
  });
});
