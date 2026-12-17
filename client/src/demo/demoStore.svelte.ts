import {
  createInitialDemoState,
  type DemoConversation,
  type DemoMessage,
  type DemoTheme,
} from './demoData';
import { buildDemoReply, replyDelayMs } from './demoLogic';
import { DEMO_FILE_SAMPLE, DEMO_MEDIA, DEMO_MEDIA_ORDER } from './demoMedia';

export type DemoPanel = 'none' | 'settings' | 'calls' | 'vault' | 'add-friend' | 'create-group';

export type DemoLightbox =
  | { kind: 'image'; mediaKey: string; name: string; sizeLabel: string; alt: string; src: string }
  | { kind: 'file'; name: string; sizeLabel: string; content: string };

export interface DemoDialog {
  title: string;
  body: string;
}

const DEMO_REACTIONS = ['👍', '❤️', '😂', '🎉', '👀'] as const;

/**
 * Fully isolated, in-memory demo state. This class imports no vault, crypto,
 * storage, transport, push, backup, or RTC module and never accesses browser
 * persistence APIs. Refreshing the page or Reset Demo discards all changes.
 */
export class DemoStore {
  conversations = $state<DemoConversation[]>([]);
  activeConversationId = $state('');
  chatOpenMobile = $state(false);
  inspectorOpen = $state(false);
  theme = $state<DemoTheme>('dark');
  panel = $state<DemoPanel>('none');
  dialog = $state<DemoDialog | null>(null);
  replyToId = $state<string | null>(null);
  reactionPickerId = $state<string | null>(null);
  typing = $state<Record<string, string | null>>({});
  drafts = $state<Record<string, string>>({});
  lightbox = $state<DemoLightbox | null>(null);

  private timers = new Set<ReturnType<typeof setTimeout>>();
  private turnCounters: Record<string, number> = {};
  private idCounter = 0;
  private attachmentIndex = 0;

  constructor() {
    this.reset();
  }

  private isDesktop(): boolean {
    return typeof window !== 'undefined' && window.innerWidth >= 1200;
  }

  private clearTimers(): void {
    for (const timer of this.timers) clearTimeout(timer);
    this.timers.clear();
  }

  private schedule(fn: () => void, delay: number): void {
    const timer = setTimeout(() => {
      this.timers.delete(timer);
      fn();
    }, delay);
    this.timers.add(timer);
  }

  destroy(): void {
    this.clearTimers();
  }

  reset(): void {
    this.clearTimers();
    const state = createInitialDemoState();
    this.conversations = state.conversations;
    this.activeConversationId = state.activeConversationId;
    this.theme = state.theme;
    this.chatOpenMobile = false;
    this.inspectorOpen = this.isDesktop();
    this.panel = 'none';
    this.dialog = null;
    this.replyToId = null;
    this.reactionPickerId = null;
    this.typing = {};
    this.drafts = {};
    this.lightbox = null;
    this.turnCounters = {};
    this.idCounter = 0;
    this.attachmentIndex = 0;
  }

  activeConversation(): DemoConversation | null {
    return this.conversations.find((c) => c.id === this.activeConversationId) ?? null;
  }

  selectConversation(id: string): void {
    const conv = this.conversations.find((c) => c.id === id);
    if (conv === undefined) return;
    this.activeConversationId = id;
    conv.unreadCount = 0;
    this.chatOpenMobile = true;
    this.replyToId = null;
    this.reactionPickerId = null;
  }

  backToList(): void {
    this.chatOpenMobile = false;
    this.reactionPickerId = null;
  }

  toggleInspector(): void {
    this.inspectorOpen = !this.inspectorOpen;
  }

  setTheme(theme: DemoTheme): void {
    this.theme = theme;
  }

  openPanel(panel: Exclude<DemoPanel, 'none'>): void {
    this.panel = panel;
    this.dialog = null;
  }

  closePanel(): void {
    this.panel = 'none';
  }

  openDialog(title: string, body: string): void {
    this.panel = 'none';
    this.dialog = { title, body };
  }

  closeDialog(): void {
    this.dialog = null;
  }

  openImageLightbox(mediaKey: string): void {
    const asset = DEMO_MEDIA[mediaKey];
    if (asset === undefined) return;
    this.lightbox = { kind: 'image', mediaKey, name: asset.name, sizeLabel: asset.sizeLabel, alt: asset.alt, src: asset.src };
  }

  openFileLightbox(message: DemoMessage): void {
    if (message.fileName === undefined) return;
    this.lightbox = {
      kind: 'file',
      name: message.fileName,
      sizeLabel: message.fileSize ?? '2.1 KB',
      content: message.fileContent ?? 'Local demo attachment.',
    };
  }

  closeLightbox(): void {
    this.lightbox = null;
  }

  setDraft(conversationId: string, value: string): void {
    this.drafts[conversationId] = value;
  }

  draftFor(conversationId: string): string {
    return this.drafts[conversationId] ?? '';
  }

  startReply(messageId: string): void {
    this.replyToId = messageId;
    this.reactionPickerId = null;
  }

  cancelReply(): void {
    this.replyToId = null;
  }

  toggleReactionPicker(messageId: string): void {
    this.reactionPickerId = this.reactionPickerId === messageId ? null : messageId;
  }

  reactionsFor(): readonly string[] {
    return DEMO_REACTIONS;
  }

  private findMessage(conversationId: string, messageId: string): DemoMessage | undefined {
    return this.conversations
      .find((c) => c.id === conversationId)
      ?.messages.find((m) => m.id === messageId);
  }

  toggleReaction(messageId: string, emoji: string): void {
    const conv = this.activeConversation();
    if (conv === null) return;
    const target = conv.messages.find((m) => m.id === messageId);
    if (target === undefined) return;
    const existing = target.reactions.find((r) => r.emoji === emoji);
    if (existing !== undefined && existing.mine) {
      existing.mine = false;
      existing.count -= 1;
      if (existing.count <= 0) target.reactions = target.reactions.filter((r) => r.emoji !== emoji);
    } else if (existing !== undefined) {
      existing.mine = true;
      existing.count += 1;
    } else {
      target.reactions.push({ emoji, count: 1, mine: true });
    }
    this.reactionPickerId = null;
  }

  private nextMessageId(): string {
    this.idCounter += 1;
    return `demo-msg-${this.idCounter}`;
  }

  private scheduleDelivery(conversationId: string, messageId: string): void {
    this.schedule(() => {
      const msg = this.findMessage(conversationId, messageId);
      if (msg !== undefined) msg.status = 'sent';
    }, 220);
    this.schedule(() => {
      const msg = this.findMessage(conversationId, messageId);
      if (msg !== undefined) msg.status = 'delivered';
    }, 640);
  }

  private scheduleReply(conv: DemoConversation, userText: string, userMessageId: string): void {
    const turn = this.turnCounters[conv.id] ?? 0;
    this.turnCounters[conv.id] = turn + 1;
    const reply = buildDemoReply(conv, userText, turn);
    const conversationId = conv.id;
    const delay = replyDelayMs(turn);
    this.typing[conversationId] = reply.senderName;
    this.schedule(() => {
      this.typing[conversationId] = null;
      const current = this.conversations.find((c) => c.id === conversationId);
      if (current === undefined) return;
      const incoming: DemoMessage = {
        id: this.nextMessageId(),
        conversationId,
        senderId: reply.sender.id,
        senderName: reply.senderName,
        mine: false,
        kind: 'text',
        text: reply.text,
        createdAt: Date.now(),
        replyToId: turn % 2 === 0 && current.messages.some((m) => m.id === userMessageId) ? userMessageId : undefined,
        reactions: [],
      };
      current.messages.push(incoming);
      const mobileList = typeof window !== 'undefined' && window.innerWidth < 768 && !this.chatOpenMobile;
      if (this.activeConversationId !== conversationId || mobileList) current.unreadCount += 1;
    }, delay);
  }

  sendText(raw: string): void {
    const text = raw.trim();
    const conv = this.activeConversation();
    if (text.length === 0 || conv === null) return;
    const replyToId = this.replyToId ?? undefined;
    const msg: DemoMessage = {
      id: this.nextMessageId(),
      conversationId: conv.id,
      senderId: 'me',
      senderName: 'You',
      mine: true,
      kind: 'text',
      text,
      createdAt: Date.now(),
      status: 'queued',
      ...(replyToId !== undefined ? { replyToId } : {}),
      reactions: [],
    };
    conv.messages.push(msg);
    this.drafts[conv.id] = '';
    this.replyToId = null;
    this.reactionPickerId = null;
    this.chatOpenMobile = true;
    this.scheduleDelivery(conv.id, msg.id);
    this.scheduleReply(conv, text, msg.id);
  }

  sendSampleAttachment(kind: 'image' | 'file'): void {
    const conv = this.activeConversation();
    if (conv === null) return;
    let msg: DemoMessage;
    if (kind === 'image') {
      const key = DEMO_MEDIA_ORDER[this.attachmentIndex % DEMO_MEDIA_ORDER.length] as string;
      this.attachmentIndex += 1;
      msg = {
        id: this.nextMessageId(),
        conversationId: conv.id,
        senderId: 'me',
        senderName: 'You',
        mine: true,
        kind: 'image',
        mediaKey: key,
        createdAt: Date.now(),
        status: 'queued',
        reactions: [],
      };
    } else {
      msg = {
        id: this.nextMessageId(),
        conversationId: conv.id,
        senderId: 'me',
        senderName: 'You',
        mine: true,
        kind: 'file',
        fileName: DEMO_FILE_SAMPLE.name,
        fileSize: DEMO_FILE_SAMPLE.sizeLabel,
        fileContent: DEMO_FILE_SAMPLE.content,
        createdAt: Date.now(),
        status: 'queued',
        reactions: [],
      };
    }
    conv.messages.push(msg);
    this.replyToId = null;
    this.reactionPickerId = null;
    this.chatOpenMobile = true;
    this.scheduleDelivery(conv.id, msg.id);
    this.scheduleReply(conv, kind === 'image' ? 'photo' : 'file', msg.id);
  }

  showCallsExplanation(): void {
    this.openDialog(
      'Calls in Demo Mode',
      'Voice and video calls in NullWire use direct WebRTC connections with STUN/TURN. Demo Mode never requests camera or microphone access, never creates peer connections, and never contacts STUN or TURN servers. Explore the sample chats or open the real app to make a call.',
    );
  }

  showAddFriendExplanation(): void {
    this.openDialog(
      'Add Friend in Demo Mode',
      'Sharing QR cards and exchanging device keys needs real identities from the vault and encrypted local storage. Demo Mode uses fictional sample contacts only and never creates keys or touches your real vault. Open the real app to add a friend.',
    );
  }

  showCreateGroupExplanation(): void {
    this.openDialog(
      'Create Group in Demo Mode',
      'Group creation and member invitations require real signed device directories. Demo Mode stays fully local with two sample groups; no invitations are queued and no keys are created.',
    );
  }

  showDeviceLinkExplanation(): void {
    this.openDialog(
      'Link Device in Demo Mode',
      'Device linking pairs real signed devices using QR handoff and encrypted transfer. Demo Mode deliberately cannot link or create any device identity. Open the real app to link a device.',
    );
  }

  showNotificationExplanation(): void {
    this.openDialog(
      'Notifications in Demo Mode',
      'Production NullWire uses metadata-free VAPID Web Push through the relay service worker. Demo Mode never asks for notification permission and never registers a push subscription.',
    );
  }

  showBackupExplanation(): void {
    this.openDialog(
      'Backup in Demo Mode',
      'Production NullWire can write optional encrypted backup chunks to Google Drive or a local .vault file. Demo Mode keeps everything in memory for this tab only, so there is nothing to back up or restore.',
    );
  }
}
