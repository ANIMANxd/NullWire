/**
 * Svelte 5 runes reactive store for the NullWire UI (Prompt 05).
 *
 * Owns the vault RPC client, the WsClient transport, and the
 * MessagingService; components read `$state` fields and call actions.
 * All cryptography/storage happen in the vault worker — this store only
 * ever holds decrypted message text (for the visible 30-row windows),
 * public identity material, and contact/conversation metadata.
 *
 * Message lists are cursor-paginated windows (30 rows per page from the
 * encrypted DB); `loadOlder` prepends the next page. Optimistic sends
 * append a local row synchronously (render <16ms) while the service
 * persists `queued` before encrypting/transmitting.
 */

import { bytesToHex } from '../crypto/bytes';
import { payloadText } from '../ui/format';
import { MessagingService } from './messaging';
import { encodeContactCard, parseContactCard, type ContactCard } from './contactCard';
import { INVITE_TOKEN_RE, WsClient, normalizeWsUrl, type ConnectionState, type WsSocketLike } from '../transport/wsClient';
import { createVaultWorker, type VaultClient } from '../workers/vaultClient';
import type { PublicIdentityBundle } from '../workers/vaultService';
import type { ContactRecord, ConversationRecord, MessageRecord } from '../storage/db';

export type AppPhase = 'loading' | 'onboarding' | 'ready' | 'error';
export type Theme = 'dark' | 'light';

export interface UiConversation {
  id: string;
  peerDeviceIdHex: string;
  title: string;
  verified: boolean;
  safetyNumber: string | null;
  lastMessagePreview: string | null;
  unreadCount: number;
  updatedAt: number;
  lastMessageAt: number | null;
}

export interface UiMessage {
  id: string;
  conversationId: string;
  senderDeviceIdHex: string;
  mine: boolean;
  text: string;
  kind: string;
  createdAt: number;
  status: string;
}

export interface ChatStoreOptions {
  /** Pre-built vault client (tests); otherwise a real worker is spawned. */
  vault?: VaultClient;
  /** Skip `vault.init` (tests pass an already-initialised client). */
  vaultInitialized?: boolean;
  socketFactory?: (url: string) => WsSocketLike;
  listenWakeEvents?: boolean;
}

const PAGE_SIZE = 30;

function toUiMessage(record: MessageRecord, ownDeviceIdHex: string | null): UiMessage {
  return {
    id: record.id,
    conversationId: record.conversationId,
    senderDeviceIdHex: record.senderDeviceId,
    mine: ownDeviceIdHex !== null && record.senderDeviceId === ownDeviceIdHex,
    text: payloadText(record.payload),
    kind: record.kind,
    createdAt: record.createdAt,
    status: record.status,
  };
}

export class ChatStore {
  phase = $state<AppPhase>('loading');
  errorMessage = $state<string | null>(null);
  theme = $state<Theme>('dark');

  own = $state<PublicIdentityBundle | null>(null);
  displayName = $state('');
  serverUrl = $state('');

  conversations = $state<UiConversation[]>([]);
  contacts = $state<ContactRecord[]>([]);
  activeConversationId = $state<string | null>(null);
  chatOpenMobile = $state(false);
  inspectorOpen = $state(false);

  messages = $state<UiMessage[]>([]);
  hasMoreOlder = $state(false);
  loadingOlder = $state(false);

  connection = $state<ConnectionState>('idle');
  rttMs = $state<number | null>(null);

  /** Safety number (60 digits) for the active peer, when known. */
  activeSafetyDigits = $state<string | null>(null);

  private readonly options: ChatStoreOptions;
  private vault: VaultClient | null = null;
  private transport: WsClient | null = null;
  private messaging: MessagingService | null = null;
  private lastTs = 0;
  private booted = false;

  constructor(options: ChatStoreOptions = {}) {
    this.options = options;
  }

  get activeConversation(): UiConversation | null {
    return this.conversations.find((c) => c.id === this.activeConversationId) ?? null;
  }

  get isConnected(): boolean {
    return this.connection === 'connected';
  }

  private nextCreatedAt(): number {
    const t = Math.max(Date.now(), this.lastTs + 1);
    this.lastTs = t;
    return t;
  }

  async boot(): Promise<void> {
    if (this.booted) return;
    this.booted = true;
    this.phase = 'loading';
    try {
      this.vault = this.options.vault ?? createVaultWorker();
      if (!(this.options.vaultInitialized ?? false)) {
        await this.vault.init({ create: true });
      }
      let own = await this.vault.loadIdentityPublic();
      let isNewIdentity = false;
      if (own === null) {
        own = await this.vault.generateIdentity();
        isNewIdentity = true;
      }
      this.own = own;
      const savedUrl = await this.vault.getSyncWatermark('serverUrl').catch(() => null);
      this.serverUrl = savedUrl ?? '';
      const savedTheme = await this.vault.getSyncWatermark('theme').catch(() => null);
      if (savedTheme === 'light' || savedTheme === 'dark') {
        this.theme = savedTheme;
      }
      const selfContact = await this.vault.getContact(own.deviceIdHex).catch(() => null);
      this.displayName = selfContact?.displayName ?? '';

      this.transport = new WsClient({
        url: this.serverUrl,
        vault: this.vault,
        socketFactory: this.options.socketFactory,
        listenWakeEvents: this.options.listenWakeEvents ?? true,
      });
      this.wireTransport();
      this.messaging = new MessagingService(this.vault, this.transport);
      await this.messaging.init();

      await this.refreshConversations();

      if (!isNewIdentity && this.serverUrl.length > 0 && this.displayName.length > 0) {
        this.phase = 'ready';
        this.transport.connect();
      } else {
        this.phase = 'onboarding';
      }
    } catch {
      this.phase = 'error';
      this.errorMessage = 'Could not unlock the local vault. Reload to try again.';
    }
  }

  private wireTransport(): void {
    const transport = this.transport as WsClient;
    transport.onStateChange = (state) => {
      this.connection = state;
    };
    transport.onRtt = (ms) => {
      this.rttMs = ms;
    };
    transport.onErrorFrame = (code) => {
      if (code === 0x0001) {
        this.errorMessage = 'The relay did not accept this device. Check the invite token in Settings.';
      }
    };
    transport.onTransportError = (message) => {
      this.errorMessage = message;
    };
    transport.onDeliver = async (event) => {
      const senderHex = bytesToHex(event.senderDeviceId);
      const isActive = senderHex === this.activeConversationId;
      const result = await (this.messaging as MessagingService).handleDeliver({
        ...event,
        isActiveConversation: isActive,
      });
      if (result === 'delivered' && this.vault !== null) {
        const idHex = bytesToHex(event.msgId);
        if (isActive && !this.messages.some((m) => m.id === idHex)) {
          const record = await this.vault.getMessage(idHex).catch(() => null);
          if (record !== null) {
            this.messages = [...this.messages, toUiMessage(record, this.own?.deviceIdHex ?? null)];
          }
        }
        await this.refreshConversations();
      }
      return result;
    };
    transport.onMessageAck = async (ackedMsgId, status) => {
      await (this.messaging as MessagingService).handleAck(ackedMsgId, status);
      const idHex = bytesToHex(ackedMsgId);
      const nextStatus = status === 'DELIVERED' ? 'delivered' : 'failed';
      if (this.messages.some((m) => m.id === idHex)) {
        this.messages = this.messages.map((m) => (m.id === idHex ? { ...m, status: nextStatus } : m));
      }
    };
  }

  /** First-run completion: name + relay URL + invite → identity already in worker. */
  async completeOnboarding(input: { displayName: string; serverUrl: string; inviteTokenHex: string }): Promise<void> {
    const vault = this.vault as VaultClient;
    const transport = this.transport as WsClient;
    const name = input.displayName.trim();
    if (name.length === 0 || name.length > 40) {
      throw new Error('choose a display name (1–40 characters)');
    }
    const url = normalizeWsUrl(input.serverUrl);
    const invite = input.inviteTokenHex.trim();
    if (invite.length > 0 && !INVITE_TOKEN_RE.test(invite)) {
      throw new Error('admin invite token must be 64 hex characters');
    }
    const ownHex = (this.own as PublicIdentityBundle).deviceIdHex;
    await vault.putContact({ peerUserId: ownHex, displayName: name });
    this.displayName = name;
    await vault.setSyncWatermark('serverUrl', url);
    this.serverUrl = url;
    transport.setUrl(url);
    transport.setInviteToken(invite.length > 0 ? invite : null);
    this.errorMessage = null;
    this.phase = 'ready';
    transport.connect();
  }

  /** Settings: change relay URL (and optionally re-supply an invite). */
  async updateConnection(input: { serverUrl: string; inviteTokenHex?: string }): Promise<void> {
    const vault = this.vault as VaultClient;
    const transport = this.transport as WsClient;
    const url = normalizeWsUrl(input.serverUrl);
    const invite = input.inviteTokenHex?.trim() ?? '';
    if (invite.length > 0 && !INVITE_TOKEN_RE.test(invite)) {
      throw new Error('admin invite token must be 64 hex characters');
    }
    await vault.setSyncWatermark('serverUrl', url);
    this.serverUrl = url;
    transport.setUrl(url);
    if (invite.length > 0) {
      transport.setInviteToken(invite);
    }
    this.errorMessage = null;
    transport.restart();
  }

  setTheme(theme: Theme): void {
    this.theme = theme;
    void this.vault?.setSyncWatermark('theme', theme).catch(() => undefined);
  }

  /** Own shareable contact card (QR / copyable link payload). */
  ownContactCard(): string {
    if (this.own === null) return '';
    const card: ContactCard = {
      version: 1,
      userId: this.own.deviceIdHex,
      deviceIdHex: this.own.deviceIdHex,
      ed25519PublicKeyHex: this.own.ed25519PublicKeyHex,
      x25519PublicKeyHex: this.own.x25519PublicKeyHex,
      ...(this.displayName.length > 0 ? { displayName: this.displayName } : {}),
    };
    return encodeContactCard(card);
  }

  async refreshConversations(): Promise<void> {
    if (this.vault === null) return;
    const ownHex = this.own?.deviceIdHex ?? null;
    const [convRecords, contactRecords] = await Promise.all([
      this.vault.listConversations().catch(() => [] as ConversationRecord[]),
      this.vault.listContacts().catch(() => [] as ContactRecord[]),
    ]);
    const contacts = contactRecords.filter((c) => c.peerUserId !== ownHex);
    this.contacts = contacts;
    const contactById = new Map(contacts.map((c) => [c.peerUserId, c]));
    const rows: UiConversation[] = [];
    const seen = new Set<string>();
    for (const conv of convRecords) {
      if (conv.id === ownHex) continue;
      seen.add(conv.id);
      const contact = contactById.get(conv.id);
      rows.push({
        id: conv.id,
        peerDeviceIdHex: conv.id,
        title: contact?.displayName ?? conv.title ?? conv.id,
        verified: contact?.verified ?? false,
        safetyNumber: contact?.safetyNumber ?? null,
        lastMessagePreview: conv.lastMessagePreview,
        unreadCount: conv.unreadCount,
        updatedAt: conv.updatedAt,
        lastMessageAt: conv.lastMessageAt,
      });
    }
    for (const contact of contacts) {
      if (seen.has(contact.peerUserId)) continue;
      rows.push({
        id: contact.peerUserId,
        peerDeviceIdHex: contact.peerUserId,
        title: contact.displayName,
        verified: contact.verified,
        safetyNumber: contact.safetyNumber,
        lastMessagePreview: null,
        unreadCount: 0,
        updatedAt: contact.updatedAt,
        lastMessageAt: null,
      });
    }
    rows.sort((a, b) => b.updatedAt - a.updatedAt);
    this.conversations = rows;
  }

  async selectConversation(conversationId: string): Promise<void> {
    if (this.vault === null) return;
    this.activeConversationId = conversationId;
    this.chatOpenMobile = true;
    this.messages = [];
    this.hasMoreOlder = false;
    // Clear unread (persisted + local via refresh below).
    await this.vault.upsertConversation({ id: conversationId, kind: 'direct', unreadCount: 0 }).catch(() => undefined);
    const page = await this.vault.getMessagesPage(conversationId, null, PAGE_SIZE).catch(() => [] as MessageRecord[]);
    const ownHex = this.own?.deviceIdHex ?? null;
    this.messages = page.map((r) => toUiMessage(r, ownHex)).reverse();
    this.hasMoreOlder = page.length === PAGE_SIZE;
    await this.refreshConversations();
    await this.loadSafetyFor(conversationId);
  }

  async loadOlder(): Promise<void> {
    if (this.vault === null || this.activeConversationId === null || this.loadingOlder || !this.hasMoreOlder) {
      return;
    }
    const first = this.messages[0];
    if (first === undefined) return;
    this.loadingOlder = true;
    try {
      const page = await this.vault.getMessagesPage(this.activeConversationId, first.createdAt, PAGE_SIZE);
      const ownHex = this.own?.deviceIdHex ?? null;
      const older = page.map((r) => toUiMessage(r, ownHex)).reverse();
      const known = new Set(this.messages.map((m) => m.id));
      this.messages = [...older.filter((m) => !known.has(m.id)), ...this.messages];
      this.hasMoreOlder = page.length === PAGE_SIZE;
    } finally {
      this.loadingOlder = false;
    }
  }

  private async loadSafetyFor(peerDeviceIdHex: string): Promise<void> {
    this.activeSafetyDigits = null;
    if (this.vault === null) return;
    const contact = this.contacts.find((c) => c.peerUserId === peerDeviceIdHex);
    if (contact?.safetyNumber) {
      this.activeSafetyDigits = contact.safetyNumber;
      return;
    }
    const peer = await this.vault.getPeerDevice(peerDeviceIdHex).catch(() => null);
    if (peer?.ed25519PubKeyHex) {
      const safety = await this.vault.safetyNumberFor(peer.ed25519PubKeyHex).catch(() => null);
      if (safety !== null) {
        this.activeSafetyDigits = safety.digits;
      }
    }
  }

  /** Optimistic send: local row renders synchronously, then persists+sends. */
  async sendText(text: string): Promise<void> {
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null) return;
    const trimmed = text.trim();
    if (trimmed.length === 0) return;
    const msgId = new Uint8Array(16);
    globalThis.crypto.getRandomValues(msgId);
    const idHex = bytesToHex(msgId);
    const createdAt = this.nextCreatedAt();
    const optimistic: UiMessage = {
      id: idHex,
      conversationId: peerHex,
      senderDeviceIdHex: this.own?.deviceIdHex ?? '',
      mine: true,
      text: trimmed,
      kind: 'text',
      createdAt,
      status: 'queued',
    };
    this.messages = [...this.messages, optimistic];
    try {
      const result = await this.messaging.sendText({
        peerDeviceIdHex: peerHex,
        conversationId: peerHex,
        text: trimmed,
        idHex,
        createdAt,
        title: this.activeConversation?.title,
      });
      this.messages = this.messages.map((m) => (m.id === idHex ? { ...m, status: result.status } : m));
    } catch {
      this.messages = this.messages.map((m) => (m.id === idHex ? { ...m, status: 'failed' } : m));
      this.errorMessage = 'Message could not be sent. It stays queued on this device — turn the relay back on and try again.';
    }
    await this.refreshConversations();
  }

  /** Add a contact from pasted/scanned card text. Returns the new peer id. */
  async addContactFromText(text: string, displayNameOverride?: string): Promise<string> {
    const card = parseContactCard(text);
    if (card.deviceIdHex === this.own?.deviceIdHex) {
      throw new Error('that is your own contact card');
    }
    const contact = await (this.messaging as MessagingService).addContactFromCard(card, displayNameOverride);
    await this.refreshConversations();
    return contact.peerUserId;
  }

  async setActiveVerified(verified: boolean): Promise<void> {
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null) return;
    await this.messaging.setContactVerified(peerHex, verified);
    await this.refreshConversations();
  }

  backToList(): void {
    this.chatOpenMobile = false;
  }

  toggleInspector(): void {
    this.inspectorOpen = !this.inspectorOpen;
  }

  /** Test/lifecycle helper: stop the transport. */
  close(): void {
    this.transport?.close();
  }
}
