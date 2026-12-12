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

import { bytesToHex, hexToBytes } from '../crypto/bytes';
import { payloadText } from '../ui/format';
import { MessagingService, SMALL_MEDIA_MAX_BYTES, type SendMediaResult } from './messaging';
import { encodeContactCard, parseContactCard, type ContactCard } from './contactCard';
import { INVITE_TOKEN_RE, WsClient, normalizeWsUrl, type ConnectionState, type WsSocketLike } from '../transport/wsClient';
import { createVaultWorker, type VaultClient } from '../workers/vaultClient';
import { createMediaWorker, type MediaImageProcessor } from '../workers/mediaClient';
import { RtcFileTransferManager, SIGNAL_ROUTE_CALL, type PeerConnectionLike, type TransferSnapshot, type TransferState } from '../rtc/fileTransfer';
import { CallManager, type AudioOutputDevice, type CallPeerConnectionLike, type CallSnapshot } from '../rtc/callManager';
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
  // Media fields (Prompt 06), populated from encrypted DB payloads.
  mediaHash?: string | null;
  contentType?: string;
  width?: number;
  height?: number;
  placeholderHash?: string | null;
  placeholderContentType?: string | null;
  durationMs?: number;
  peaks?: number[];
  filename?: string;
  sizeBytes?: number;
  transferId?: string;
  transferState?: TransferState | string;
  /** ObjectURL for the just-picked local file, revoked once stored media loads. */
  localPreviewUrl?: string;
}

export interface ChatStoreOptions {
  /** Pre-built vault client (tests); otherwise a real worker is spawned. */
  vault?: VaultClient;
  /** Skip `vault.init` (tests pass an already-initialised client). */
  vaultInitialized?: boolean;
  socketFactory?: (url: string) => WsSocketLike;
  listenWakeEvents?: boolean;
  /** Media compression client (tests); lazily spawned on first image otherwise. */
  mediaClient?: MediaImageProcessor;
  peerConnectionFactory?: () => PeerConnectionLike;
  callPeerConnectionFactory?: (iceServers: RTCIceServer[]) => CallPeerConnectionLike;
}

export interface VoiceNoteInfo {
  blob: Blob;
  durationMs: number;
  peaks: number[];
  contentType: string;
}

const PAGE_SIZE = 30;

function payloadRecord(payload: unknown): Record<string, unknown> {
  return typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {};
}

function toUiMessage(record: MessageRecord, ownDeviceIdHex: string | null): UiMessage {
  const p = payloadRecord(record.payload);
  const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);
  const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
  const peaks = Array.isArray(p['peaks'])
    ? (p['peaks'] as unknown[]).filter((v): v is number => typeof v === 'number' && Number.isFinite(v))
    : undefined;
  return {
    id: record.id,
    conversationId: record.conversationId,
    senderDeviceIdHex: record.senderDeviceId,
    mine: ownDeviceIdHex !== null && record.senderDeviceId === ownDeviceIdHex,
    text: payloadText(record.payload),
    kind: record.kind,
    createdAt: record.createdAt,
    status: record.status,
    mediaHash: str(p['mediaHash']) ?? null,
    contentType: str(p['contentType']),
    width: num(p['width']),
    height: num(p['height']),
    placeholderHash: str(p['placeholderHash']) ?? null,
    placeholderContentType: str(p['placeholderContentType']) ?? null,
    durationMs: num(p['durationMs']),
    peaks,
    filename: str(p['filename']),
    sizeBytes: num(p['sizeBytes']),
    transferId: str(p['transferId']),
    transferState: str(p['state']),
  };
}

function transferDbStatus(state: TransferState): string {
  switch (state) {
    case 'waiting':
      return 'queued';
    case 'complete':
      return 'delivered';
    case 'failed':
    case 'cancelled':
      return 'failed';
    default:
      return 'sent';
  }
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

  /** Live large-file transfer snapshots by transferId (Prompt 06). */
  transfers = $state<Record<string, TransferSnapshot>>({});

  /** Current/last call snapshot for the CallOverlay (Prompt 07). */
  call = $state<CallSnapshot | null>(null);
  localStream = $state<MediaStream | null>(null);
  remoteStream = $state<MediaStream | null>(null);
  audioOutputs = $state<AudioOutputDevice[]>([]);

  private readonly options: ChatStoreOptions;
  private vault: VaultClient | null = null;
  private transport: WsClient | null = null;
  private messaging: MessagingService | null = null;
  private mediaClient: MediaImageProcessor | null = null;
  private fileTransfers: RtcFileTransferManager | null = null;
  private callManager: CallManager | null = null;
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
      this.fileTransfers = new RtcFileTransferManager({
        vault: this.vault,
        transport: this.transport,
        signaling: {
          encryptSignal: (peer, pt) => (this.messaging as MessagingService).encryptOuter(peer, pt),
          decryptSignal: (peer, outer) => (this.messaging as MessagingService).decryptOuter(peer, outer),
        },
        ownDeviceIdHex: own.deviceIdHex,
        peerConnectionFactory: this.options.peerConnectionFactory,
        callbacks: {
          onUpdate: (snap) => {
            void this.applyTransferSnapshot(snap);
          },
          onMediaFrame: async (peerHex, msgId, outer) => {
            const result = await (this.messaging as MessagingService).handleDeliver({
              msgId,
              senderDeviceId: hexToBytes(peerHex),
              envelope: outer,
              isActiveConversation: peerHex === this.activeConversationId,
            });
            if (result === 'delivered') {
              await this.afterIncomingPersisted(bytesToHex(msgId), peerHex);
              this.fileTransfers?.notifyPeerActive(peerHex);
            }
            return result;
          },
          onMediaAck: (peerHex, msgId, status) => {
            void (this.messaging as MessagingService).handleAck(msgId, status);
            this.applyAckLocal(bytesToHex(msgId), status === 'DELIVERED' ? 'delivered' : 'failed');
            void peerHex;
          },
        },
      });
      this.messaging.p2pMediaLane = {
        sendMedia: async (peer, msgId, outer) =>
          this.fileTransfers?.sendMedia(peer, msgId, outer) ?? false,
      };
      this.callManager = new CallManager({
        signaling: {
          encryptSignal: (peer, pt) => (this.messaging as MessagingService).encryptOuter(peer, pt),
          decryptSignal: (peer, outer) => (this.messaging as MessagingService).decryptOuter(peer, outer),
        },
        transport: this.transport,
        ownDeviceIdHex: own.deviceIdHex,
        peerConnectionFactory: this.options.callPeerConnectionFactory,
        callbacks: {
          onChange: (snap) => {
            const title = this.conversations.find((c) => c.peerDeviceIdHex === snap.peerHex)?.title;
            this.call = title !== undefined ? { ...snap, peerName: title } : snap;
          },
          onLocalStream: (stream) => {
            this.localStream = stream as unknown as MediaStream | null;
          },
          onRemoteStream: (stream) => {
            this.remoteStream = stream as unknown as MediaStream | null;
          },
        },
      });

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
      if (state === 'connected') {
        // Both-peers-online heuristic: retry any waiting large-file offers.
        this.fileTransfers?.notifyTransportConnected();
      }
    };
    transport.onRtt = (ms) => {
      this.rttMs = ms;
    };
    transport.onRtcSignal = async (event) => {
      // Route by the app-layer byte after the 16B sender hint so exactly
      // one manager ratchet-decrypts each signaling payload.
      if (event.payload.length > 16 && (event.payload[16] ?? 0) === SIGNAL_ROUTE_CALL) {
        await this.callManager?.handleSignal(event.payload);
      } else {
        await this.fileTransfers?.handleSignal(event.payload);
      }
    };
    transport.onErrorFrame = (code, _reason, msgIdHex) => {
      if (code === 0x0001) {
        this.errorMessage = 'The relay did not accept this device. Check the invite token in Settings.';
      }
      if (msgIdHex !== undefined) {
        this.fileTransfers?.handleSignalError(msgIdHex, code);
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
      if (result === 'delivered') {
        await this.afterIncomingPersisted(bytesToHex(event.msgId), senderHex);
        // Inbound activity proves the peer is online right now: retry offers.
        this.fileTransfers?.notifyPeerActive(senderHex);
      }
      return result;
    };
    transport.onMessageAck = async (ackedMsgId, status) => {
      await (this.messaging as MessagingService).handleAck(ackedMsgId, status);
      this.applyAckLocal(bytesToHex(ackedMsgId), status === 'DELIVERED' ? 'delivered' : 'failed');
    };
  }

  private applyAckLocal(idHex: string, nextStatus: string): void {
    if (this.messages.some((m) => m.id === idHex)) {
      this.messages = this.messages.map((m) => (m.id === idHex ? { ...m, status: nextStatus } : m));
    }
  }

  private async afterIncomingPersisted(idHex: string, senderHex: string): Promise<void> {
    if (this.vault === null) return;
    if (senderHex === this.activeConversationId && !this.messages.some((m) => m.id === idHex)) {
      const record = await this.vault.getMessage(idHex).catch(() => null);
      if (record !== null) {
        this.messages = [...this.messages, toUiMessage(record, this.own?.deviceIdHex ?? null)];
      }
    }
    await this.refreshConversations();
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

  private ensureMediaClient(): MediaImageProcessor {
    if (this.mediaClient === null) {
      this.mediaClient = this.options.mediaClient ?? createMediaWorker();
    }
    return this.mediaClient;
  }

  /** Load decrypted media bytes from the vault worker (OPFS-backed store). */
  async loadMediaBytes(hashHex: string): Promise<Uint8Array> {
    if (this.vault === null) throw new Error('vault not ready');
    return this.vault.mediaGet(hashHex);
  }

  private appendOptimistic(partial: Partial<UiMessage> & { kind: string }): string {
    const peerHex = this.activeConversationId as string;
    const msgId = new Uint8Array(16);
    globalThis.crypto.getRandomValues(msgId);
    const idHex = bytesToHex(msgId);
    const optimistic: UiMessage = {
      id: idHex,
      conversationId: peerHex,
      senderDeviceIdHex: this.own?.deviceIdHex ?? '',
      mine: true,
      text: '',
      createdAt: this.nextCreatedAt(),
      status: 'queued',
      mediaHash: null,
      ...partial,
    };
    this.messages = [...this.messages, optimistic];
    return idHex;
  }

  private updateLocalMessage(idHex: string, patch: Partial<UiMessage>): void {
    this.messages = this.messages.map((m) => (m.id === idHex ? { ...m, ...patch } : m));
  }

  private mediaSendFailed(idHex: string, message: string): void {
    this.updateLocalMessage(idHex, { status: 'failed' });
    this.errorMessage = message;
  }

  /** Compress a picked image in the media worker, then send on the small lane (or large lane if still >1.8 MB). */
  async sendImage(file: File): Promise<void> {
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null || this.vault === null) return;
    const localPreviewUrl = URL.createObjectURL(file);
    const idHex = this.appendOptimistic({
      kind: 'image',
      filename: file.name,
      localPreviewUrl,
      contentType: file.type || undefined,
    });
    const createdAt = this.messages.find((m) => m.id === idHex)?.createdAt ?? this.nextCreatedAt();
    const title = this.activeConversation?.title;
    try {
      const raw = new Uint8Array(await file.arrayBuffer());
      const processed = await this.ensureMediaClient().processImage(raw, file.type || 'application/octet-stream');
      if (processed.data.length > SMALL_MEDIA_MAX_BYTES) {
        // Still too large after compression: never relay it — P2P file lane.
        const baseName = file.name.replace(/\.[^.]+$/, '') || 'photo';
        const filename = `${baseName}${processed.contentType === 'image/webp' ? '.webp' : '.jpg'}`;
        this.updateLocalMessage(idHex, {
          kind: 'file',
          filename,
          contentType: processed.contentType,
          sizeBytes: processed.data.length,
          transferId: idHex,
          transferState: 'waiting',
          localPreviewUrl: undefined,
        });
        URL.revokeObjectURL(localPreviewUrl);
        await this.sendLargeFileInternal({
          peerHex, data: processed.data, filename, contentType: processed.contentType,
          idHex, createdAt, title,
        });
        return;
      }
      const result: SendMediaResult = await this.messaging.sendMedia({
        peerDeviceIdHex: peerHex,
        conversationId: peerHex,
        data: processed.data,
        thumbnail: processed.placeholder,
        idHex,
        createdAt,
        title,
        meta: {
          kind: 'image',
          filename: file.name,
          contentType: processed.contentType,
          width: processed.width,
          height: processed.height,
          durationMs: 0,
          peaks: [],
        },
      });
      this.updateLocalMessage(idHex, {
        status: result.status,
        mediaHash: result.mediaHash,
        placeholderHash: result.placeholderHash,
        placeholderContentType: result.placeholderHash !== null ? 'image/jpeg' : null,
        contentType: processed.contentType,
        width: processed.width,
        height: processed.height,
        sizeBytes: processed.data.length,
        localPreviewUrl: undefined,
      });
      URL.revokeObjectURL(localPreviewUrl);
    } catch {
      URL.revokeObjectURL(localPreviewUrl);
      this.mediaSendFailed(idHex, 'Photo could not be sent. It stays on this device — check the relay connection and try again.');
    }
    await this.refreshConversations();
  }

  /** Send a recorded voice note on the small lane. */
  async sendVoice(info: VoiceNoteInfo): Promise<void> {
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null) return;
    const idHex = this.appendOptimistic({
      kind: 'voice',
      durationMs: info.durationMs,
      peaks: info.peaks,
      contentType: info.contentType,
    });
    const createdAt = this.messages.find((m) => m.id === idHex)?.createdAt ?? this.nextCreatedAt();
    try {
      const data = new Uint8Array(await info.blob.arrayBuffer());
      const result = await this.messaging.sendMedia({
        peerDeviceIdHex: peerHex,
        conversationId: peerHex,
        data,
        idHex,
        createdAt,
        title: this.activeConversation?.title,
        meta: {
          kind: 'voice',
          filename: 'voice-note',
          contentType: info.contentType,
          width: 0,
          height: 0,
          durationMs: info.durationMs,
          peaks: info.peaks,
        },
      });
      this.updateLocalMessage(idHex, {
        status: result.status,
        mediaHash: result.mediaHash,
        sizeBytes: data.length,
      });
    } catch {
      this.mediaSendFailed(idHex, 'Voice note could not be sent. It stays on this device — check the relay connection and try again.');
    }
    await this.refreshConversations();
  }

  /** Send a picked file: small lane ≤1.8 MB, P2P lane above that. */
  async sendFile(file: File): Promise<void> {
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null || this.vault === null) return;
    if (file.type.startsWith('image/')) {
      await this.sendImage(file);
      return;
    }
    const idHex = this.appendOptimistic({
      kind: 'file',
      filename: file.name,
      contentType: file.type || 'application/octet-stream',
      sizeBytes: file.size,
      transferId: undefined,
    });
    const createdAt = this.messages.find((m) => m.id === idHex)?.createdAt ?? this.nextCreatedAt();
    const title = this.activeConversation?.title;
    try {
      const data = new Uint8Array(await file.arrayBuffer());
      if (data.length > SMALL_MEDIA_MAX_BYTES) {
        this.updateLocalMessage(idHex, { transferId: idHex, transferState: 'waiting' });
        await this.sendLargeFileInternal({
          peerHex, data, filename: file.name, contentType: file.type || 'application/octet-stream',
          idHex, createdAt, title,
        });
        return;
      }
      const result = await this.messaging.sendMedia({
        peerDeviceIdHex: peerHex,
        conversationId: peerHex,
        data,
        idHex,
        createdAt,
        title,
        meta: {
          kind: 'file',
          filename: file.name,
          contentType: file.type || 'application/octet-stream',
          width: 0,
          height: 0,
          durationMs: 0,
          peaks: [],
        },
      });
      this.updateLocalMessage(idHex, { status: result.status, mediaHash: result.mediaHash });
    } catch {
      this.mediaSendFailed(idHex, 'File could not be sent. It stays on this device — check the relay connection and try again.');
    }
    await this.refreshConversations();
  }

  private async sendLargeFileInternal(input: {
    peerHex: string;
    data: Uint8Array;
    filename: string;
    contentType: string;
    idHex: string;
    createdAt: number;
    title?: string;
  }): Promise<void> {
    const vault = this.vault as VaultClient;
    const stored = await vault.mediaPut(input.data);
    await vault.putMessage({
      id: input.idHex,
      conversationId: input.peerHex,
      senderDeviceIdHex: this.own?.deviceIdHex ?? '',
      createdAt: input.createdAt,
      status: 'queued',
      kind: 'file',
      payload: {
        mediaHash: stored.hashHex,
        filename: input.filename,
        contentType: input.contentType,
        sizeBytes: input.data.length,
        transferId: input.idHex,
        state: 'waiting',
      },
    });
    try {
      await vault.upsertConversation({
        id: input.peerHex,
        kind: 'direct',
        ...(input.title !== undefined ? { title: input.title } : {}),
        lastMessagePreview: input.filename,
        unreadCount: 0,
        updatedAt: input.createdAt,
        lastMessageAt: input.createdAt,
      });
    } catch {
      // preview bookkeeping only
    }
    const snap = await (this.fileTransfers as RtcFileTransferManager).startOutgoing({
      peerHex: input.peerHex,
      transferId: input.idHex,
      messageId: input.idHex,
      filename: input.filename,
      contentType: input.contentType,
      data: input.data,
    });
    this.transfers = { ...this.transfers, [snap.transferId]: snap };
    this.updateLocalMessage(input.idHex, {
      mediaHash: stored.hashHex,
      transferId: input.idHex,
      transferState: snap.state,
      status: transferDbStatus(snap.state),
    });
    await this.refreshConversations();
  }

  // --- calls (Prompt 07) ----------------------------------------------------

  async startVoiceCall(): Promise<void> {
    await this.startCallWith(false);
  }

  async startVideoCall(): Promise<void> {
    await this.startCallWith(true);
  }

  private async startCallWith(video: boolean): Promise<void> {
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.callManager === null) return;
    try {
      await this.callManager.startCall(peerHex, {
        video,
        peerName: this.activeConversation?.title ?? peerHex,
      });
    } catch {
      this.errorMessage = 'Could not start the call. Check camera/microphone permissions and the relay connection.';
    }
  }

  async acceptCall(video: boolean): Promise<void> {
    try {
      await this.callManager?.acceptCall(video);
    } catch {
      this.errorMessage = 'Could not join the call. Check camera/microphone permissions.';
    }
  }

  declineCall(): void {
    this.callManager?.declineCall();
  }

  endActiveCall(): void {
    this.callManager?.endCall('hangup');
  }

  dismissCall(): void {
    this.call = null;
  }

  toggleCallMute(): void {
    this.callManager?.toggleMute();
  }

  toggleCallCamera(): void {
    void this.callManager?.toggleCamera().catch(() => {
      this.errorMessage = 'Could not toggle the camera.';
    });
  }

  flipCallCamera(): void {
    void this.callManager?.switchCamera().catch(() => {
      this.errorMessage = 'Could not switch camera.';
    });
  }

  async refreshAudioOutputs(): Promise<void> {
    this.audioOutputs = (await this.callManager?.listAudioOutputs()) ?? [];
  }

  setCallAudioOutput(deviceId: string): void {
    this.callManager?.setAudioOutput(deviceId);
  }

  async cancelTransfer(transferId: string): Promise<void> {
    await this.fileTransfers?.cancel(transferId);
  }

  async retryTransfer(transferId: string): Promise<void> {
    const manager = this.fileTransfers;
    if (manager === null || this.vault === null) return;
    const snap = manager.getSnapshot(transferId);
    if (snap !== null && snap.direction === 'in') {
      this.errorMessage = 'Waiting for the sender to resend this file.';
      return;
    }
    if (snap !== null && snap.state !== 'complete') {
      // Manager keeps sender bytes in memory for the common retry path.
      const before = manager.getSnapshot(transferId);
      await manager.retry(transferId);
      const after = manager.getSnapshot(transferId);
      if (before?.state === after?.state && after?.state === 'waiting') {
        // No in-memory data (e.g. after restart): reload from media store.
        const record = await this.vault.getMessage(transferId).catch(() => null);
        const payload = payloadRecord(record?.payload);
        const hash = typeof payload['mediaHash'] === 'string' ? payload['mediaHash'] : null;
        if (hash !== null) {
          const data = await this.vault.mediaGet(hash);
          await manager.startOutgoing({
            peerHex: snap.peerHex,
            transferId,
            messageId: snap.messageId,
            filename: snap.filename,
            contentType: snap.contentType,
            data,
          });
        }
      }
      return;
    }
    // No live manager entry (post-restart): rebuild from the DB record.
    const record = await this.vault.getMessage(transferId).catch(() => null);
    if (record === null) return;
    const payload = payloadRecord(record.payload);
    const hash = typeof payload['mediaHash'] === 'string' ? payload['mediaHash'] : null;
    if (hash === null) {
      this.errorMessage = 'This file is no longer available on this device.';
      return;
    }
    const data = await this.vault.mediaGet(hash);
    await manager.startOutgoing({
      peerHex: record.conversationId,
      transferId,
      messageId: record.id,
      filename: typeof payload['filename'] === 'string' ? payload['filename'] : 'file',
      contentType: typeof payload['contentType'] === 'string' ? payload['contentType'] : 'application/octet-stream',
      data,
    });
  }

  private transferChains = new Map<string, Promise<void>>();

  /** Serialize snapshot application per transfer so progress bursts cannot
   * write stale DB state after a later state (e.g. complete) lands. */
  private applyTransferSnapshot(snap: TransferSnapshot): Promise<void> {
    const prev = this.transferChains.get(snap.transferId) ?? Promise.resolve();
    const run = prev.then(() => this.applyTransferSnapshotInternal(snap));
    const tail = run.catch(() => undefined);
    this.transferChains.set(snap.transferId, tail);
    void tail.then(() => {
      if (this.transferChains.get(snap.transferId) === tail) {
        this.transferChains.delete(snap.transferId);
      }
    });
    return run;
  }

  private async applyTransferSnapshotInternal(snap: TransferSnapshot): Promise<void> {
    const prev = this.transfers[snap.transferId];
    this.transfers = { ...this.transfers, [snap.transferId]: snap };
    // Reflect progress/state on the visible message row, if loaded.
    if (this.messages.some((m) => m.transferId === snap.transferId || m.id === snap.messageId)) {
      this.messages = this.messages.map((m) =>
        m.transferId === snap.transferId || m.id === snap.messageId
          ? {
              ...m,
              transferState: snap.state,
              filename: snap.filename,
              contentType: snap.contentType,
              sizeBytes: snap.totalSize,
              mediaHash: snap.mediaHash ?? m.mediaHash,
              status: snap.state === 'complete' ? 'delivered' : transferDbStatus(snap.state),
            }
          : m,
      );
    }
    if (this.vault === null) return;
    const vault = this.vault;
    const record = await vault.getMessage(snap.messageId).catch(() => null);
    if (record === null && snap.direction === 'in') {
      const payload = {
        mediaHash: snap.mediaHash,
        filename: snap.filename,
        contentType: snap.contentType,
        sizeBytes: snap.totalSize,
        transferId: snap.transferId,
        state: snap.state,
      };
      await vault.putMessage({
        id: snap.messageId,
        conversationId: snap.peerHex,
        senderDeviceIdHex: snap.peerHex,
        createdAt: this.nextCreatedAt(),
        status: transferDbStatus(snap.state),
        kind: 'file',
        payload,
      }).catch(() => undefined);
      const isActive = snap.peerHex === this.activeConversationId;
      await vault.upsertConversation({
        id: snap.peerHex,
        kind: 'direct',
        lastMessagePreview: snap.filename,
        unreadCount: isActive ? 0 : undefined,
        updatedAt: Date.now(),
        lastMessageAt: Date.now(),
      }).catch(() => undefined);
      if (isActive && !this.messages.some((m) => m.id === snap.messageId)) {
        const created = await vault.getMessage(snap.messageId).catch(() => null);
        if (created !== null) {
          this.messages = [...this.messages, toUiMessage(created, this.own?.deviceIdHex ?? null)];
        }
      }
      await this.refreshConversations();
      return;
    }
    if (record !== null && (prev?.state !== snap.state || snap.state === 'complete')) {
      const payload = {
        ...payloadRecord(record.payload),
        state: snap.state,
        mediaHash: snap.mediaHash ?? payloadRecord(record.payload)['mediaHash'] ?? null,
      };
      await vault.putMessage({
        id: record.id,
        conversationId: record.conversationId,
        senderDeviceIdHex: record.senderDeviceId,
        createdAt: record.createdAt,
        status: transferDbStatus(snap.state),
        kind: record.kind,
        payload,
      }).catch(() => undefined);
    }
    if (snap.state === 'complete') {
      await this.afterIncomingPersisted(snap.messageId, snap.peerHex);
    }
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

  /** Test/lifecycle helper: stop transport, transfers, and media worker. */
  close(): void {
    this.callManager?.close();
    this.fileTransfers?.close();
    this.transport?.close();
    const media = this.mediaClient as MediaImageProcessor & { close?: () => void };
    media?.close?.();
  }
}
