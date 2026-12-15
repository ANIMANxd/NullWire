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
import { callEventLabel, payloadText } from '../ui/format';
import { BackupSyncEngine } from '../backup/syncEngine';
import { GoogleDriveAdapter, GOOGLE_DRIVE_CLIENT_ID } from '../backup/googleDriveAdapter';
import { LocalVaultAdapter } from '../backup/localVaultAdapter';
import { OffAdapter } from '../backup/offAdapter';
import { KEYCHECK_PATH, type BackupAdapter, type BackupMode } from '../backup/types';
import { MessagingService, SMALL_MEDIA_MAX_BYTES, type SendMediaResult } from './messaging';
import { encodeContactCard, parseContactCard, type ContactCard } from './contactCard';
import { INVITE_TOKEN_RE, WsClient, normalizeWsUrl, type ConnectionState, type WsSocketLike } from '../transport/wsClient';
import {
  VAPID_PUBLIC_KEY,
  currentPushSubscriptionPayload,
  disablePushNotifications,
  enablePushNotifications,
  fetchPushConfig,
  getPushUiState,
  showTestNotification,
  type PushUiState,
} from '../transport/pushSubscription';
import { createVaultWorker, type VaultClient } from '../workers/vaultClient';
import { createMediaWorker, type MediaImageProcessor } from '../workers/mediaClient';
import { RtcFileTransferManager, SIGNAL_ROUTE_CALL, type PeerConnectionLike, type TransferSnapshot, type TransferState } from '../rtc/fileTransfer';
import { CallManager, describeCallFailure, type AudioOutputDevice, type CallPeerConnectionLike, type CallSnapshot } from '../rtc/callManager';
import type {
  DeviceDirectoryView,
  OwnDeviceInfo,
  PublicIdentityBundle,
  SignedGroupMetadata,
} from '../workers/vaultService';
import type { ContactRecord, ConversationRecord, MessageRecord } from '../storage/db';

export type AppPhase = 'loading' | 'onboarding' | 'ready' | 'error';
export type Theme = 'dark' | 'light';
export type { PushUiState };

export interface UiConversation {
  id: string;
  /** Direct: primary peer device id. Group: the group id. */
  peerDeviceIdHex: string;
  kind: 'direct' | 'group';
  /** Direct: resolved peer UserID (legacy single-device users: == primary device). Group: null. */
  userIdHex: string | null;
  title: string;
  verified: boolean;
  safetyNumber: string | null;
  lastMessagePreview: string | null;
  unreadCount: number;
  updatedAt: number;
  lastMessageAt: number | null;
  memberCount?: number;
  deviceCount?: number;
}

export interface GroupableUser {
  userIdHex: string;
  displayName: string;
  primaryDeviceHex: string;
  deviceCount: number;
}

export interface UiMessage {
  id: string;
  conversationId: string;
  senderDeviceIdHex: string;
  senderUserIdHex?: string;
  groupIdHex?: string;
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
  /** Quoted message id (inside the encrypted payload), when this is a reply. */
  replyToId?: string;
  // Call-event fields (Bug 4), populated for kind 'call' pills.
  callMediaType?: 'voice' | 'video';
  callDirection?: 'outgoing' | 'incoming';
  callOutcome?: 'completed' | 'missed' | 'declined' | 'failed';
  callDurationSec?: number;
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

export interface UiCallLog {
  id: string;
  conversationId: string;
  peerUserId: string;
  title: string;
  mediaType: 'voice' | 'video';
  direction: 'outgoing' | 'incoming';
  outcome: 'completed' | 'missed' | 'declined' | 'failed';
  durationSec: number;
  createdAt: number;
}

/** Map a finished CallManager snapshot to a persisted call outcome (Bug 4). */
export function mapCallOutcome(snap: {
  direction: 'out' | 'in';
  endReason: string | null;
  startedAt: number | null;
}): 'completed' | 'missed' | 'declined' | 'failed' {
  const reason = snap.endReason ?? '';
  if (reason === 'declined') return 'declined';
  if (reason === 'missed') return 'missed';
  if (reason === 'timeout') return snap.direction === 'in' ? 'missed' : 'failed';
  if (reason === 'failed' || reason === 'busy' || reason === 'error') return 'failed';
  // hangup / remote / unknown: completed only if the call ever connected.
  return snap.startedAt !== null ? 'completed' : 'failed';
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

interface OwnMessageContext {
  ownDeviceIdHex: string | null;
  ownUserIdHex: string | null;
  ownDeviceIds: ReadonlySet<string>;
}

function toUiMessage(record: MessageRecord, own: OwnMessageContext): UiMessage {
  const p = payloadRecord(record.payload);
  const str = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);
  const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
  const peaks = Array.isArray(p['peaks'])
    ? (p['peaks'] as unknown[]).filter((v): v is number => typeof v === 'number' && Number.isFinite(v))
    : undefined;
  const senderUserIdHex = str(p['senderUserIdHex']);
  const mine =
    (own.ownUserIdHex !== null && senderUserIdHex !== undefined && senderUserIdHex.toLowerCase() === own.ownUserIdHex.toLowerCase()) ||
    own.ownDeviceIds.has(record.senderDeviceId.toLowerCase()) ||
    (own.ownDeviceIdHex !== null && record.senderDeviceId === own.ownDeviceIdHex);
  return {
    id: record.id,
    conversationId: record.conversationId,
    senderDeviceIdHex: record.senderDeviceId,
    ...(senderUserIdHex !== undefined ? { senderUserIdHex } : {}),
    ...(str(p['groupIdHex']) !== undefined ? { groupIdHex: str(p['groupIdHex']) } : {}),
    mine,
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
    replyToId: str(p['replyToId']),
    callMediaType: str(p['callMediaType']) === 'video' ? 'video' : str(p['callMediaType']) === 'voice' ? 'voice' : undefined,
    callDirection: str(p['callDirection']) === 'incoming' ? 'incoming' : str(p['callDirection']) === 'outgoing' ? 'outgoing' : undefined,
    callOutcome:
      str(p['callOutcome']) === 'completed' || str(p['callOutcome']) === 'missed' || str(p['callOutcome']) === 'declined' || str(p['callOutcome']) === 'failed'
        ? (str(p['callOutcome']) as 'completed' | 'missed' | 'declined' | 'failed')
        : undefined,
    callDurationSec: num(p['callDurationSec']),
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

/** Map a vault-boot failure message to a safe diagnostic code (Bug 1).
 *  Codes only — never key material, ids, or storage contents. */
export function vaultErrorCodeFor(message: string): string {
  if (/already open in another tab/i.test(message)) return 'ERR_LOCK_BUSY';
  if (/backend busy|access handle|NoModificationAllowed|OPFS/i.test(message)) return 'ERR_OPFS_HANDLE';
  if (/migration/i.test(message)) return 'ERR_MIGRATION';
  if (/unable to unlock|passwordless unlock failed|master key/i.test(message)) return 'ERR_KEY_MISMATCH';
  return 'ERR_VAULT_OPEN';
}

export class ChatStore {
  phase = $state<AppPhase>('loading');
  errorMessage = $state<string | null>(null);
  /** Diagnostic code for the unlock error card (Bug 1), e.g. ERR_LOCK_BUSY. */
  vaultErrorCode = $state<string | null>(null);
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

  /** Web Push wake state for the Settings toggle (Prompt 08). */
  pushState = $state<PushUiState>('off');
  pushBusy = $state(false);
  pushMessage = $state<string | null>(null);

  /** Backup state (Prompt 10). */
  backupMode = $state<BackupMode>('off');
  backupWifiOnly = $state(true);
  backupIncludeMedia = $state(false);
  backupBusy = $state(false);
  backupNotice = $state<string | null>(null);
  backupError = $state<string | null>(null);
  backupHasKey = $state(false);
  backupKeyMode = $state<'entropy' | 'argon2id' | null>(null);
  backupUnlocked = $state(false);
  backupPendingBytes = $state<number | null>(null);
  backupPendingMessages = $state(0);
  driveConnected = $state(false);
  readonly driveConfigured: boolean = GOOGLE_DRIVE_CLIENT_ID.length > 0;
  recoveryPhrase = $state<string | null>(null);
  storageEstimate = $state<{ usage: number; quota: number } | null>(null);
  private localVaultAdapter: LocalVaultAdapter | null = null;
  private driveAdapter: GoogleDriveAdapter | null = null;

  /** Multi-device / group state (Prompt 09). */
  ownUserIdHex = $state<string | null>(null);
  ownDevices = $state<OwnDeviceInfo[]>([]);
  deviceDirectory = $state<DeviceDirectoryView | null>(null);
  groups = $state<SignedGroupMetadata[]>([]);
  private announcedThisSession = false;
  private readonly checkedGroups = new Set<string>();
  private readonly inviteWarning = 'Some invitations could not be queued. Open group details to resend them.';

  /** Safety number (60 digits) for the active peer, when known. */
  activeSafetyDigits = $state<string | null>(null);

  /** Live large-file transfer snapshots by transferId (Prompt 06). */
  transfers = $state<Record<string, TransferSnapshot>>({});

  /** Photo open in the top-level lightbox (Bug 3), or null. */
  lightboxMessage = $state<UiMessage | null>(null);

  /** Encrypted call history for the Calls tab (Bug 4), newest first. */
  callLogs = $state<UiCallLog[]>([]);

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
  private recordedCallIds = new Set<string>();

  constructor(options: ChatStoreOptions = {}) {
    this.options = options;
  }

  get activeConversation(): UiConversation | null {
    return this.conversations.find((c) => c.id === this.activeConversationId) ?? null;
  }

  get activeGroup(): SignedGroupMetadata | null {
    if (this.activeConversationId === null) return null;
    const id = this.activeConversationId.toLowerCase();
    return this.groups.find((g) => g.groupIdHex.toLowerCase() === id) ?? null;
  }

  /** Users that can be invited to a group (contacts resolved to UserIDs). */
  get groupableUsers(): GroupableUser[] {
    const users = new Map<string, GroupableUser>();
    const dir = this.deviceDirectory;
    const userForDevice = (deviceHex: string): string =>
      dir?.users.find((u) => u.devices.some((d) => d.deviceIdHex.toLowerCase() === deviceHex.toLowerCase()))?.userIdHex.toLowerCase() ??
      deviceHex.toLowerCase();
    for (const contact of this.contacts) {
      const userIdHex = userForDevice(contact.peerUserId);
      if (this.ownUserIdHex !== null && userIdHex === this.ownUserIdHex.toLowerCase()) continue;
      const entry = dir?.users.find((u) => u.userIdHex.toLowerCase() === userIdHex);
      const existing = users.get(userIdHex);
      if (existing === undefined) {
        users.set(userIdHex, {
          userIdHex,
          displayName: contact.displayName,
          primaryDeviceHex: contact.peerUserId,
          deviceCount: entry?.devices.filter((d) => !d.revoked).length ?? 1,
        });
      }
    }
    return [...users.values()].sort((a, b) => a.displayName.localeCompare(b.displayName));
  }

  private messageOwnContext(): OwnMessageContext {
    return {
      ownDeviceIdHex: this.own?.deviceIdHex ?? null,
      ownUserIdHex: this.ownUserIdHex,
      ownDeviceIds: new Set(this.ownDevices.map((d) => d.deviceIdHex.toLowerCase())),
    };
  }

  displayNameForUser(userIdHex: string): string {
    const lower = userIdHex.toLowerCase();
    const dir = this.deviceDirectory;
    const contact = this.contacts.find((c) => {
      const resolved =
        dir?.users.find((u) => u.devices.some((d) => d.deviceIdHex.toLowerCase() === c.peerUserId.toLowerCase()))?.userIdHex.toLowerCase() ??
        c.peerUserId.toLowerCase();
      return resolved === lower;
    });
    if (contact !== undefined) return contact.displayName;
    for (const group of this.groups) {
      const member = group.members.find((m) => m.userIdHex.toLowerCase() === lower);
      if (member !== undefined) return member.displayName;
    }
    return `dev_${lower.slice(0, 4)}…${lower.slice(-4)}`;
  }

  /** Device count for a user from the directory (fallback 1 for legacy). */
  deviceCountForUser(userIdHex: string): number {
    const entry = this.deviceDirectory?.users.find((u) => u.userIdHex.toLowerCase() === userIdHex.toLowerCase());
    if (entry === undefined) return 1;
    return Math.max(1, entry.devices.filter((d) => !d.revoked).length);
  }

  get isConnecting(): boolean {
    return this.connection === 'connecting' || this.connection === 'authenticating';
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
      // Prompt 09: lazily establish the UserIdentity (self-certifies this
      // device; linked secondaries already carry one from install).
      try {
        const user = await this.vault.ensureUserIdentity();
        this.ownUserIdHex = user.userIdHex;
      } catch {
        this.ownUserIdHex = null;
      }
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
        // Re-register the current push subscription on every AUTH_OK
        // (RAM-only server-side; never prompts for permission). The key
        // comes from the relay's /api/push-config (Bug 5) whenever
        // permission is already granted.
        getPushSubscription: () => this.pushPayloadForRelay(),
      });
      this.wireTransport();
      this.messaging = new MessagingService(this.vault, this.transport);
      await this.messaging.init();
      this.messaging.onIncompleteInvites = () => { this.errorMessage = this.inviteWarning; };
      this.messaging.activeConversationChecker = (id) => id === this.activeConversationId;
      this.messaging.onPersisted = ({ messageIdHex, conversationIdHex }) => {
        if (conversationIdHex === this.activeConversationId &&
          !this.messages.some((m) => m.id === messageIdHex)) {
          void this.appendPersistedMessage(messageIdHex);
        }
      };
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
            const title = this.titleForPeerDevice(snap.peerHex);
            this.call = title !== undefined ? { ...snap, peerName: title } : snap;
            this.handleCallSnapshot(snap);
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
      await this.refreshCallLogs();
      await this.refreshDeviceState();
      await this.completeDriveAuthIfPending().catch(() => undefined);
      void this.loadBackupSettings();
      // Fire-and-forget: push detection must never delay first paint
      // (in dev there is no SW and detection simply times out to null).
      void this.refreshPushState();

      if (!isNewIdentity && this.serverUrl.length > 0 && this.displayName.length > 0) {
        this.phase = 'ready';
        this.transport.connect();
      } else {
        this.phase = 'onboarding';
      }
    } catch (e) {
      this.phase = 'error';
      const message = e instanceof Error ? e.message : 'vault: unable to unlock';
      this.vaultErrorCode = vaultErrorCodeFor(message);
      this.errorMessage =
        this.vaultErrorCode === 'ERR_LOCK_BUSY'
          ? 'NullWire is already open in another tab or window on this device. Close the other one, then tap Retry Unlock.'
          : 'Could not unlock the local vault. Tap Retry Unlock — your chats are still stored encrypted on this device.';
    }
  }

  /**
   * Retry boot with a FRESH vault worker (Bug 1): the failed worker may
   * hold poisoned SAHPool state/handles, so it is shut down (releasing
   * the lock + DB) and replaced rather than re-asked.
   */
  async retryBoot(): Promise<void> {
    const old = this.vault;
    this.vault = null;
    this.booted = false;
    this.errorMessage = null;
    this.vaultErrorCode = null;
    this.phase = 'loading';
    if (old !== null && typeof old.shutdown === 'function') {
      await old.shutdown().catch(() => undefined);
    }
    await this.boot();
  }

  /**
   * Reset the local vault (Bug 1 escape hatch, behind UI confirmation):
   * wipes wrapped keys + all local databases/media via the worker (or a
   * fresh worker when the current one never opened), then boots fresh.
   * WARNING for callers: this erases local chats on this device.
   */
  async resetLocalVault(): Promise<void> {
    const old = this.vault;
    this.booted = false;
    this.errorMessage = null;
    this.vaultErrorCode = null;
    this.phase = 'loading';
    if (old !== null && typeof old.resetVault === 'function') {
      await old.resetVault().catch(() => undefined);
      await old.shutdown().catch(() => undefined);
    }
    this.vault = null;
    this.own = null;
    this.displayName = '';
    this.conversations = [];
    this.contacts = [];
    this.messages = [];
    this.activeConversationId = null;
    this.ownUserIdHex = null;
    this.checkedGroups.clear();
    this.ownDevices = [];
    this.deviceDirectory = null;
    this.groups = [];
    this.callLogs = [];
    this.call = null;
    this.lightboxMessage = null;
    this.recordedCallIds.clear();
    await this.boot();
  }

  private wireTransport(): void {
    const transport = this.transport as WsClient;
    transport.onStateChange = (state) => {
      this.connection = state === 'connected' ? 'authenticating' : state;
      this.rttMs = null;
      if (state === 'closed' || state === 'idle') this.announcedThisSession = false;
    };
    transport.onChatReady = (ready) => {
      this.connection = ready ? 'connected' : 'authenticating';
      if (ready) {
        this.repairOpenedGroup();
        // Both-peers-online heuristic: retry any waiting large-file offers.
        this.fileTransfers?.notifyTransportConnected();
        // Prompt 09: propagate own device directory (certs/revocations)
        // to contacts once per session — this is how a newly linked
        // device becomes known to friends without a card re-share.
        if (!this.announcedThisSession) {
          this.announcedThisSession = true;
          void this.announceOwnDevices();
        }
      }
      if (!ready) this.rttMs = null;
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
        // Correlate relay UNKNOWN_DEVICE errors with an in-flight call
        // offer so it fails fast as "Peer offline" (and multi-device
        // retry can ring the peer's next device) instead of timing out.
        this.callManager?.handleSignalError(msgIdHex);
        this.fileTransfers?.handleSignalError(msgIdHex, code);
      }
    };
    transport.onTransportError = (message) => {
      this.errorMessage = message;
    };
    transport.onDeliver = async (event) => {
      const senderHex = bytesToHex(event.senderDeviceId);
      // Unread/active resolution happens inside messaging via the
      // activeConversationChecker (group/self-sync aware).
      const result = await (this.messaging as MessagingService).handleDeliver({
        ...event,
        isActiveConversation: false,
      });
      if (result === 'delivered') {
        await this.afterIncomingPersisted(bytesToHex(event.msgId), senderHex);
        // Inbound activity proves the peer is online right now: retry offers.
        this.fileTransfers?.notifyPeerActive(senderHex);
      }
      return result;
    };
    transport.onMessageAck = async (ackedMsgId, status) => {
      const mid = await (this.messaging as MessagingService).handleAck(ackedMsgId, status);
      this.applyAckLocal(mid ?? bytesToHex(ackedMsgId), status === 'DELIVERED' ? 'delivered' : 'failed');
    };
  }

  private applyAckLocal(idHex: string, nextStatus: string): void {
    if (this.messages.some((m) => m.id === idHex)) {
      this.messages = this.messages.map((m) => (m.id === idHex ? { ...m, status: nextStatus } : m));
    }
  }

  private async appendPersistedMessage(messageIdHex: string): Promise<void> {
    if (this.vault === null) return;
    const record = await this.vault.getMessage(messageIdHex).catch(() => null);
    if (record !== null && record.conversationId === this.activeConversationId &&
      !this.messages.some((m) => m.id === record.id)) {
      this.messages = [...this.messages, toUiMessage(record, this.messageOwnContext())];
    }
  }

  private async afterIncomingPersisted(idHex: string, senderHex: string): Promise<void> {
    if (this.vault === null) return;
    // Frame-id path (legacy/P2P): the persisted row may live under the
    // logical mid instead — onPersisted (wired in boot) covers that;
    // this covers frame-id==row-id deliveries and always refreshes.
    await this.appendPersistedMessage(idHex);
    void senderHex;
    await this.refreshConversations();
    await this.refreshDeviceState();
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

  private pushKeyCache: { key: string; at: number } | null = null;

  /**
   * Resolve the VAPID public key: the relay's /api/push-config is the
   * source of truth when reachable (Bug 5); the build-time env key is
   * only a fallback for an unreachable relay (local dev). Cached 60s so
   * the click-path enable does not stall on a fetch.
   */
  private async resolvePushVapidKey(timeoutMs = 3_000): Promise<string> {
    const cached = this.pushKeyCache;
    if (cached !== null && Date.now() - cached.at < 60_000) return cached.key;
    const config = await fetchPushConfig(this.serverUrl, undefined, timeoutMs).catch(() => null);
    const key = config !== null ? config.vapidPublicKey : VAPID_PUBLIC_KEY;
    this.pushKeyCache = { key, at: Date.now() };
    return key;
  }

  /** AUTH_OK re-registration payload (only when permission already granted). */
  private async pushPayloadForRelay() {
    const permission = (globalThis as { Notification?: { permission: string } }).Notification?.permission;
    if (permission !== 'granted') return null;
    const key = await this.resolvePushVapidKey(900);
    if (key.length === 0) return null;
    return currentPushSubscriptionPayload(undefined, key);
  }

  /** Re-read the browser push state for Settings. Never prompts. */
  async refreshPushState(): Promise<void> {
    try {
      const key = await this.resolvePushVapidKey();
      this.pushState = await getPushUiState(undefined, key);
    } catch {
      this.pushState = 'unsupported';
    }
  }

  /** Local SW test notification so users can verify push in seconds (Bug 5). */
  async sendTestPush(): Promise<void> {
    if (this.pushBusy) return;
    this.pushBusy = true;
    this.pushMessage = null;
    try {
      const ok = await showTestNotification();
      this.pushMessage = ok
        ? 'Test notification sent — check your notifications.'
        : 'Could not send a test notification. Check Push Status above.';
      await this.refreshPushState();
    } finally {
      this.pushBusy = false;
    }
  }

  /**
   * Enable notifications from the Settings toggle. This MUST stay on the
   * click-handler call stack: `enablePushNotifications` is invoked
   * synchronously here so `Notification.requestPermission()` runs inside
   * the user gesture (required on iOS 16.4+ Home Screen PWAs).
   */
  async enablePushNotifications(): Promise<void> {
    if (this.pushBusy) return;
    this.pushBusy = true;
    this.pushMessage = null;
    try {
      // Key from the relay config cache when available (Settings refresh
      // populated it); a short bounded fetch only on a cold cache.
      const key = this.pushKeyCache?.key ?? (await this.resolvePushVapidKey(1_500));
      await enablePushNotifications(undefined, key);
      this.pushKeyCache = { key, at: Date.now() };
      this.pushState = 'on';
      // Register with the relay right away when connected; when offline
      // the transport re-registers on the next AUTH_OK instead.
      void this.transport?.registerCurrentPushSubscription();
    } catch (e) {
      this.pushMessage = e instanceof Error ? e.message : 'Could not enable notifications.';
      // Refresh the toggle state; pushMessage above is preserved (it
      // carries the actionable error, e.g. the iOS Home Screen hint).
      await this.refreshPushState();
    } finally {
      this.pushBusy = false;
    }
  }

  /** Disable notifications (browser unsubscribe) from the toggle. */
  async disablePushNotifications(): Promise<void> {
    if (this.pushBusy) return;
    this.pushBusy = true;
    this.pushMessage = null;
    try {
      await disablePushNotifications();
      await this.refreshPushState();
    } catch {
      this.pushMessage = 'Could not disable notifications.';
    } finally {
      this.pushBusy = false;
    }
  }

  // --- groups + device linking (Prompt 09) -------------------------------------

  /** Announce own certified devices to all contacts (best-effort). */
  async announceOwnDevices(): Promise<void> {
    if (this.messaging === null) return;
    const primaries = this.contacts.map((c) => c.peerUserId);
    if (primaries.length === 0) return;
    await this.messaging.announceOwnDevicesToContacts(primaries).catch(() => 0);
  }

  async createGroup(name: string, memberUserIds: string[]): Promise<string> {
    if (this.messaging === null || this.vault === null) throw new Error('vault not ready');
    const members = memberUserIds.map((userIdHex) => ({
      userIdHex,
      displayName: this.displayNameForUser(userIdHex),
    }));
    const meta = await this.messaging.createGroup({ name, members });
    this.checkedGroups.add(meta.groupIdHex);
    await this.refreshConversations();
    await this.refreshDeviceState();
    return meta.groupIdHex;
  }

  private repairOpenedGroup(): void {
    const meta = this.activeGroup;
    if (!meta || !this.isConnected || !this.messaging || meta.creatorUserIdHex !== this.ownUserIdHex ||
        this.checkedGroups.has(meta.groupIdHex) || !this.deviceDirectory) return;
    const users = new Set(this.deviceDirectory.users.map((u) => u.userIdHex));
    if (meta.members.every((m) => users.has(m.userIdHex))) return;
    this.checkedGroups.add(meta.groupIdHex);
    void this.messaging.resendGroupInvites(meta.groupIdHex, true)
      .then((missed) => { if (missed) this.errorMessage = this.inviteWarning; })
      .catch(() => { this.errorMessage = this.inviteWarning; });
  }

  async resendGroupInvites(groupIdHex: string): Promise<number> {
    if (!this.messaging || !this.isConnected) throw new Error('Not connected');
    return this.messaging.resendGroupInvites(groupIdHex);
  }

  async removeGroupMember(groupIdHex: string, userIdHex: string): Promise<void> {
    if (this.messaging === null) throw new Error('vault not ready');
    await this.messaging.updateGroupMembership({ groupIdHex, action: 'remove', userIdHex });
    await this.refreshConversations();
    await this.refreshDeviceState();
  }

  /** New-device side: mint a link request (QR/paste) for this device. */
  async createLinkRequest(label?: string): Promise<string> {
    if (this.vault === null) throw new Error('vault not ready');
    const { requestText } = await this.vault.createLinkRequest(label);
    return requestText;
  }

  /** Existing-device side: issue a certificate + sealed transfer for a request. */
  async createLinkTransfer(requestText: string): Promise<string> {
    if (this.vault === null) throw new Error('vault not ready');
    const { transferText } = await this.vault.createLinkTransfer({ requestText });
    await this.refreshDeviceState();
    await this.announceOwnDevices();
    return transferText;
  }

  /** New-device side: install a sealed link transfer (identity + data). */
  async installLinkTransfer(transferText: string): Promise<{
    userIdHex: string;
    contactsImported: number;
    conversationsImported: number;
    messagesImported: number;
    groupsImported: number;
  }> {
    if (this.vault === null) throw new Error('vault not ready');
    const result = await this.vault.installLinkTransfer(transferText);
    await this.refreshDeviceState();
    await this.refreshConversations();
    const self = this.own !== null
      ? await this.vault.getContact(this.own.deviceIdHex).catch(() => null)
      : null;
    if (self !== null) this.displayName = self.displayName;
    await this.announceOwnDevices();
    return result;
  }

  /** Onboarding alternate path: link an existing account instead of a fresh identity. */
  async completeOnboardingWithLink(input: {
    transferText: string;
    serverUrl?: string;
    inviteTokenHex?: string;
  }): Promise<void> {
    if (this.vault === null || this.transport === null) throw new Error('vault not ready');
    await this.installLinkTransfer(input.transferText);
    const savedUrl = await this.vault.getSyncWatermark('serverUrl').catch(() => null);
    const urlInput = input.serverUrl?.trim() ? input.serverUrl : (savedUrl ?? '');
    if (urlInput.length === 0) {
      throw new Error('relay server URL is required to finish linking on this device');
    }
    const url = normalizeWsUrl(urlInput);
    const invite = input.inviteTokenHex?.trim() ?? '';
    if (invite.length > 0 && !INVITE_TOKEN_RE.test(invite)) {
      throw new Error('admin invite token must be 64 hex characters');
    }
    await this.vault.setSyncWatermark('serverUrl', url);
    this.serverUrl = url;
    this.transport.setUrl(url);
    if (invite.length > 0) this.transport.setInviteToken(invite);
    this.errorMessage = null;
    this.phase = 'ready';
    this.transport.connect();
    await this.refreshConversations();
  }

  /** Revoke one of my other devices (signed revocation, then announce). */
  async revokeOwnDevice(deviceIdHex: string): Promise<void> {
    if (this.vault === null) throw new Error('vault not ready');
    await this.vault.revokeDevice(deviceIdHex, 'revoked by owner');
    await this.refreshDeviceState();
    await this.announceOwnDevices();
  }

  // --- zero-knowledge backup (Prompt 10) -------------------------------------

  private backupAdapter(): BackupAdapter {
    if (this.backupMode === 'drive') {
      this.driveAdapter ??= new GoogleDriveAdapter();
      return this.driveAdapter;
    }
    if (this.backupMode === 'local') {
      this.localVaultAdapter ??= new LocalVaultAdapter();
      return this.localVaultAdapter;
    }
    return new OffAdapter();
  }

  private backupEngine(): BackupSyncEngine | null {
    if (this.vault === null || this.own === null) return null;
    return new BackupSyncEngine({
      vault: this.vault,
      adapter: this.backupAdapter(),
      settings: { mode: this.backupMode, wifiOnly: this.backupWifiOnly, includeMedia: this.backupIncludeMedia },
      deviceIdHex: this.own.deviceIdHex,
    });
  }

  async loadBackupSettings(): Promise<void> {
    if (this.vault === null) return;
    try {
      const [mode, wifi, media] = await Promise.all([
        this.vault.getSyncWatermark('backupMode').catch(() => null),
        this.vault.getSyncWatermark('backupWifiOnly').catch(() => null),
        this.vault.getSyncWatermark('backupIncludeMedia').catch(() => null),
      ]);
      if (mode === 'off' || mode === 'drive' || mode === 'local') this.backupMode = mode;
      if (wifi !== null) this.backupWifiOnly = wifi === '1';
      if (media !== null) this.backupIncludeMedia = media === '1';
      const status = await this.vault.backupKeyStatus().catch(() => null);
      if (status !== null) {
        this.backupHasKey = status.hasKey;
        this.backupKeyMode = status.mode === 'entropy' || status.mode === 'argon2id' ? status.mode : null;
        this.backupUnlocked = status.unlocked;
      }
      if (this.driveAdapter !== null) this.driveConnected = this.driveAdapter.isConnected();
    } catch { /* keep defaults */ }
    await this.refreshStorageEstimate();
    await this.refreshBackupPending();
  }

  async refreshBackupPending(): Promise<void> {
    if (this.vault === null || !this.backupHasKey) {
      this.backupPendingBytes = null;
      this.backupPendingMessages = 0;
      return;
    }
    try {
      const est = await this.vault.backupPendingEstimate({ includeMedia: this.backupIncludeMedia });
      this.backupPendingBytes = est.totalBytes;
      this.backupPendingMessages = est.pendingMessages;
    } catch {
      this.backupPendingBytes = null;
    }
  }

  async refreshStorageEstimate(): Promise<void> {
    try {
      const est = await globalThis.navigator?.storage?.estimate?.();
      if (est !== undefined) {
        this.storageEstimate = { usage: est.usage ?? 0, quota: est.quota ?? 0 };
      }
    } catch { /* estimate unsupported */ }
  }

  async setBackupMode(mode: BackupMode): Promise<void> {
    this.backupMode = mode;
    this.backupError = null;
    await this.vault?.setSyncWatermark('backupMode', mode).catch(() => undefined);
    if (mode === 'drive') {
      const adapter = this.backupAdapter() as GoogleDriveAdapter;
      this.driveConnected = adapter.isConnected();
      if (!adapter.isConfigured()) {
        this.backupError = 'Google Drive is not configured in this build (set VITE_GOOGLE_DRIVE_CLIENT_ID — see docs/DEPLOY.md).';
      }
    }
    await this.refreshBackupPending();
  }

  async setBackupWifiOnly(v: boolean): Promise<void> {
    this.backupWifiOnly = v;
    await this.vault?.setSyncWatermark('backupWifiOnly', v ? '1' : '0').catch(() => undefined);
  }

  async setBackupIncludeMedia(v: boolean): Promise<void> {
    this.backupIncludeMedia = v;
    await this.vault?.setSyncWatermark('backupIncludeMedia', v ? '1' : '0').catch(() => undefined);
    await this.refreshBackupPending();
  }

  /** Complete a Drive OAuth redirect if the app was reopened with ?code&state. */
  async completeDriveAuthIfPending(): Promise<void> {
    if (typeof globalThis.location === 'undefined') return;
    const params = new URLSearchParams(globalThis.location.search);
    const code = params.get('code');
    const state = params.get('state');
    if (code === null || state === null) return;
    this.driveAdapter ??= new GoogleDriveAdapter();
    try {
      await this.driveAdapter.completeAuth(code, state);
      this.driveConnected = true;
      this.backupNotice = 'Google Drive connected (appDataFolder only).';
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'Google Drive connection failed.';
    } finally {
      try {
        globalThis.history?.replaceState({}, '', globalThis.location.pathname);
      } catch { /* non-fatal */ }
    }
  }

  /** Begin Drive OAuth (returns the URL for the caller to navigate to). */
  async connectGoogleDrive(): Promise<string | null> {
    this.driveAdapter ??= new GoogleDriveAdapter();
    try {
      return await this.driveAdapter.beginAuthUrl();
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'Google Drive connection failed.';
      return null;
    }
  }

  private async afterBackupKeyReady(notice: string): Promise<void> {
    const status = await this.vault?.backupKeyStatus().catch(() => null);
    if (status !== null && status !== undefined) {
      this.backupHasKey = status.hasKey;
      this.backupKeyMode = status.mode === 'entropy' || status.mode === 'argon2id' ? status.mode : null;
      this.backupUnlocked = status.unlocked;
    }
    this.backupNotice = notice;
    await this.refreshBackupPending();
    if (this.backupMode !== 'off') {
      await this.syncBackup().catch(() => undefined);
    }
  }

  async createBackupPhrase(): Promise<void> {
    if (this.vault === null || this.backupBusy) return;
    this.backupBusy = true;
    this.backupError = null;
    try {
      const r = await this.vault.backupCreate({ mode: 'phrase' });
      this.recoveryPhrase = r.mnemonic ?? null;
      await this.afterBackupKeyReady('Recovery phrase created — write it down somewhere safe. Anyone with these words can restore your backup.');
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'Could not create a recovery phrase.';
    } finally {
      this.backupBusy = false;
    }
  }

  async createBackupPassphrase(passphrase: string): Promise<void> {
    if (this.vault === null || this.backupBusy) return;
    this.backupBusy = true;
    this.backupError = null;
    try {
      await this.vault.backupCreate({ mode: 'passphrase', passphrase });
      await this.afterBackupKeyReady('Backup passphrase set. You will need it to restore on a new device.');
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'Could not set a backup passphrase.';
    } finally {
      this.backupBusy = false;
    }
  }

  async viewRecoveryPhrase(): Promise<void> {
    if (this.vault === null) return;
    this.backupError = null;
    try {
      this.recoveryPhrase = await this.vault.backupShowMnemonic();
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'No recovery phrase is available.';
    }
  }

  private async unlockBackup(input: { passphrase?: string; mnemonic?: string }): Promise<void> {
    if (this.vault === null || this.backupBusy) return;
    this.backupBusy = true;
    this.backupError = null;
    try {
      const keycheck = await this.backupAdapter().download(KEYCHECK_PATH);
      if (keycheck === null) {
        throw new Error('No backup found in this destination yet — sync from another device first, or load a .vault file.');
      }
      await this.vault.backupVerifyKeyCheck({ keycheckBytes: keycheck, ...input });
      const status = await this.vault.backupKeyStatus();
      this.backupHasKey = status.hasKey;
      this.backupKeyMode = status.mode === 'entropy' || status.mode === 'argon2id' ? status.mode : null;
      this.backupUnlocked = status.unlocked;
      this.backupNotice = 'Backup unlocked.';
      await this.refreshBackupPending();
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'Could not unlock the backup.';
    } finally {
      this.backupBusy = false;
    }
  }

  async unlockBackupWithPassphrase(passphrase: string): Promise<void> {
    await this.unlockBackup({ passphrase });
  }

  async unlockBackupWithMnemonic(mnemonic: string): Promise<void> {
    await this.unlockBackup({ mnemonic });
  }

  async syncBackup(): Promise<void> {
    const engine = this.backupEngine();
    if (engine === null || this.backupBusy) return;
    this.backupBusy = true;
    this.backupError = null;
    try {
      const r = await engine.syncNow();
      if (r.skippedReason === 'off') {
        this.backupNotice = 'Backup is off (Local Only) — nothing was uploaded.';
      } else if (r.skippedReason === 'wifi-only') {
        this.backupNotice = 'Sync skipped: Wi-Fi Only Sync is on and this device is not on Wi-Fi.';
      } else if (r.skippedReason === 'offline') {
        this.backupNotice = 'Sync skipped: you are offline.';
      } else {
        this.backupNotice =
          `Sync complete: ${r.uploadedLogs} log(s), ${r.uploadedMedia} media file(s)` +
          `${r.skippedMedia > 0 ? `, ${r.skippedMedia} already backed up` : ''}` +
          `${r.keycheckUploaded ? ', keycheck created' : ''}.`;
      }
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'Backup sync failed.';
    } finally {
      this.backupBusy = false;
      await this.refreshBackupPending();
    }
  }

  /** Load a .vault archive (local mode) so it can be unlocked/restored/downloaded. */
  async loadLocalVaultBytes(bytes: Uint8Array): Promise<void> {
    try {
      this.localVaultAdapter = new LocalVaultAdapter(bytes);
      if (this.backupMode !== 'local') {
        this.backupMode = 'local';
        await this.vault?.setSyncWatermark('backupMode', 'local').catch(() => undefined);
      }
      this.backupNotice = `Loaded .vault archive (${this.localVaultAdapter.entryCount} chunks). Unlock it, then Restore.`;
      this.backupError = null;
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'Could not load that .vault file.';
    }
  }

  /** Serialize the in-memory local archive for download/share (local mode). */
  downloadLocalVaultBytes(): Uint8Array | null {
    return this.localVaultAdapter?.serialize() ?? null;
  }

  async restoreBackup(): Promise<{
    messages: number;
    contacts: number;
    conversations: number;
    groups: number;
    mediaImported: number;
    identityRestored: boolean;
  } | null> {
    const engine = this.backupEngine();
    if (engine === null || this.backupBusy) return null;
    this.backupBusy = true;
    this.backupError = null;
    try {
      const r = await engine.restore();
      this.backupNotice =
        `Restore complete: ${r.messages} messages, ${r.contacts} contacts, ${r.groups} groups, ${r.mediaImported} media files` +
        `${r.identityRestored ? ' (device identity restored — reloading)' : ''}.`;
      await this.refreshConversations();
      await this.refreshDeviceState();
      await this.loadBackupSettings();
      return r;
    } catch (e) {
      this.backupError = e instanceof Error ? e.message : 'Restore failed.';
      return null;
    } finally {
      this.backupBusy = false;
    }
  }

  async clearMediaCache(): Promise<number> {
    if (this.vault === null) return 0;
    const { removed } = await this.vault.mediaClearAll();
    await this.refreshStorageEstimate();
    return removed;
  }

  /** Own shareable contact card (v2 multi-device when a UserIdentity exists). */
  ownContactCard(): string {
    if (this.own === null) return '';
    const ownDeviceHex = this.own.deviceIdHex;
    const baseName = this.displayName.length > 0 ? { displayName: this.displayName } : {};
    const ownEntry = this.ownUserIdHex !== null
      ? this.deviceDirectory?.users.find((u) => u.userIdHex.toLowerCase() === this.ownUserIdHex?.toLowerCase())
      : undefined;
    const certs = this.ownDevices
      .filter((d) => !d.revoked && d.certificate !== null)
      .map((d) => d.certificate as NonNullable<OwnDeviceInfo['certificate']>);
    if (this.ownUserIdHex !== null && ownEntry !== undefined && certs.length > 0 &&
      certs.some((c) => c.deviceIdHex.toLowerCase() === ownDeviceHex.toLowerCase())) {
      const card: ContactCard = {
        version: 2,
        userId: this.ownUserIdHex,
        userEd25519PublicKeyHex: ownEntry.userEd25519PublicKeyHex,
        deviceIdHex: this.own.deviceIdHex,
        ed25519PublicKeyHex: this.own.ed25519PublicKeyHex,
        x25519PublicKeyHex: this.own.x25519PublicKeyHex,
        devices: certs,
        ...baseName,
      };
      return encodeContactCard(card);
    }
    const card: ContactCard = {
      version: 1,
      userId: this.own.deviceIdHex,
      deviceIdHex: this.own.deviceIdHex,
      ed25519PublicKeyHex: this.own.ed25519PublicKeyHex,
      x25519PublicKeyHex: this.own.x25519PublicKeyHex,
      ...baseName,
    };
    return encodeContactCard(card);
  }

  async refreshConversations(): Promise<void> {
    if (this.vault === null) return;
    const ownHex = this.own?.deviceIdHex ?? null;
    const [convRecords, contactRecords, groupMetas, directory] = await Promise.all([
      this.vault.listConversations().catch(() => [] as ConversationRecord[]),
      this.vault.listContacts().catch(() => [] as ContactRecord[]),
      this.vault.listGroups().catch(() => [] as SignedGroupMetadata[]),
      this.vault.getDeviceDirectory().catch(() => null),
    ]);
    this.groups = groupMetas;
    if (directory !== null) this.deviceDirectory = directory;
    const contacts = contactRecords.filter((c) => c.peerUserId !== ownHex);
    this.contacts = contacts;
    const contactById = new Map(contacts.map((c) => [c.peerUserId, c]));
    const groupById = new Map(groupMetas.map((g) => [g.groupIdHex.toLowerCase(), g]));
    const userForDevice = (deviceHex: string): string =>
      directory?.users.find((u) => u.devices.some((d) => d.deviceIdHex.toLowerCase() === deviceHex.toLowerCase()))?.userIdHex.toLowerCase() ??
      deviceHex.toLowerCase();
    const rows: UiConversation[] = [];
    const seen = new Set<string>();
    const seenUsers = new Set<string>();
    for (const conv of convRecords) {
      if (conv.id === ownHex) continue;
      seen.add(conv.id);
      const meta = groupById.get(conv.id.toLowerCase());
      if (conv.kind === 'group' || meta !== undefined) {
        const memberCount = meta?.members.length ?? 0;
        const deviceCount = meta !== undefined
          ? meta.members.reduce((n, m) => n + this.deviceCountForUser(m.userIdHex), 0)
          : memberCount;
        rows.push({
          id: conv.id,
          peerDeviceIdHex: conv.id,
          kind: 'group',
          userIdHex: null,
          title: meta?.name ?? conv.title ?? 'Group',
          verified: meta !== undefined,
          safetyNumber: null,
          lastMessagePreview: conv.lastMessagePreview,
          unreadCount: conv.unreadCount,
          updatedAt: conv.updatedAt,
          lastMessageAt: conv.lastMessageAt,
          memberCount,
          deviceCount,
        });
        continue;
      }
      const contact = contactById.get(conv.id);
      const userIdHex = userForDevice(conv.id);
      seenUsers.add(userIdHex);
      rows.push({
        id: conv.id,
        peerDeviceIdHex: conv.id,
        kind: 'direct',
        userIdHex,
        title: contact?.displayName ?? conv.title ?? conv.id,
        verified: contact?.verified ?? false,
        safetyNumber: contact?.safetyNumber ?? null,
        lastMessagePreview: conv.lastMessagePreview,
        unreadCount: conv.unreadCount,
        updatedAt: conv.updatedAt,
        lastMessageAt: conv.lastMessageAt,
        deviceCount: this.deviceCountForUser(userIdHex),
      });
    }
    for (const contact of contacts) {
      if (seen.has(contact.peerUserId)) continue;
      const userIdHex = userForDevice(contact.peerUserId);
      if (seenUsers.has(userIdHex)) continue;
      seenUsers.add(userIdHex);
      rows.push({
        id: contact.peerUserId,
        peerDeviceIdHex: contact.peerUserId,
        kind: 'direct',
        userIdHex,
        title: contact.displayName,
        verified: contact.verified,
        safetyNumber: contact.safetyNumber,
        lastMessagePreview: null,
        unreadCount: 0,
        updatedAt: contact.updatedAt,
        lastMessageAt: null,
        deviceCount: this.deviceCountForUser(userIdHex),
      });
    }
    rows.sort((a, b) => b.updatedAt - a.updatedAt);
    this.conversations = rows;
  }

  /** Refresh own-user/device/group state (Settings + inspector read these). */
  async refreshDeviceState(): Promise<void> {
    if (this.vault === null) return;
    try {
      const user = await this.vault.getUserIdentityPublic();
      this.ownUserIdHex = user?.userIdHex ?? this.ownUserIdHex;
      this.ownDevices = await this.vault.listOwnDevices();
      this.deviceDirectory = await this.vault.getDeviceDirectory();
      this.groups = await this.vault.listGroups();
    } catch {
      // Keep last known state; settings surfaces its own error text.
    }
  }

  private selection = 0;

  async selectConversation(conversationId: string): Promise<void> {
    if (this.vault === null) return;
    const selection = ++this.selection;
    this.activeSafetyDigits = null;
    this.activeConversationId = conversationId;
    this.chatOpenMobile = true;
    this.messages = [];
    this.hasMoreOlder = false;
    // Clear unread (persisted + local via refresh below), preserving kind.
    const kind = this.conversations.find((c) => c.id === conversationId)?.kind ?? 'direct';
    await this.vault.upsertConversation({ id: conversationId, kind, unreadCount: 0 }).catch(() => undefined);
    const page = await this.vault.getMessagesPage(conversationId, null, PAGE_SIZE).catch(() => [] as MessageRecord[]);
    if (selection !== this.selection) return;
    // Keep messages sent or received while the first page was loading.
    const pending = new Set(this.messages.map((m) => m.id));
    const history = page.filter((m) => !pending.has(m.id)).map((r) => toUiMessage(r, this.messageOwnContext())).reverse();
    this.messages = [...history, ...this.messages];
    this.hasMoreOlder = page.length === PAGE_SIZE;
    await this.refreshConversations();
    if (selection !== this.selection) return;
    if (kind === 'direct') {
      await this.loadSafetyFor(conversationId);
    } else {
      this.repairOpenedGroup();
      this.activeSafetyDigits = null;
    }
  }

  async loadOlder(): Promise<void> {
    if (this.vault === null || this.activeConversationId === null || this.loadingOlder || !this.hasMoreOlder) {
      return;
    }
    const first = this.messages[0];
    if (first === undefined) return;
    const selection = this.selection;
    this.loadingOlder = true;
    try {
      const page = await this.vault.getMessagesPage(this.activeConversationId, first.createdAt, PAGE_SIZE);
      if (selection !== this.selection) return;
      const older = page.map((r) => toUiMessage(r, this.messageOwnContext())).reverse();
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
      if (safety !== null && this.activeConversationId === peerDeviceIdHex) {
        this.activeSafetyDigits = safety.digits;
      }
    }
  }

  /** Optimistic send: local row renders synchronously, then persists+sends. */
  async sendText(text: string, opts?: { replyToId?: string }): Promise<void> {
    if (!this.isConnected) return;
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null) return;
    const trimmed = text.trim();
    if (trimmed.length === 0) return;
    const msgId = new Uint8Array(16);
    globalThis.crypto.getRandomValues(msgId);
    const idHex = bytesToHex(msgId);
    const createdAt = this.nextCreatedAt();
    const active = this.activeConversation;
    const isGroup = active?.kind === 'group';
    const optimistic: UiMessage = {
      id: idHex,
      conversationId: peerHex,
      senderDeviceIdHex: this.own?.deviceIdHex ?? '',
      ...(this.ownUserIdHex !== null ? { senderUserIdHex: this.ownUserIdHex } : {}),
      ...(isGroup ? { groupIdHex: peerHex } : {}),
      ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
      mine: true,
      text: trimmed,
      kind: 'text',
      createdAt,
      status: 'queued',
    };
    this.messages = [...this.messages, optimistic];
    try {
      if (isGroup) {
        const meta = this.activeGroup;
        if (meta === null) throw new Error('group metadata not loaded');
        const result = await this.messaging.sendGroupText({
          groupIdHex: peerHex,
          meta,
          text: trimmed,
          idHex,
          createdAt,
          title: active?.title,
          ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
        });
        this.messages = this.messages.map((m) => (m.id === idHex ? { ...m, status: result.status } : m));
        await this.refreshConversations();
        return;
      }
      const result = await this.messaging.sendText({
        peerDeviceIdHex: peerHex,
        conversationId: peerHex,
        text: trimmed,
        idHex,
        createdAt,
        title: this.activeConversation?.title,
        ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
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
  async sendImage(file: File, opts?: { replyToId?: string }): Promise<void> {
    if (!this.isConnected) return;
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null || this.vault === null) return;
    const localPreviewUrl = URL.createObjectURL(file);
    const idHex = this.appendOptimistic({
      kind: 'image',
      filename: file.name,
      localPreviewUrl,
      contentType: file.type || undefined,
      ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
    });
    const createdAt = this.messages.find((m) => m.id === idHex)?.createdAt ?? this.nextCreatedAt();
    const title = this.activeConversation?.title;
    try {
      const raw = new Uint8Array(await file.arrayBuffer());
      const processed = await this.ensureMediaClient().processImage(raw, file.type || 'application/octet-stream');
      const groupMeta = this.activeConversation?.kind === 'group' ? this.activeGroup : null;
      if (processed.data.length > SMALL_MEDIA_MAX_BYTES && groupMeta !== null) {
        URL.revokeObjectURL(localPreviewUrl);
        this.mediaSendFailed(idHex, 'This photo is still too large for a group message. Try a smaller image.');
        await this.refreshConversations();
        return;
      }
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
          ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
        });
        return;
      }
      const imageMeta = {
        kind: 'image' as const,
        filename: file.name,
        contentType: processed.contentType,
        width: processed.width,
        height: processed.height,
        durationMs: 0,
        peaks: [],
      };
      const result: SendMediaResult = groupMeta !== null
        ? await this.messaging.sendGroupMedia({
            groupIdHex: peerHex,
            group: groupMeta,
            data: processed.data,
            thumbnail: processed.placeholder,
            idHex,
            createdAt,
            title,
            meta: imageMeta,
            ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
          })
        : await this.messaging.sendMedia({
            peerDeviceIdHex: peerHex,
            conversationId: peerHex,
            data: processed.data,
            thumbnail: processed.placeholder,
            idHex,
            createdAt,
            title,
            meta: imageMeta,
            ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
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
  async sendVoice(info: VoiceNoteInfo, opts?: { replyToId?: string }): Promise<void> {
    if (!this.isConnected) return;
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null) return;
    const idHex = this.appendOptimistic({
      kind: 'voice',
      durationMs: info.durationMs,
      peaks: info.peaks,
      contentType: info.contentType,
      ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
    });
    const createdAt = this.messages.find((m) => m.id === idHex)?.createdAt ?? this.nextCreatedAt();
    try {
      const data = new Uint8Array(await info.blob.arrayBuffer());
      const voiceMeta = {
        kind: 'voice' as const,
        filename: 'voice-note',
        contentType: info.contentType,
        width: 0,
        height: 0,
        durationMs: info.durationMs,
        peaks: info.peaks,
      };
      const groupMeta = this.activeConversation?.kind === 'group' ? this.activeGroup : null;
      const result = groupMeta !== null
        ? await this.messaging.sendGroupMedia({
            groupIdHex: peerHex,
            group: groupMeta,
            data,
            idHex,
            createdAt,
            title: this.activeConversation?.title,
            meta: voiceMeta,
            ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
          })
        : await this.messaging.sendMedia({
            peerDeviceIdHex: peerHex,
            conversationId: peerHex,
            data,
            idHex,
            createdAt,
            title: this.activeConversation?.title,
            meta: voiceMeta,
            ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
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
  async sendFile(file: File, opts?: { replyToId?: string }): Promise<void> {
    if (!this.isConnected) return;
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null || this.vault === null) return;
    if (file.type.startsWith('image/')) {
      await this.sendImage(file, opts);
      return;
    }
    const idHex = this.appendOptimistic({
      kind: 'file',
      filename: file.name,
      contentType: file.type || 'application/octet-stream',
      sizeBytes: file.size,
      transferId: undefined,
      ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
    });
    const createdAt = this.messages.find((m) => m.id === idHex)?.createdAt ?? this.nextCreatedAt();
    const title = this.activeConversation?.title;
    try {
      const data = new Uint8Array(await file.arrayBuffer());
      const groupMeta = this.activeConversation?.kind === 'group' ? this.activeGroup : null;
      if (data.length > SMALL_MEDIA_MAX_BYTES && groupMeta !== null) {
        this.mediaSendFailed(idHex, 'Files over 1.8 MB cannot be sent to groups yet — P2P group transfers are a follow-up.');
        await this.refreshConversations();
        return;
      }
      if (data.length > SMALL_MEDIA_MAX_BYTES) {
        this.updateLocalMessage(idHex, { transferId: idHex, transferState: 'waiting' });
        await this.sendLargeFileInternal({
          peerHex, data, filename: file.name, contentType: file.type || 'application/octet-stream',
          idHex, createdAt, title,
          ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
        });
        return;
      }
      const fileMeta = {
        kind: 'file' as const,
        filename: file.name,
        contentType: file.type || 'application/octet-stream',
        width: 0,
        height: 0,
        durationMs: 0,
        peaks: [],
      };
      const result = groupMeta !== null
        ? await this.messaging.sendGroupMedia({
            groupIdHex: peerHex,
            group: groupMeta,
            data,
            idHex,
            createdAt,
            title,
            meta: fileMeta,
            ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
          })
        : await this.messaging.sendMedia({
            peerDeviceIdHex: peerHex,
            conversationId: peerHex,
            data,
            idHex,
            createdAt,
            title,
            meta: fileMeta,
            ...(opts?.replyToId !== undefined ? { replyToId: opts.replyToId } : {}),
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
    replyToId?: string;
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
        ...(input.replyToId !== undefined ? { replyToId: input.replyToId } : {}),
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

  // Multi-device call retry state (Fix 1): when an offer proves
  // undeliverable (relay UNKNOWN_DEVICE for that device), the ended
  // snapshot is suppressed (not logged) and the next candidate rings.
  private callRetryCandidates: string[] = [];
  private callRetryVideo = false;
  private callRetryPeerName = '';
  private callRetryConversationId = '';
  private callRetryLogPeerHex = '';

  private async startCallWith(video: boolean): Promise<void> {
    const conversationId = this.activeConversationId;
    const active = this.activeConversation;
    if (conversationId === null || this.callManager === null || active?.kind === 'group') return;
    const primary = active?.peerDeviceIdHex ?? conversationId;
    const peerName = active?.title ?? primary;
    const candidates =
      this.messaging !== null
        ? await this.messaging.resolveCallTargetDeviceIds(primary, active?.userIdHex).catch(() => [primary.toLowerCase()])
        : [primary.toLowerCase()];
    this.callRetryVideo = video;
    this.callRetryPeerName = peerName;
    this.callRetryConversationId = conversationId;
    this.callRetryLogPeerHex = primary.toLowerCase();
    await this.startCallToCandidates(candidates, video, peerName, conversationId, primary.toLowerCase());
  }

  private async startCallToCandidates(
    candidates: string[],
    video: boolean,
    peerName: string,
    conversationId: string,
    logPeerHex: string,
  ): Promise<void> {
    const manager = this.callManager;
    if (manager === null) return;
    for (let i = 0; i < candidates.length; i++) {
      const target = candidates[i] as string;
      if (this.messaging !== null && !(await this.messaging.tryEnsureCallSession(target).catch(() => false))) {
        continue; // no session/prekey bundle for this device: try the next
      }
      this.callRetryCandidates = candidates.slice(i + 1);
      const recordedBefore = new Set(this.recordedCallIds);
      try {
        await manager.startCall(target, { video, peerName });
        return;
      } catch (e) {
        const reason = describeCallFailure(e);
        const recordedNew = [...this.recordedCallIds].some((id) => !recordedBefore.has(id));
        if (recordedNew) {
          // CallManager already ended+recorded this attempt with a
          // failureReason (or the undeliverable-offer retry above is
          // already ringing the next device): don't double-log.
          return;
        }
        if (reason === 'Peer offline' && i < candidates.length - 1) {
          continue;
        }
        await this.recordFailedCallPill({ conversationId, peerHex: logPeerHex, video, reason });
        this.errorMessage = `Could not start the call — ${reason}.`;
        return;
      }
    }
    this.callRetryCandidates = [];
    const reason = this.isConnected ? 'Peer offline' : 'Relay not connected';
    await this.recordFailedCallPill({ conversationId, peerHex: logPeerHex, video, reason });
    this.errorMessage =
      reason === 'Peer offline' ? 'Could not start the call — peer offline.' : 'Could not start the call — relay not connected.';
  }

  async acceptCall(video: boolean): Promise<void> {
    try {
      await this.callManager?.acceptCall(video);
    } catch (e) {
      this.errorMessage = `Could not join the call — ${describeCallFailure(e)}.`;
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

  // --- call logs (Bug 4) ----------------------------------------------------------

  /** Resolve a signaling device id back to its user id via the directory. */
  private userIdForDevice(deviceHex: string): string {
    const d = deviceHex.toLowerCase();
    return (
      this.deviceDirectory?.users.find((u) => u.devices.some((dev) => dev.deviceIdHex.toLowerCase() === d))
        ?.userIdHex.toLowerCase() ?? d
    );
  }

  /** Display title for a call peer device: conversation → user → contact (Fix 1). */
  private titleForPeerDevice(deviceHex: string): string | undefined {
    const d = deviceHex.toLowerCase();
    const byDevice = this.conversations.find((c) => c.peerDeviceIdHex.toLowerCase() === d)?.title;
    if (byDevice !== undefined) return byDevice;
    const uid = this.userIdForDevice(d);
    const byUser = this.conversations.find((c) => c.userIdHex?.toLowerCase() === uid)?.title;
    if (byUser !== undefined) return byUser;
    const byContact = this.contacts.find((c) => c.peerUserId.toLowerCase() === d)?.displayName;
    if (byContact !== undefined) return byContact;
    return uid !== d ? this.displayNameForUser(uid) : undefined;
  }

  private handleCallSnapshot(snap: CallSnapshot): void {
    if (snap.state !== 'ended') return;
    if (this.recordedCallIds.has(snap.callId)) return;
    this.recordedCallIds.add(snap.callId);
    if (this.recordedCallIds.size > 500) this.recordedCallIds.clear();
    // Undeliverable offer with more candidate devices queued: suppress
    // this attempt's pill/log and ring the next device instead (Fix 1).
    if (snap.failureReason === 'Peer offline' && this.callRetryCandidates.length > 0) {
      const next = this.callRetryCandidates;
      this.callRetryCandidates = [];
      void this.startCallToCandidates(
        next,
        this.callRetryVideo,
        this.callRetryPeerName,
        this.callRetryConversationId,
        this.callRetryLogPeerHex,
      );
      return;
    }
    void this.recordCallOutcome(snap);
  }

  private async recordCallOutcome(snap: CallSnapshot): Promise<void> {
    const outcome = mapCallOutcome(snap);
    const durationSec =
      snap.startedAt !== null && snap.endedAt !== null
        ? Math.max(0, Math.round((snap.endedAt - snap.startedAt) / 1000))
        : 0;
    await this.persistCallEvent({
      callId: snap.callId,
      conversationId: snap.peerHex,
      peerHex: snap.peerHex,
      mediaType: snap.video ? 'video' : 'voice',
      direction: snap.direction === 'in' ? 'incoming' : 'outgoing',
      outcome,
      durationSec,
      createdAt: snap.endedAt ?? Date.now(),
      ...(outcome === 'failed' && snap.failureReason !== undefined ? { failureReason: snap.failureReason } : {}),
    });
  }

  /** Record a call that never got a snapshot (e.g. getUserMedia denied) with a human reason (Fix 1). */
  private async recordFailedCallPill(input: {
    conversationId: string;
    peerHex: string;
    video: boolean;
    reason: string;
  }): Promise<void> {
    const idBytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(idBytes);
    const callId = bytesToHex(idBytes);
    this.recordedCallIds.add(callId);
    await this.persistCallEvent({
      callId,
      conversationId: input.conversationId,
      peerHex: input.peerHex,
      mediaType: input.video ? 'video' : 'voice',
      direction: 'outgoing',
      outcome: 'failed',
      durationSec: 0,
      createdAt: Date.now(),
      failureReason: input.reason,
    });
  }

  private async persistCallEvent(input: {
    callId: string;
    conversationId: string;
    peerHex: string;
    mediaType: 'voice' | 'video';
    direction: 'outgoing' | 'incoming';
    outcome: 'completed' | 'missed' | 'declined' | 'failed';
    durationSec: number;
    createdAt: number;
    failureReason?: string;
  }): Promise<void> {
    const vault = this.vault;
    if (vault === null) return;
    const { callId, conversationId, peerHex, mediaType, direction, outcome, durationSec, createdAt } = input;
    const label = callEventLabel({
      mediaType,
      direction,
      outcome,
      durationSec,
      ...(input.failureReason !== undefined ? { failureReason: input.failureReason } : {}),
    });
    try {
      await vault.putCallLog({
        id: callId,
        conversationId,
        peerUserId: peerHex,
        mediaType,
        direction,
        outcome,
        durationSec,
        createdAt,
      });
    } catch {
      return; // logging must never break call teardown UX
    }
    const messageId = `call-${callId}`;
    try {
      await vault.putMessage({
        id: messageId,
        conversationId,
        senderDeviceIdHex: direction === 'outgoing' ? (this.own?.deviceIdHex ?? peerHex) : peerHex,
        createdAt,
        status: 'delivered',
        kind: 'call',
        payload: {
          text: label,
          callMediaType: mediaType,
          callDirection: direction,
          callOutcome: outcome,
          callDurationSec: durationSec,
        },
      });
      await vault.upsertConversation({
        id: conversationId,
        kind: 'direct',
        lastMessagePreview: label,
        updatedAt: createdAt,
        lastMessageAt: createdAt,
      });
    } catch {
      // The call log itself is persisted; the chat pill is best-effort.
    }
    if (conversationId === this.activeConversationId && !this.messages.some((m) => m.id === messageId)) {
      await this.appendPersistedMessage(messageId);
    }
    await this.refreshCallLogs();
    await this.refreshConversations();
  }

  async refreshCallLogs(): Promise<void> {
    if (this.vault === null) return;
    const logs = await this.vault.listCallLogs(100).catch(() => []);
    this.callLogs = logs.map((log) => ({
      ...log,
      title:
        this.conversations.find((c) => c.id === log.conversationId)?.title ??
        this.titleForPeerDevice(log.peerUserId) ??
        this.displayNameForUser(this.userIdForDevice(log.peerUserId)),
    }));
  }

  /** Call back a recent caller (Calls tab): open their chat, then call. */
  async startCallTo(peerHex: string, video: boolean): Promise<void> {
    await this.selectConversation(peerHex).catch(() => undefined);
    if (this.activeConversationId !== peerHex) return;
    if (video) {
      await this.startVideoCall();
    } else {
      await this.startVoiceCall();
    }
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
          this.messages = [...this.messages, toUiMessage(created, this.messageOwnContext())];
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
  /** Process a shared URL locally. Never rename or change trust on a repeat visit. */
  async openContactLink(link: string): Promise<void> {
    const vault = this.vault;
    const messaging = this.messaging;
    if (!vault || !messaging || this.phase !== 'ready') throw new Error('Vault unavailable.');
    const card = parseContactCard(link);
    const deviceIds = card.devices?.map((cert) => cert.deviceIdHex) ?? [card.deviceIdHex];
    if (card.userId === this.ownUserIdHex || deviceIds.includes(this.own?.deviceIdHex ?? '') ||
        this.ownDevices.some((device) => deviceIds.includes(device.deviceIdHex))) {
      throw new Error('This is your own contact link.');
    }
    if (new Set(deviceIds).size !== deviceIds.length) throw new Error('Duplicate device.');
    const directory = await vault.getDeviceDirectory();
    for (const id of deviceIds) {
      const cert = card.devices?.find((device) => device.deviceIdHex === id);
      const ed = cert?.deviceEd25519PublicKeyHex ?? card.ed25519PublicKeyHex;
      const x = cert?.deviceX25519PublicKeyHex ?? card.x25519PublicKeyHex;
      const owner = directory.users.find((user) => user.devices.some((d) => d.deviceIdHex === id));
      const known = owner?.devices.find((d) => d.deviceIdHex === id);
      if (known && (known.revoked || known.ed25519PublicKeyHex !== ed || known.x25519PublicKeyHex !== x ||
          (card.version === 2 && owner?.userIdHex !== card.userId))) {
        throw new Error('Conflicting device.');
      }
      const peer = await vault.getPeerDevice(id);
      if ((peer?.ed25519PubKeyHex && peer.ed25519PubKeyHex !== ed) ||
          this.conversations.some((c) => c.kind === 'group' && c.id === id)) {
        throw new Error('Conflicting identity.');
      }
    }
    const existing = this.conversations.find((c) => c.kind === 'direct' &&
      (c.id === card.deviceIdHex || (card.version === 2 && c.userIdHex === card.userId)));
    let id: string;
    if (existing && this.contacts.some((contact) => contact.peerUserId === existing.id)) {
      // Do not run putContact again, even when a different linked device shared the URL.
      if (card.devices && card.userEd25519PublicKeyHex) {
        await vault.importUserDevices({
          userIdHex: card.userId, userEd25519PublicKeyHex: card.userEd25519PublicKeyHex,
          certificates: card.devices, revocations: [],
        });
        await this.refreshConversations();
      }
      id = existing.id;
    } else {
      const contact = await messaging.addContactFromCard(card, card.displayName?.slice(0, 40));
      await this.refreshConversations();
      id = contact.peerUserId;
    }
    this.inspectorOpen = false;
    await this.selectConversation(id);
  }

  async addContactFromText(text: string, displayNameOverride?: string): Promise<string> {
    const card = parseContactCard(text);
    if (card.deviceIdHex === this.own?.deviceIdHex) {
      throw new Error('that is your own contact card');
    }
    const contact = await (this.messaging as MessagingService).addContactFromCard(card, displayNameOverride);
    await this.refreshConversations();
    return contact.peerUserId;
  }

  /** Rename the active direct contact locally (groups use signed member names). */
  async renameActiveContact(displayName: string): Promise<void> {
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null) return;
    if (this.activeConversation?.kind === 'group') {
      throw new Error('messaging: group names come from signed group metadata');
    }
    const name = displayName.trim().replace(/\s+/g, ' ').slice(0, 40);
    if (name.length === 0) throw new Error('choose a display name (1–40 characters)');
    await this.messaging.renameContact(peerHex, name);
    await this.refreshConversations();
  }

  async setActiveVerified(verified: boolean): Promise<void> {
    const peerHex = this.activeConversationId;
    if (peerHex === null || this.messaging === null) return;
    await this.messaging.setContactVerified(peerHex, verified);
    await this.refreshConversations();
  }

  backToList(): void {
    this.selection++;
    this.activeConversationId = null;
    this.inspectorOpen = false;
    this.activeSafetyDigits = null;
    this.messages = [];
    this.hasMoreOlder = false;
    this.chatOpenMobile = false;
  }

  toggleInspector(): void {
    this.inspectorOpen = !this.inspectorOpen;
  }

  /** Open the top-level photo lightbox for a message (Bug 3). */
  openLightbox(msg: UiMessage): void {
    this.lightboxMessage = msg;
  }

  closeLightbox(): void {
    this.lightboxMessage = null;
  }

  private closed = false;

  /**
   * Lifecycle teardown (also wired to pagehide/beforeunload in App):
   * stop transport/transfers/media AND shut the vault worker down so
   * its Web Lock + SQLite/OPFS handles release promptly instead of
   * lingering into the next page load (Bug 1 fix 1). Idempotent.
   */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.callManager?.close();
    this.fileTransfers?.close();
    this.transport?.close();
    const media = this.mediaClient as MediaImageProcessor & { close?: () => void };
    media?.close?.();
    const vault = this.vault;
    if (vault !== null && typeof vault.shutdown === 'function') {
      void vault.shutdown().catch(() => undefined);
    }
  }
}
