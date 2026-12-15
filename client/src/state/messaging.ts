/**
 * E2EE messaging service (Prompts 05/06/09).
 *
 * 1-to-1 sends fan out per verified device (multi-device directory,
 * Prompt 09): one ratchet ciphertext + frame per recipient device, plus
 * self-sync copies to the sender's own other devices. Group sends use
 * the same per-device ratchets with group payloads inside; group
 * metadata/control and device-directory updates travel as E2EE control
 * payloads on the same sessions (no server group state, §1 invariants).
 *
 * Sending: persist `queued` → (X3DH bootstrap on first message to a
 * device) → ratchet-encrypt in the vault worker → wrap envelope →
 * enqueue each encoded MSG_SEND frame in the encrypted outbox (keyed
 * `<midHex>:<deviceHex>`) → transmit when the socket is up (`sent`).
 * An outbox entry is removed only on that copy's forwarded MSG_ACK;
 * the message row flips to `delivered` on the first DELIVERED ack.
 *
 * Receiving: dedupe (by frame id, by relay-path candidate mid, then by
 * inner mid) → decrypt (creating the responder session from the outer
 * X3DH bootstrap on first contact) → resolve conversation (direct vs
 * group vs self-sync via the device directory) → persist. Only then
 * does the transport dispatch MSG_ACK.
 *
 * Inner payloads are JSON for structured kinds (text/group-text/
 * group-control/device-directory) and legacy raw UTF-8 text otherwise.
 * Resolved sender *user* always comes from the device directory keyed
 * by the relay-authenticated sender device — inner sender fields are
 * routing hints for self-sync/group addressing, never identity proof.
 */

import { bytesToHex, compareBytes, hexToBytes, utf8Encode } from '../crypto/bytes';
import type { SignedGroupMetadata } from '../crypto/group';
// Sodium-free planning/parsing only: importing crypto/group at runtime
// would pull libsodium into the main-thread bundle (AGENTS.md §1.3).
// Signature verification happens in the vault worker (putGroup/import).
import { buildFanOutPlan, parseSignedGroupMetadata, type FanOutDeviceRef } from '../crypto/groupPlan';
import type { DeviceCertificate, DeviceRevocation } from '../crypto/deviceLink';
import { buildEnvelope, parseEnvelope, type ParsedEnvelope, type X3dhBootstrap } from '../transport/envelope';
import { encodeMediaWire, parseMediaWire, type MediaHeaderMeta } from '../transport/mediaEnvelope';
import { decodeFrame } from '../protocol';
import type { DeliverEvent, DeliverResult, WsClient } from '../transport/wsClient';
import type { VaultClient } from '../workers/vaultClient';
import type { DeviceDirectoryView } from '../workers/vaultService';
import type { ContactCard } from './contactCard';

const MAX_PREVIEW_CHARS = 120;

/** Small-lane ceiling: media at/under this size may use the relay frame. */
export const SMALL_MEDIA_MAX_BYTES = 1800 * 1024;

export interface P2pMediaLane {
  sendMedia(peerDeviceIdHex: string, msgId: Uint8Array, outerEnvelope: Uint8Array): Promise<boolean>;
}

export interface SendMediaInput {
  peerDeviceIdHex: string;
  data: Uint8Array;
  meta: MediaHeaderMeta;
  thumbnail?: Uint8Array | null;
  idHex?: string;
  createdAt?: number;
  conversationId?: string;
  title?: string;
  /** Quote target message id (hex), carried inside the encrypted header. */
  replyToId?: string;
  /** Explicit sender display name override; defaults to the vault self-contact. */
  senderDisplayName?: string;
}

export interface SendGroupMediaInput extends Omit<SendMediaInput, 'peerDeviceIdHex' | 'conversationId' | 'meta'> {
  groupIdHex: string;
  group: SignedGroupMetadata;
  meta: MediaHeaderMeta;
}

export interface SendMediaResult {
  idHex: string;
  status: 'queued' | 'sent';
  mediaHash: string;
  placeholderHash: string | null;
  mode: 'relay' | 'p2p' | 'queued';
}

export interface SendGroupTextInput {
  groupIdHex: string;
  meta: SignedGroupMetadata;
  text: string;
  idHex?: string;
  createdAt?: number;
  title?: string;
  replyToId?: string;
  senderDisplayName?: string;
}

function formatDurationPreview(durationMs: number): string {
  const totalSec = Math.max(0, Math.round(durationMs / 1000));
  const m = Math.floor(totalSec / 60);
  const s = String(totalSec % 60).padStart(2, '0');
  return `${m}:${s}`;
}

function mediaPayloadFor(
  meta: MediaHeaderMeta,
  mediaHash: string,
  placeholderHash: string | null,
  sizeBytes: number,
): Record<string, unknown> {
  const base: Record<string, unknown> = {
    mediaHash,
    contentType: meta.contentType,
    sizeBytes,
  };
  switch (meta.kind) {
    case 'image':
      return {
        ...base,
        width: meta.width,
        height: meta.height,
        filename: meta.filename,
        placeholderHash,
        placeholderContentType: placeholderHash !== null ? 'image/jpeg' : null,
      };
    case 'voice':
      return { ...base, durationMs: meta.durationMs, peaks: meta.peaks };
    case 'file':
      return { ...base, filename: meta.filename };
  }
}

function mediaPreview(meta: MediaHeaderMeta): string {
  switch (meta.kind) {
    case 'image':
      return 'Photo';
    case 'voice':
      return `Voice note • ${formatDurationPreview(meta.durationMs)}`;
    case 'file':
      return meta.filename || 'File';
  }
}

export interface SendTextInput {
  peerDeviceIdHex: string;
  text: string;
  /** UI-allocated id (hex of the 16-byte MsgID) + timestamp for optimistic render. */
  idHex?: string;
  createdAt?: number;
  conversationId?: string;
  title?: string;
  /** Quote target message id (hex), carried inside the encrypted inner payload. */
  replyToId?: string;
  /** Explicit sender display name override; defaults to the vault self-contact. */
  senderDisplayName?: string;
}

/** Sanitize a peer-claimed display name from an encrypted envelope (hint only, never identity proof). */
export function sanitizeSenderDisplayName(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const name = value.trim().replace(/\s+/g, ' ').slice(0, 40).trim();
  if (name.length === 0) return undefined;
  if (/^dev_[0-9a-fA-F]{4}…/.test(name)) return undefined;
  return name;
}

/** Validate a reply target id from an encrypted payload (16-byte hex). */
export function sanitizeReplyToId(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  return /^[0-9a-fA-F]{32}$/.test(value) ? value.toLowerCase() : undefined;
}

export interface SendTextResult {
  idHex: string;
  status: 'queued' | 'sent';
}

export interface MessagingOptions {
  randomBytes?: (n: number) => Uint8Array;
  now?: () => number;
}

function random16(): Uint8Array {
  const out = new Uint8Array(16);
  globalThis.crypto.getRandomValues(out);
  return out;
}

// --- inner payloads -----------------------------------------------------------

type GroupDirectory = Parameters<VaultClient['importUserDevices']>[0];

type InnerPayload =
  | {
      kind: 'text';
      text: string;
      midHex: string;
      senderUserIdHex?: string;
      senderDeviceIdHex: string;
      peerUserIdHex?: string;
      senderDisplayName?: string;
      replyToId?: string;
    }
  | {
      kind: 'group-text';
      groupIdHex: string;
      epoch: number;
      midHex: string;
      senderUserIdHex: string;
      senderDeviceIdHex: string;
      text: string;
      senderDisplayName?: string;
      replyToId?: string;
    }
  | { kind: 'group-control'; meta: SignedGroupMetadata; directories?: GroupDirectory[] }
  | {
      kind: 'device-directory';
      userIdHex: string;
      userEd25519PublicKeyHex: string;
      certificates: DeviceCertificate[];
      revocations: DeviceRevocation[];
    };

function parseInnerPayload(plaintext: Uint8Array): InnerPayload | { kind: 'legacy'; text: string } | { kind: 'invalid' } {
  let raw: string;
  try {
    raw = new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
  } catch {
    return { kind: 'invalid' };
  }
  if (!raw.startsWith('{')) return { kind: 'legacy', text: raw };
  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return { kind: 'legacy', text: raw };
  }
  const kind = obj['kind'];
  const str = (key: string): string | null => (typeof obj[key] === 'string' ? (obj[key] as string) : null);
  if (kind === 'text') {
    const text = str('text');
    const midHex = str('midHex');
    const senderDeviceIdHex = str('senderDeviceIdHex');
    if (text === null || midHex === null || senderDeviceIdHex === null) return { kind: 'invalid' };
    const senderDisplayName = sanitizeSenderDisplayName(obj['senderDisplayName']);
    const replyToId = sanitizeReplyToId(obj['replyToId']);
    return {
      kind: 'text',
      text,
      midHex,
      senderDeviceIdHex,
      ...(str('senderUserIdHex') !== null ? { senderUserIdHex: str('senderUserIdHex') as string } : {}),
      ...(str('peerUserIdHex') !== null ? { peerUserIdHex: str('peerUserIdHex') as string } : {}),
      ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
      ...(replyToId !== undefined ? { replyToId } : {}),
    };
  }
  if (kind === 'group-text') {
    const groupIdHex = str('groupIdHex');
    const midHex = str('midHex');
    const senderUserIdHex = str('senderUserIdHex');
    const senderDeviceIdHex = str('senderDeviceIdHex');
    const text = str('text');
    const epoch = obj['epoch'];
    if (groupIdHex === null || midHex === null || senderUserIdHex === null || senderDeviceIdHex === null ||
      text === null || typeof epoch !== 'number') {
      return { kind: 'invalid' };
    }
    const senderDisplayName = sanitizeSenderDisplayName(obj['senderDisplayName']);
    const replyToId = sanitizeReplyToId(obj['replyToId']);
    return {
      kind: 'group-text', groupIdHex, epoch, midHex, senderUserIdHex, senderDeviceIdHex, text,
      ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
      ...(replyToId !== undefined ? { replyToId } : {}),
    };
  }
  if (kind === 'group-control') {
    try {
      const meta = parseSignedGroupMetadata(obj['meta']);
      const directories: GroupDirectory[] = [];
      // Optional for compatibility with previously queued controls. The worker
      // verifies the user key, device certificates and revocations on import.
      const entries: unknown = obj['directories'];
      if (Array.isArray(entries) && entries.length <= meta.members.length) {
        for (const entry of entries as unknown[]) {
          if (!entry || typeof entry !== 'object') continue;
          const d = entry as Record<string, unknown>;
          if (typeof d['userIdHex'] !== 'string' || typeof d['userEd25519PublicKeyHex'] !== 'string' ||
              !Array.isArray(d['certificates']) || !Array.isArray(d['revocations']) ||
              !meta.members.some((member) => member.userIdHex === d['userIdHex'])) continue;
          directories.push({
            userIdHex: d['userIdHex'], userEd25519PublicKeyHex: d['userEd25519PublicKeyHex'],
            certificates: d['certificates'] as DeviceCertificate[],
            revocations: d['revocations'] as DeviceRevocation[],
          });
        }
      }
      return { kind: 'group-control', meta, directories };
    } catch {
      return { kind: 'invalid' };
    }
  }
  if (kind === 'device-directory') {
    const userIdHex = str('userIdHex');
    const userEd25519PublicKeyHex = str('userEd25519PublicKeyHex');
    if (userIdHex === null || userEd25519PublicKeyHex === null || !Array.isArray(obj['certificates'])) {
      return { kind: 'invalid' };
    }
    // Certificates/revocations are strictly validated by the vault import.
    return {
      kind: 'device-directory',
      userIdHex,
      userEd25519PublicKeyHex,
      certificates: obj['certificates'] as DeviceCertificate[],
      revocations: Array.isArray(obj['revocations']) ? (obj['revocations'] as DeviceRevocation[]) : [],
    };
  }
  return { kind: 'legacy', text: raw };
}

export class MessagingService {
  /** Optional P2P fast lane for small media, wired by the store (Prompt 06). */
  p2pMediaLane: P2pMediaLane | null = null;
  /** Set by the store: is this conversation currently open (unread policy)? */
  activeConversationChecker: ((conversationId: string) => boolean) | null = null;
  /** Set by the store: a message was just persisted (row id + conversation). */
  onPersisted: ((info: { messageIdHex: string; conversationIdHex: string; senderDeviceIdHex: string }) => void) | null = null;

  private readonly vault: VaultClient;
  private readonly transport: WsClient;
  private readonly randomBytes: (n: number) => Uint8Array;
  private readonly now: () => number;
  private ownDeviceIdHex: string | null = null;
  private ownDeviceId: Uint8Array | null = null;
  private ownUserIdHex: string | null = null;

  constructor(vault: VaultClient, transport: WsClient, options: MessagingOptions = {}) {
    this.vault = vault;
    this.transport = transport;
    this.randomBytes = options.randomBytes ?? random16;
    this.now = options.now ?? (() => Date.now());
  }

  /** Load (and cache) own public identity. Call after vault init/identity. */
  async init(): Promise<{ deviceIdHex: string }> {
    const identity = await this.vault.loadIdentityPublic();
    if (identity === null) {
      throw new Error('messaging: identity not initialized');
    }
    this.ownDeviceIdHex = identity.deviceIdHex;
    this.ownDeviceId = hexToBytes(identity.deviceIdHex);
    try {
      const user = await this.vault.ensureUserIdentity();
      this.ownUserIdHex = user.userIdHex;
    } catch {
      try {
        const user = await this.vault.getUserIdentityPublic();
        this.ownUserIdHex = user?.userIdHex ?? null;
      } catch {
        this.ownUserIdHex = null;
      }
    }
    return { deviceIdHex: identity.deviceIdHex };
  }

  get ownDeviceIdHexValue(): string | null {
    return this.ownDeviceIdHex;
  }

  get ownUserIdHexValue(): string | null {
    return this.ownUserIdHex;
  }

  async hasSession(peerDeviceIdHex: string): Promise<boolean> {
    const peer = await this.vault.getPeerDevice(peerDeviceIdHex);
    return peer?.hasSession ?? false;
  }

  /**
   * Ordered call-target DeviceIDs for a direct peer (Fix 1): the
   * conversation's primary device plus every other certified,
   * non-revoked device of that user — devices we already hold a ratchet
   * session with first (primary first among those), then the rest.
   * Callers must pass a DEVICE id (never a UserID): a UserID here simply
   * yields no session/bundle match and the real devices still follow.
   */
  async resolveCallTargetDeviceIds(
    primaryDeviceIdHex: string,
    userIdHex?: string | null,
  ): Promise<string[]> {
    const directory = await this.loadDirectory().catch(() => null);
    const primary = primaryDeviceIdHex.toLowerCase();
    const userId = (userIdHex ?? (directory !== null ? this.resolveUserForDevice(primary, directory) : primary)).toLowerCase();
    const candidates: string[] = [];
    const seen = new Set<string>();
    const pushCandidate = (deviceIdHex: string): void => {
      const d = deviceIdHex.toLowerCase();
      if (d.length === 0 || seen.has(d)) return;
      seen.add(d);
      candidates.push(d);
    };
    pushCandidate(primary);
    if (directory !== null) {
      for (const d of this.devicesForUser(userId, directory)) pushCandidate(d);
    }
    const own = directory !== null ? this.ownDeviceIds(directory) : new Set<string>();
    if (this.ownDeviceIdHex !== null) own.add(this.ownDeviceIdHex.toLowerCase());
    const reachable = candidates.filter((d) => !own.has(d));
    const ordered = reachable.length > 0 ? reachable : candidates;
    const withSession: string[] = [];
    const withoutSession: string[] = [];
    for (const d of ordered) {
      const has = await this.hasSession(d).catch(() => false);
      (has ? withSession : withoutSession).push(d);
    }
    return [...withSession, ...withoutSession];
  }

  /**
   * Try to establish (or reuse) a ratchet session with a call target
   * device. Returns false when the device has no fetchable prekey
   * bundle (offline since relay restart / unknown device) so callers
   * can fall through to the peer's other devices.
   */
  async tryEnsureCallSession(peerDeviceIdHex: string): Promise<boolean> {
    try {
      await this.ensureSession(peerDeviceIdHex.toLowerCase());
      return true;
    } catch {
      return false;
    }
  }

  // --- directory resolution (Prompt 09) ---------------------------------------

  private async loadDirectory(): Promise<DeviceDirectoryView> {
    try {
      return await this.vault.getDeviceDirectory();
    } catch {
      return { ownUserIdHex: this.ownUserIdHex, hasOwnUserPrivateKey: false, users: [] };
    }
  }

  // Older groups can name a direct contact by its device ID. A missing
  // directory alone is never evidence that an arbitrary user ID is routable.
  private async groupRoutes(ids: string[], dir: DeviceDirectoryView): Promise<Map<string, FanOutDeviceRef[]>> {
    const map = new Map<string, FanOutDeviceRef[]>();
    for (const user of dir.users) {
      map.set(user.userIdHex.toLowerCase(), user.devices.map((d) => ({
        userIdHex: user.userIdHex,
        deviceIdHex: d.deviceIdHex,
        revoked: d.revoked,
      })));
    }
    for (const id of ids) {
      if (map.has(id)) continue;
      const owner = dir.users.find((user) => user.devices.some((d) => d.deviceIdHex === id));
      if (owner) {
        // A device-ID membership covers only that exact device, even after
        // learning its owner's directory. Never expand it to linked devices.
        const device = owner.devices.find((d) => d.deviceIdHex === id);
        if (device && !device.revoked) map.set(id, [{ userIdHex: id, deviceIdHex: id }]);
        continue;
      }
      if (dir.users.some((u) => u.revocations.some((rev) => rev.deviceIdHex === id))) continue;
      const peer = await this.vault.getPeerDevice(id);
      if (peer?.hasSession || peer?.ed25519PubKeyHex) {
        map.set(id, [{ userIdHex: id, deviceIdHex: id }]);
      }
    }
    return map;
  }

  private groupSender(meta: SignedGroupMetadata, device: string, directory: DeviceDirectoryView) {
    if (directory.users.some((user) => user.devices.some((d) => d.deviceIdHex === device && d.revoked))) return;
    const user = this.resolveUserForDevice(device, directory);
    return meta.members.find((member) => member.userIdHex === user || member.userIdHex === device);
  }

  private resolveUserForDevice(deviceIdHex: string, dir: DeviceDirectoryView): string {
    const device = deviceIdHex.toLowerCase();
    for (const user of dir.users) {
      if (user.devices.some((d) => d.deviceIdHex.toLowerCase() === device)) {
        return user.userIdHex.toLowerCase();
      }
    }
    return device;
  }

  private devicesForUser(userIdHex: string, dir: DeviceDirectoryView): string[] {
    const entry = dir.users.find((u) => u.userIdHex.toLowerCase() === userIdHex.toLowerCase());
    if (entry === undefined) return [];
    return entry.devices.filter((d) => !d.revoked).map((d) => d.deviceIdHex.toLowerCase());
  }

  private ownUserId(dir: DeviceDirectoryView): string | null {
    return dir.ownUserIdHex?.toLowerCase() ?? this.ownUserIdHex;
  }

  private ownDeviceIds(dir: DeviceDirectoryView): Set<string> {
    const own = this.ownUserId(dir);
    if (own === null) {
      return this.ownDeviceIdHex !== null ? new Set([this.ownDeviceIdHex.toLowerCase()]) : new Set();
    }
    return new Set(this.devicesForUser(own, dir));
  }

  private async primaryDeviceForUser(
    userIdHex: string,
    dir: DeviceDirectoryView,
    fallbackDeviceHex: string,
  ): Promise<string> {
    const contacts = await this.vault.listContacts().catch(() => []);
    const contact = contacts.find(
      (c) => this.resolveUserForDevice(c.peerUserId, dir) === userIdHex.toLowerCase(),
    );
    if (contact !== undefined) return contact.peerUserId;
    const devices = this.devicesForUser(userIdHex, dir);
    return devices[0] ?? fallbackDeviceHex;
  }

  /**
   * Deterministic per-recipient frame MsgID: mid XOR recipientDeviceId.
   * Unique per (mid, recipient) without hashing, and invertible by the
   * receiver (who knows its own device id) for pre-decrypt dedupe.
   */
  private frameIdFor(midHex: string, recipientDeviceIdHex: string): Uint8Array {
    const mid = hexToBytes(midHex);
    const device = hexToBytes(recipientDeviceIdHex);
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      out[i] = (mid[i] ?? 0) ^ (device[i] ?? 0);
    }
    return out;
  }

  private candidateMidForFrame(frameIdHex: string): string | null {
    if (this.ownDeviceId === null) return null;
    const frameId = hexToBytes(frameIdHex);
    const out = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      out[i] = (frameId[i] ?? 0) ^ (this.ownDeviceId[i] ?? 0);
    }
    return bytesToHex(out);
  }

  /**
   * Ensure a ratchet session exists for `peerDeviceIdHex`. Returns the
   * X3DH bootstrap to embed when this call created the session, else null.
   * When a directory is available, fetched bundles must match the
   * certified device keys (bundle substitution fails closed).
   */
  async ensureSession(peerDeviceIdHex: string, directory?: DeviceDirectoryView): Promise<X3dhBootstrap | null> {
    if (await this.hasSession(peerDeviceIdHex)) {
      return null;
    }
    const bundle = await this.transport.fetchPreKeyBundle(peerDeviceIdHex);
    const pinned = await this.vault.getPeerDevice(peerDeviceIdHex);
    if (pinned?.ed25519PubKeyHex && pinned.ed25519PubKeyHex !== bytesToHex(bundle.identityEd25519PubKey)) {
      throw new Error('messaging: peer identity has changed');
    }
    const dir = directory ?? (await this.loadDirectory().catch(() => undefined));
    if (dir !== undefined) {
      for (const user of dir.users) {
        const cert = user.devices.find((d) => d.deviceIdHex.toLowerCase() === peerDeviceIdHex.toLowerCase());
        if (cert !== undefined && !cert.revoked) {
          const edOk = cert.ed25519PublicKeyHex.toLowerCase() === bytesToHex(bundle.identityEd25519PubKey);
          const xOk = cert.x25519PublicKeyHex.toLowerCase() === bytesToHex(bundle.identityX25519PubKey);
          if (!edOk || !xOk) {
            throw new Error('messaging: peer bundle does not match certified device keys');
          }
        }
      }
    }
    const initiated = await this.vault.initiateSession({
      peerDeviceIdHex,
      peerBundle: {
        identityEd25519PublicKeyHex: bytesToHex(bundle.identityEd25519PubKey),
        identityX25519PublicKeyHex: bytesToHex(bundle.identityX25519PubKey),
        signedPreKeyPublicKeyHex: bytesToHex(bundle.signedPreKeyPubKey),
        signedPreKeySignatureHex: bytesToHex(bundle.signedPreKeySignature),
        oneTimePreKey: (bundle.oneTimePreKeys[0] !== undefined)
          ? {
              keyIdHex: bytesToHex(bundle.oneTimePreKeys[0].keyId),
              publicKeyHex: bytesToHex(bundle.oneTimePreKeys[0].pubKey),
            }
          : null,
      },
    });
    const own = await this.vault.loadIdentityPublic();
    if (own === null) {
      throw new Error('messaging: identity not initialized');
    }
    return {
      ephemeralPublicKey: hexToBytes(initiated.ephemeralPublicKeyHex),
      initiatorX25519PublicKey: hexToBytes(own.x25519PublicKeyHex),
      initiatorEd25519PublicKey: hexToBytes(own.ed25519PublicKeyHex),
      oneTimePreKeyId: initiated.usedOneTimePreKeyIdHex === null
        ? null
        : hexToBytes(initiated.usedOneTimePreKeyIdHex),
    };
  }

  /**
   * Own display name for encrypted envelopes: explicit override wins,
   * otherwise the vault self-contact (set at onboarding / link install).
   * The name only travels ratchet-encrypted; receivers treat it as a
   * display hint for placeholder contacts, never as identity proof.
   */
  private async resolveOwnDisplayName(explicit?: string): Promise<string | undefined> {
    const fromExplicit = sanitizeSenderDisplayName(explicit);
    if (fromExplicit !== undefined) return fromExplicit;
    if (this.ownDeviceIdHex === null) return undefined;
    try {
      const self = await this.vault.getContact(this.ownDeviceIdHex);
      return sanitizeSenderDisplayName(self?.displayName);
    } catch {
      return undefined;
    }
  }

  /** Rename a contact locally (preserving verified + safety number). */
  async renameContact(peerUserId: string, displayName: string): Promise<void> {
    const name = displayName.trim().replace(/\s+/g, ' ').slice(0, 40);
    if (name.length === 0) throw new Error('messaging: display name is empty');
    const contact = await this.vault.getContact(peerUserId).catch(() => null);
    await this.vault.putContact({
      peerUserId,
      displayName: name,
      verified: contact?.verified ?? false,
      safetyNumber: contact?.safetyNumber ?? null,
    });
    await this.vault.upsertConversation({ id: peerUserId, kind: 'direct', title: name }).catch(() => undefined);
  }

  private async requireOwn(): Promise<{ ownDeviceId: Uint8Array; ownHex: string }> {
    if (this.ownDeviceId === null || this.ownDeviceIdHex === null) {
      await this.init();
    }
    return { ownDeviceId: this.ownDeviceId as Uint8Array, ownHex: this.ownDeviceIdHex as string };
  }

  /** Encrypt+frame+outbox+transmit one inner payload to one device. Throws on failure. */
  private async sendToDevice(input: {
    recipientDeviceIdHex: string;
    isSelfSync: boolean;
    inner: InnerPayload;
    midHex: string;
    conversationId: string;
    directory: DeviceDirectoryView;
    ownDeviceId: Uint8Array;
  }): Promise<boolean> {
    const bootstrap = await this.ensureSession(input.recipientDeviceIdHex, input.directory);
    const ratchetEnvelope = await this.vault.encryptMessage(
      input.recipientDeviceIdHex,
      utf8Encode(JSON.stringify(input.inner)),
    );
    const envelope = buildEnvelope(bootstrap, ratchetEnvelope);
    const frame = this.transport.buildMsgSendFrame({
      msgId: this.frameIdFor(input.midHex, input.recipientDeviceIdHex),
      targetDeviceId: hexToBytes(input.recipientDeviceIdHex),
      senderDeviceId: input.ownDeviceId,
      envelope,
    });
    await this.vault.enqueueOutbox(`${input.midHex}:${input.recipientDeviceIdHex.toLowerCase()}`, frame, input.conversationId);
    return this.transport.sendFrameBytes(frame);
  }

  /** Send one text message (fan-out to the peer user's devices + self-sync). */
  async sendText(input: SendTextInput): Promise<SendTextResult> {
    const { ownDeviceId, ownHex } = await this.requireOwn();
    const text = input.text;
    if (text.trim().length === 0) {
      throw new Error('messaging: empty message');
    }
    const midHex = input.idHex ?? bytesToHex(this.randomBytes(16));
    const createdAt = input.createdAt ?? this.now();
    const conversationId = input.conversationId ?? input.peerDeviceIdHex;
    const replyToId = sanitizeReplyToId(input.replyToId);
    const senderDisplayName = await this.resolveOwnDisplayName(input.senderDisplayName);

    const directory = await this.loadDirectory();
    const ownUser = this.ownUserId(directory);
    const peerUser = this.resolveUserForDevice(input.peerDeviceIdHex, directory);
    let peerDevices = this.devicesForUser(peerUser, directory);
    if (peerDevices.length === 0) peerDevices = [input.peerDeviceIdHex.toLowerCase()];
    const ownDevices = ownUser !== null ? this.devicesForUser(ownUser, directory) : [];
    const recipients: Array<{ deviceIdHex: string; isSelfSync: boolean }> = [];
    const seen = new Set<string>();
    for (const deviceIdHex of peerDevices) {
      if (deviceIdHex === ownHex.toLowerCase() || seen.has(deviceIdHex)) continue;
      seen.add(deviceIdHex);
      recipients.push({ deviceIdHex, isSelfSync: false });
    }
    for (const deviceIdHex of ownDevices) {
      if (deviceIdHex === ownHex.toLowerCase() || seen.has(deviceIdHex)) continue;
      seen.add(deviceIdHex);
      recipients.push({ deviceIdHex, isSelfSync: true });
    }

    // 1) Persist `queued` before anything leaves the device.
    await this.vault.putMessage({
      id: midHex,
      conversationId,
      senderDeviceIdHex: ownHex,
      createdAt,
      status: 'queued',
      kind: 'text',
      payload: {
        text,
        midHex,
        senderUserIdHex: ownUser ?? peerUser,
        senderDeviceIdHex: ownHex,
        peerUserIdHex: peerUser,
        ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
        ...(replyToId !== undefined ? { replyToId } : {}),
      },
    });
    try {
      await this.vault.upsertConversation({
        id: conversationId,
        kind: 'direct',
        ...(input.title !== undefined ? { title: input.title } : {}),
        lastMessagePreview: text.slice(0, MAX_PREVIEW_CHARS),
        unreadCount: 0,
        updatedAt: createdAt,
        lastMessageAt: createdAt,
      });
    } catch {
      // Preview bookkeeping must not block the send path.
    }

    let sentAny = false;
    let successAny = false;
    let lastError: unknown = null;
    for (const recipient of recipients) {
      try {
        const inner: InnerPayload = {
          kind: 'text',
          text,
          midHex,
          ...(ownUser !== null ? { senderUserIdHex: ownUser } : {}),
          senderDeviceIdHex: ownHex,
          peerUserIdHex: peerUser,
          ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
          ...(replyToId !== undefined ? { replyToId } : {}),
        };
        const sent = await this.sendToDevice({
          recipientDeviceIdHex: recipient.deviceIdHex,
          isSelfSync: recipient.isSelfSync,
          inner,
          midHex,
          conversationId,
          directory,
          ownDeviceId,
        });
        successAny = true;
        if (sent) sentAny = true;
      } catch (error) {
        lastError = error;
      }
    }
    if (!successAny) {
      await this.vault.updateMessageStatus(midHex, 'failed').catch(() => undefined);
      throw lastError instanceof Error ? lastError : new Error('messaging: send failed');
    }
    if (sentAny) {
      await this.vault.updateMessageStatus(midHex, 'sent').catch(() => undefined);
      return { idHex: midHex, status: 'sent' };
    }
    return { idHex: midHex, status: 'queued' };
  }

  /**
   * Small-lane media send (Prompt 06 + fan-out): per-recipient fresh
   * per-file keys, P2P fast lane attempted only for the primary peer
   * device, relay frames enqueued for every recipient (offline-safe,
   * receiver dedupes by mid).
   */
  async sendMedia(input: SendMediaInput): Promise<SendMediaResult> {
    const { ownDeviceId, ownHex } = await this.requireOwn();
    if (input.data.length > SMALL_MEDIA_MAX_BYTES) {
      throw new Error('messaging: media exceeds the small-lane limit');
    }
    const midHex = input.idHex ?? bytesToHex(this.randomBytes(16));
    const createdAt = input.createdAt ?? this.now();
    const conversationId = input.conversationId ?? input.peerDeviceIdHex;
    const meta = input.meta;
    const thumbnail = input.thumbnail ?? null;
    const replyToId = sanitizeReplyToId(input.replyToId);
    const senderDisplayName = await this.resolveOwnDisplayName(input.senderDisplayName);

    const directory = await this.loadDirectory();
    const ownUser = this.ownUserId(directory);
    const peerUser = this.resolveUserForDevice(input.peerDeviceIdHex, directory);
    let peerDevices = this.devicesForUser(peerUser, directory);
    if (peerDevices.length === 0) peerDevices = [input.peerDeviceIdHex.toLowerCase()];
    const ownDevices = ownUser !== null ? this.devicesForUser(ownUser, directory) : [];
    const recipients: Array<{ deviceIdHex: string; isSelfSync: boolean }> = [];
    const seen = new Set<string>();
    for (const deviceIdHex of peerDevices) {
      if (deviceIdHex === ownHex.toLowerCase() || seen.has(deviceIdHex)) continue;
      seen.add(deviceIdHex);
      recipients.push({ deviceIdHex, isSelfSync: false });
    }
    for (const deviceIdHex of ownDevices) {
      if (deviceIdHex === ownHex.toLowerCase() || seen.has(deviceIdHex)) continue;
      seen.add(deviceIdHex);
      recipients.push({ deviceIdHex, isSelfSync: true });
    }

    const stored = await this.vault.mediaPut(input.data);
    const placeholderHash = thumbnail !== null ? (await this.vault.mediaPut(thumbnail)).hashHex : null;
    const routing: MediaHeaderMeta = {
      ...meta,
      ...(ownUser !== null ? { senderUserIdHex: ownUser } : {}),
      peerUserIdHex: peerUser,
      midHex,
      ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
      ...(replyToId !== undefined ? { replyToIdHex: replyToId } : {}),
    };
    const payload = {
      ...mediaPayloadFor(meta, stored.hashHex, placeholderHash, input.data.length),
      midHex,
      senderDeviceIdHex: ownHex,
      ...(ownUser !== null ? { senderUserIdHex: ownUser } : {}),
      peerUserIdHex: peerUser,
      ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
      ...(replyToId !== undefined ? { replyToId } : {}),
    };
    await this.vault.putMessage({
      id: midHex,
      conversationId,
      senderDeviceIdHex: ownHex,
      createdAt,
      status: 'queued',
      kind: meta.kind,
      payload,
    });
    try {
      await this.vault.upsertConversation({
        id: conversationId,
        kind: 'direct',
        ...(input.title !== undefined ? { title: input.title } : {}),
        lastMessagePreview: mediaPreview(meta),
        unreadCount: 0,
        updatedAt: createdAt,
        lastMessageAt: createdAt,
      });
    } catch {
      // Preview bookkeeping must not block the send path.
    }

    let sentAny = false;
    let successAny = false;
    let primaryMode: SendMediaResult['mode'] = 'queued';
    let lastError: unknown = null;
    for (const recipient of recipients) {
      const isPrimary = recipient.deviceIdHex === input.peerDeviceIdHex.toLowerCase();
      try {
        const bootstrap = await this.ensureSession(recipient.deviceIdHex, directory);
        const encrypted = await this.vault.encryptMediaMessage(recipient.deviceIdHex, input.data, routing, thumbnail);
        const wire = encodeMediaWire(encrypted.headerEnvelope, encrypted.chunks);
        const outer = buildEnvelope(bootstrap, wire, { media: true });
        const frame = this.transport.buildMsgSendFrame({
          msgId: this.frameIdFor(midHex, recipient.deviceIdHex),
          targetDeviceId: hexToBytes(recipient.deviceIdHex),
          senderDeviceId: ownDeviceId,
          envelope: outer,
        });
        await this.vault.enqueueOutbox(`${midHex}:${recipient.deviceIdHex}`, frame, conversationId);
        successAny = true;
        let viaP2p = false;
        if (isPrimary && this.p2pMediaLane !== null) {
          viaP2p = await this.p2pMediaLane.sendMedia(recipient.deviceIdHex, hexToBytes(midHex), outer).catch(() => false);
        }
        if (viaP2p) {
          sentAny = true;
          if (isPrimary) primaryMode = 'p2p';
          continue;
        }
        if (this.transport.sendFrameBytes(frame)) {
          sentAny = true;
          if (isPrimary) primaryMode = 'relay';
        }
      } catch (error) {
        lastError = error;
      }
    }
    if (!successAny) {
      await this.vault.updateMessageStatus(midHex, 'failed').catch(() => undefined);
      throw lastError instanceof Error ? lastError : new Error('messaging: media send failed');
    }
    if (sentAny) {
      await this.vault.updateMessageStatus(midHex, 'sent').catch(() => undefined);
      return { idHex: midHex, status: 'sent', mediaHash: stored.hashHex, placeholderHash, mode: primaryMode };
    }
    return { idHex: midHex, status: 'queued', mediaHash: stored.hashHex, placeholderHash, mode: 'queued' };
  }

  // --- groups (Prompt 09) -------------------------------------------------------

  /** Send a group text via client-side fan-out over per-device ratchets. */
  async sendGroupText(input: SendGroupTextInput): Promise<SendTextResult> {
    const { ownDeviceId, ownHex } = await this.requireOwn();
    if (input.text.trim().length === 0) throw new Error('messaging: empty message');
    const midHex = input.idHex ?? bytesToHex(this.randomBytes(16));
    const createdAt = input.createdAt ?? this.now();
    const replyToId = sanitizeReplyToId(input.replyToId);
    const senderDisplayName = await this.resolveOwnDisplayName(input.senderDisplayName);
    const directory = await this.vault.getDeviceDirectory();
    const ownUser = this.ownUserId(directory);
    const routes = await this.groupRoutes(input.meta.members.map((m) => m.userIdHex), directory);
    const plan = buildFanOutPlan(input.meta, routes, ownUser ?? '', ownHex);
    await this.vault.putMessage({
      id: midHex,
      conversationId: input.groupIdHex,
      senderDeviceIdHex: ownHex,
      createdAt,
      status: 'queued',
      kind: 'text',
      payload: {
        text: input.text,
        groupIdHex: input.groupIdHex,
        epoch: input.meta.epoch,
        midHex,
        senderUserIdHex: ownUser ?? ownHex,
        senderDeviceIdHex: ownHex,
        ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
        ...(replyToId !== undefined ? { replyToId } : {}),
      },
    });
    try {
      await this.vault.upsertConversation({
        id: input.groupIdHex,
        kind: 'group',
        title: input.title ?? input.meta.name,
        lastMessagePreview: input.text.slice(0, MAX_PREVIEW_CHARS),
        unreadCount: 0,
        updatedAt: createdAt,
        lastMessageAt: createdAt,
      });
    } catch { /* preview bookkeeping only */ }

    let sentAny = false;
    let successAny = false;
    let lastError: unknown = null;
    for (const recipient of plan) {
      try {
        const inner: InnerPayload = {
          kind: 'group-text',
          groupIdHex: input.groupIdHex,
          epoch: input.meta.epoch,
          midHex,
          senderUserIdHex: ownUser ?? ownHex,
          senderDeviceIdHex: ownHex,
          text: input.text,
          ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
          ...(replyToId !== undefined ? { replyToId } : {}),
        };
        const sent = await this.sendToDevice({
          recipientDeviceIdHex: recipient.deviceIdHex,
          isSelfSync: recipient.isSelfSync,
          inner,
          midHex,
          conversationId: input.groupIdHex,
          directory,
          ownDeviceId,
        });
        successAny = true;
        if (sent) sentAny = true;
      } catch (error) {
        lastError = error;
      }
    }
    if (plan.length > 0 && !successAny) {
      await this.vault.updateMessageStatus(midHex, 'failed').catch(() => undefined);
      throw lastError instanceof Error ? lastError : new Error('messaging: group send failed');
    }
    if (sentAny) {
      await this.vault.updateMessageStatus(midHex, 'sent').catch(() => undefined);
      return { idHex: midHex, status: 'sent' };
    }
    return { idHex: midHex, status: 'queued' };
  }

  /** Group small-lane media (image/voice/small file) via fan-out. */
  async sendGroupMedia(input: SendGroupMediaInput): Promise<SendMediaResult> {
    const { ownDeviceId, ownHex } = await this.requireOwn();
    if (input.data.length > SMALL_MEDIA_MAX_BYTES) {
      throw new Error('messaging: media exceeds the small-lane limit');
    }
    const midHex = input.idHex ?? bytesToHex(this.randomBytes(16));
    const createdAt = input.createdAt ?? this.now();
    const meta = input.meta;
    const thumbnail = input.thumbnail ?? null;
    const replyToId = sanitizeReplyToId(input.replyToId);
    const senderDisplayName = await this.resolveOwnDisplayName(input.senderDisplayName);
    const directory = await this.vault.getDeviceDirectory();
    const ownUser = this.ownUserId(directory);
    const routes = await this.groupRoutes(input.group.members.map((m) => m.userIdHex), directory);
    const plan = buildFanOutPlan(input.group, routes, ownUser ?? '', ownHex);

    const stored = await this.vault.mediaPut(input.data);
    const placeholderHash = thumbnail !== null ? (await this.vault.mediaPut(thumbnail)).hashHex : null;
    const routing: MediaHeaderMeta = {
      ...meta,
      groupIdHex: input.groupIdHex,
      ...(ownUser !== null ? { senderUserIdHex: ownUser } : {}),
      midHex,
      ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
      ...(replyToId !== undefined ? { replyToIdHex: replyToId } : {}),
    };
    await this.vault.putMessage({
      id: midHex,
      conversationId: input.groupIdHex,
      senderDeviceIdHex: ownHex,
      createdAt,
      status: 'queued',
      kind: meta.kind,
      payload: {
        ...mediaPayloadFor(meta, stored.hashHex, placeholderHash, input.data.length),
        groupIdHex: input.groupIdHex,
        midHex,
        senderDeviceIdHex: ownHex,
        ...(ownUser !== null ? { senderUserIdHex: ownUser } : {}),
        ...(senderDisplayName !== undefined ? { senderDisplayName } : {}),
        ...(replyToId !== undefined ? { replyToId } : {}),
      },
    });
    try {
      await this.vault.upsertConversation({
        id: input.groupIdHex,
        kind: 'group',
        title: input.title ?? input.group.name,
        lastMessagePreview: mediaPreview(meta),
        unreadCount: 0,
        updatedAt: createdAt,
        lastMessageAt: createdAt,
      });
    } catch { /* preview bookkeeping only */ }

    let sentAny = false;
    let successAny = false;
    let lastError: unknown = null;
    for (const recipient of plan) {
      try {
        const bootstrap = await this.ensureSession(recipient.deviceIdHex, directory);
        const encrypted = await this.vault.encryptMediaMessage(recipient.deviceIdHex, input.data, routing, thumbnail);
        const wire = encodeMediaWire(encrypted.headerEnvelope, encrypted.chunks);
        const outer = buildEnvelope(bootstrap, wire, { media: true });
        const frame = this.transport.buildMsgSendFrame({
          msgId: this.frameIdFor(midHex, recipient.deviceIdHex),
          targetDeviceId: hexToBytes(recipient.deviceIdHex),
          senderDeviceId: ownDeviceId,
          envelope: outer,
        });
        await this.vault.enqueueOutbox(`${midHex}:${recipient.deviceIdHex}`, frame, input.groupIdHex);
        successAny = true;
        if (this.transport.sendFrameBytes(frame)) sentAny = true;
      } catch (error) {
        lastError = error;
      }
    }
    if (plan.length > 0 && !successAny) {
      await this.vault.updateMessageStatus(midHex, 'failed').catch(() => undefined);
      throw lastError instanceof Error ? lastError : new Error('messaging: group media send failed');
    }
    if (sentAny) {
      await this.vault.updateMessageStatus(midHex, 'sent').catch(() => undefined);
      return { idHex: midHex, status: 'sent', mediaHash: stored.hashHex, placeholderHash, mode: 'relay' };
    }
    return { idHex: midHex, status: 'queued', mediaHash: stored.hashHex, placeholderHash, mode: 'queued' };
  }

  /** Fan a signed group-metadata control payload to a recipient device set. */
  private async distributeGroupControl(
    meta: SignedGroupMetadata,
    extraUserIdHexes: string[] = [],
    deviceAliasesOnly = false,
  ): Promise<number> {
    const { ownDeviceId, ownHex } = await this.requireOwn();
    const directory = await this.vault.getDeviceDirectory();
    const ownUser = this.ownUserId(directory) ?? '';
    const ids = meta.members.map((m) => m.userIdHex);
    const routes = await this.groupRoutes([...ids, ...extraUserIdHexes], directory);
    const plan = buildFanOutPlan(meta, routes, ownUser, ownHex);
    // A new member need not already be friends with every other member.
    // Send only signed directory material for current members, inside E2EE.
    const directories = directory.users.filter((u) => ids.includes(u.userIdHex)).map((u) => ({
      userIdHex: u.userIdHex,
      userEd25519PublicKeyHex: u.userEd25519PublicKeyHex,
      certificates: u.devices.filter((d) => !d.revoked).map((d) => d.certificate),
      revocations: u.revocations,
    }));
    const targets = new Map<string, boolean>();
    for (const r of plan) targets.set(r.deviceIdHex.toLowerCase(), r.isSelfSync);
    for (const userIdHex of extraUserIdHexes) {
      for (const { deviceIdHex, revoked } of routes.get(userIdHex) ?? []) {
        if (revoked) continue;
        if (deviceIdHex !== ownHex.toLowerCase() && !targets.has(deviceIdHex)) {
          targets.set(deviceIdHex, false);
        }
      }
    }
    let missed = ids.filter((id) => id !== ownUser && !routes.get(id)?.some((d) => !d.revoked)).length;
    const controlMid = bytesToHex(this.randomBytes(16));
    for (const [deviceIdHex, isSelfSync] of targets) {
      if (deviceAliasesOnly && !ids.includes(deviceIdHex)) continue;
      try {
        await this.sendToDevice({
          recipientDeviceIdHex: deviceIdHex,
          isSelfSync,
          inner: { kind: 'group-control', meta,
            directories: plan.some((r) => r.deviceIdHex === deviceIdHex) ? directories : [],
          },
          midHex: controlMid,
          conversationId: meta.groupIdHex,
          directory,
          ownDeviceId,
        });
      } catch {
        missed++;
      }
    }
    return missed;
  }

  async resendGroupInvites(groupIdHex: string, deviceAliasesOnly = false): Promise<number> {
    const meta = await this.vault.getGroup(groupIdHex);
    if (!meta || meta.creatorUserIdHex !== this.ownUserIdHex) {
      throw new Error('Only the group creator can resend invitations.');
    }
    return this.distributeGroupControl(meta, [], deviceAliasesOnly);
  }

  onIncompleteInvites?: () => void;

  /** Create a group in the vault (signed by the User master key) + distribute control. */
  async createGroup(input: {
    name: string;
    members: Array<{ userIdHex: string; displayName: string }>;
  }): Promise<SignedGroupMetadata> {
    const meta = await this.vault.createGroup(input);
    if (await this.distributeGroupControl(meta)) this.onIncompleteInvites?.();
    return meta;
  }

  /** Membership change (creator only, enforced in-vault) + control distribution. */
  async updateGroupMembership(input: {
    groupIdHex: string;
    action: 'add' | 'remove';
    userIdHex: string;
    displayName?: string;
  }): Promise<SignedGroupMetadata> {
    const meta = await this.vault.updateGroupMembership(input);
    if (await this.distributeGroupControl(meta, input.action === 'remove' ? [input.userIdHex] : [])) this.onIncompleteInvites?.();
    return meta;
  }

  /** Announce own certified devices (+ revocations) to one peer device. */
  async announceOwnDevicesTo(peerDeviceIdHex: string): Promise<boolean> {
    const { ownDeviceId, ownHex } = await this.requireOwn();
    // NEVER initiate a session for an announcement: eager X3DH-opens from
    // both devices on connect used to cross-overwrite ratchet sessions
    // (simultaneous-open), after which every message decrypt-failed and
    // was REJECTED. Announcements ride existing sessions only; new
    // contacts learn the directory via v2 cards / later connects.
    if (!(await this.hasSession(peerDeviceIdHex))) return false;
    const directory = await this.loadDirectory();
    const ownUser = this.ownUserId(directory);
    if (ownUser === null) return false;
    const entry = directory.users.find((u) => u.userIdHex.toLowerCase() === ownUser);
    if (entry === undefined) return false;
    const controlMid = bytesToHex(this.randomBytes(16));
    try {
      return await this.sendToDevice({
        recipientDeviceIdHex: peerDeviceIdHex,
        isSelfSync: false,
        inner: {
          kind: 'device-directory',
          userIdHex: ownUser,
          userEd25519PublicKeyHex: entry.userEd25519PublicKeyHex,
          certificates: entry.devices.map((d) => d.certificate),
          revocations: entry.revocations,
        },
        midHex: controlMid,
        conversationId: peerDeviceIdHex,
        directory,
        ownDeviceId,
      });
    } catch {
      void ownHex;
      return false;
    }
  }

  /** Announce own devices to every given primary peer device; returns sent count. */
  async announceOwnDevicesToContacts(peerDeviceIdHexes: string[]): Promise<number> {
    let sent = 0;
    for (const peer of peerDeviceIdHexes) {
      if (await this.announceOwnDevicesTo(peer)) sent += 1;
    }
    return sent;
  }

  /** Ratchet-encrypt arbitrary plaintext into an outer envelope (RTC signaling). */
  async encryptOuter(peerDeviceIdHex: string, plaintext: Uint8Array): Promise<Uint8Array> {
    const bootstrap = await this.ensureSession(peerDeviceIdHex);
    const ratchetEnvelope = await this.vault.encryptMessage(peerDeviceIdHex, plaintext);
    return buildEnvelope(bootstrap, ratchetEnvelope);
  }

  /** Decrypt an outer envelope (RTC signaling receive path). Throws on failure. */
  async decryptOuter(peerDeviceIdHex: string, outer: Uint8Array): Promise<Uint8Array> {
    const parsed = parseEnvelope(outer);
    return this.decryptParsed(peerDeviceIdHex, parsed);
  }

  private async respondFromBootstrap(
    peerDeviceIdHex: string,
    x3dh: X3dhBootstrap,
    ratchetEnvelope: Uint8Array,
  ): Promise<void> {
    // First contact: the bootstrap ephemeral must be the ratchet header's
    // DH key (first 32 bytes of the ratchet envelope).
    const headerDh = ratchetEnvelope.subarray(0, 32);
    if (headerDh.length !== 32 || compareBytes(headerDh, x3dh.ephemeralPublicKey) !== 0) {
      throw new Error('messaging: bootstrap ephemeral mismatch');
    }
    await this.vault.respondSession({
      peerDeviceIdHex,
      ephemeralPublicKeyHex: bytesToHex(x3dh.ephemeralPublicKey),
      initiatorIdentityX25519PublicKeyHex: bytesToHex(x3dh.initiatorX25519PublicKey),
      initiatorEd25519PublicKeyHex: bytesToHex(x3dh.initiatorEd25519PublicKey),
      oneTimePreKeyIdHex: x3dh.oneTimePreKeyId === null ? null : bytesToHex(x3dh.oneTimePreKeyId),
    });
  }

  private async decryptParsed(peerDeviceIdHex: string, parsed: ParsedEnvelope): Promise<Uint8Array> {
    try {
      return await this.vault.decryptMessage(peerDeviceIdHex, parsed.ratchetEnvelope);
    } catch {
      // Heal crossed sessions (simultaneous-open legacy state): a frame
      // carrying an X3DH bootstrap whose decryption fails under the
      // current session may belong to a session this side overwrote.
      // Rebuild the responder session from the bootstrap (the AEAD
      // retry then authenticates it) instead of rejecting outright.
      if (parsed.x3dh === null) {
        throw new Error('messaging: decryption failed');
      }
      await this.respondFromBootstrap(peerDeviceIdHex, parsed.x3dh, parsed.ratchetEnvelope);
      try {
        return await this.vault.decryptMessage(peerDeviceIdHex, parsed.ratchetEnvelope);
      } catch {
        throw new Error('messaging: decryption failed');
      }
    }
  }

  private async persistIncomingMessage(input: {
    idHex: string;
    conversationId: string;
    conversationKind: 'direct' | 'group';
    senderHex: string;
    senderUserIdHex?: string;
    senderDisplayName?: string;
    kind: string;
    payload: unknown;
    preview: string;
    parsed: ParsedEnvelope;
  }): Promise<void> {
    const { idHex, conversationId, conversationKind, senderHex, kind, payload, preview, parsed } = input;
    const isActive = this.activeConversationChecker?.(conversationId) ?? false;
    await this.vault.putMessage({
      id: idHex,
      conversationId,
      senderDeviceIdHex: senderHex,
      createdAt: this.now(),
      status: 'delivered',
      kind,
      payload,
    });

    if (conversationKind === 'direct') {
      // Learn an unknown sender as a contact (short device badge + safety).
      // A name carried inside the encrypted envelope replaces the `dev_…`
      // placeholder (first-contact without a QR scan); a name the user
      // explicitly renamed locally is never overwritten by a peer claim.
      const incomingName = sanitizeSenderDisplayName(input.senderDisplayName);
      const contact = await this.vault.getContact(conversationId).catch(() => null);
      if (contact === null) {
        const displayName = incomingName ?? `dev_${senderHex.slice(0, 4)}…${senderHex.slice(-4)}`;
        const safety = parsed.x3dh !== null
          ? await this.vault.safetyNumberFor(bytesToHex(parsed.x3dh.initiatorEd25519PublicKey)).catch(() => null)
          : null;
        await this.vault.putContact({
          peerUserId: conversationId,
          displayName,
          ...(safety !== null ? { safetyNumber: safety.digits } : {}),
        }).catch(() => undefined);
        if (parsed.x3dh !== null) {
          await this.vault.upsertPeerDevice({
            deviceIdHex: senderHex,
            userId: input.senderUserIdHex ?? conversationId,
            ed25519PubKeyHex: bytesToHex(parsed.x3dh.initiatorEd25519PublicKey),
          }).catch(() => undefined);
        }
      } else if (incomingName !== undefined && /^dev_[0-9a-fA-F]{4}…/.test(contact.displayName)) {
        await this.vault.putContact({
          peerUserId: conversationId,
          displayName: incomingName,
          verified: contact.verified,
          safetyNumber: contact.safetyNumber,
        }).catch(() => undefined);
      }
    }

    const existingConv = await this.vault.getConversation(conversationId).catch(() => null);
    await this.vault.upsertConversation({
      id: conversationId,
      kind: conversationKind,
      lastMessagePreview: preview.slice(0, MAX_PREVIEW_CHARS),
      unreadCount: isActive ? 0 : (existingConv?.unreadCount ?? 0) + 1,
      updatedAt: this.now(),
      lastMessageAt: this.now(),
    }).catch(() => undefined);

    this.onPersisted?.({ messageIdHex: idHex, conversationIdHex: conversationId, senderDeviceIdHex: senderHex });
  }

  private async handleMediaDeliver(
    event: DeliverEvent & { isActiveConversation?: boolean },
    parsed: ParsedEnvelope,
    frameIdHex: string,
    senderHex: string,
  ): Promise<DeliverResult> {
    let wire: ReturnType<typeof parseMediaWire>;
    try {
      wire = parseMediaWire(parsed.ratchetEnvelope);
    } catch {
      return 'rejected';
    }
    const attempt = (): Promise<Awaited<ReturnType<VaultClient['decryptMediaMessage']>>> =>
      this.vault.decryptMediaMessage(senderHex, wire.headerEnvelope, wire.chunks);
    let decrypted: Awaited<ReturnType<VaultClient['decryptMediaMessage']>>;
    try {
      decrypted = await attempt();
    } catch {
      // Heal crossed sessions from the bootstrap (see decryptParsed).
      if (parsed.x3dh === null) {
        return 'rejected';
      }
      try {
        await this.respondFromBootstrap(senderHex, parsed.x3dh, wire.headerEnvelope);
        decrypted = await attempt();
      } catch {
        return 'rejected';
      }
    }

    const routing = decrypted.meta;
    const rowId = routing.midHex ?? frameIdHex;
    if ((await this.vault.getMessage(rowId).catch(() => null)) !== null) {
      return 'delivered'; // cross-path duplicate (P2P + relay)
    }
    const directory = await this.loadDirectory();
    const ownSet = this.ownDeviceIds(directory);
    const senderIsOwn = ownSet.has(senderHex.toLowerCase());
    const senderUser = this.resolveUserForDevice(senderHex, directory);

    let conversationId: string;
    let conversationKind: 'direct' | 'group';
    let senderDisplay: string | null = null;
    if (routing.groupIdHex !== undefined) {
      const meta = await this.vault.getGroup(routing.groupIdHex).catch(() => null);
      if (meta === null) return 'rejected';
      const member = this.groupSender(meta, senderHex, directory);
      if (member === undefined) return 'delivered'; // removed/stale sender: swallow
      senderDisplay = member.displayName;
      conversationId = routing.groupIdHex;
      conversationKind = 'group';
    } else if (senderIsOwn && routing.peerUserIdHex !== undefined) {
      conversationId = await this.primaryDeviceForUser(routing.peerUserIdHex, directory, routing.peerUserIdHex);
      conversationKind = 'direct';
    } else {
      conversationId = await this.primaryDeviceForUser(senderUser, directory, senderHex);
      conversationKind = 'direct';
    }

    const stored = await this.vault.mediaPut(decrypted.plaintext);
    const placeholderHash = decrypted.thumbnail !== null
      ? (await this.vault.mediaPut(decrypted.thumbnail)).hashHex
      : null;
    const payload = {
      ...mediaPayloadFor(decrypted.meta, stored.hashHex, placeholderHash, decrypted.plaintext.length),
      midHex: rowId,
      senderDeviceIdHex: senderHex,
      senderUserIdHex: senderUser,
      ...(routing.groupIdHex !== undefined ? { groupIdHex: routing.groupIdHex } : {}),
      ...(routing.peerUserIdHex !== undefined ? { peerUserIdHex: routing.peerUserIdHex } : {}),
      ...(routing.senderDisplayName !== undefined ? { senderDisplayName: routing.senderDisplayName } : {}),
      ...(routing.replyToIdHex !== undefined ? { replyToId: routing.replyToIdHex } : {}),
    };
    const basePreview = mediaPreview(decrypted.meta);
    await this.persistIncomingMessage({
      idHex: rowId,
      conversationId,
      conversationKind,
      senderHex,
      senderUserIdHex: senderUser,
      ...(routing.senderDisplayName !== undefined ? { senderDisplayName: routing.senderDisplayName } : {}),
      kind: decrypted.meta.kind,
      payload,
      preview: conversationKind === 'group' && senderDisplay !== null && !senderIsOwn
        ? `${senderDisplay}: ${basePreview}`
        : basePreview,
      parsed,
    });
    void event;
    return 'delivered';
  }

  /**
   * Handle one MSG_DELIVER: decrypt + persist, then report so the
   * transport can ACK. Resolution of conversation/unread happens here.
   */
  async handleDeliver(event: DeliverEvent & { isActiveConversation?: boolean }): Promise<DeliverResult> {
    const frameIdHex = bytesToHex(event.msgId);
    const senderHex = bytesToHex(event.senderDeviceId);

    // Duplicate delivery on the same frame (lost ACK → outbox resend):
    // already persisted — ACK again without re-decrypting. The relay
    // path's per-recipient frame id XORs to the logical mid, which is
    // the second candidate checked before any decryption.
    if ((await this.vault.getMessage(frameIdHex).catch(() => null)) !== null) {
      return 'delivered';
    }
    const candidateMid = this.candidateMidForFrame(frameIdHex);
    if (candidateMid !== null && candidateMid !== frameIdHex &&
      (await this.vault.getMessage(candidateMid).catch(() => null)) !== null) {
      return 'delivered';
    }

    let parsed: ParsedEnvelope;
    try {
      parsed = parseEnvelope(event.envelope);
    } catch {
      return 'rejected';
    }

    if (parsed.media) {
      return this.handleMediaDeliver(event, parsed, frameIdHex, senderHex);
    }

    let plaintext: Uint8Array;
    try {
      plaintext = await this.decryptParsed(senderHex, parsed);
    } catch {
      return 'rejected';
    }

    const inner = parseInnerPayload(plaintext);
    if (inner.kind === 'invalid') return 'rejected';

    if (inner.kind === 'group-control') {
      // Signature verification runs in the vault worker (putGroup);
      // an invalid signature throws there and the message is rejected.
      try {
        const stored = await this.vault.putGroup(inner.meta);
        if (stored.epoch !== inner.meta.epoch) return 'delivered';
        for (const entry of inner.directories ?? []) {
          if (entry.userIdHex === this.ownUserIdHex) continue;
          // A stale certificate must not discard an otherwise valid invitation.
          await this.vault.importUserDevices(entry).catch(() => undefined);
        }
      } catch {
        return 'rejected';
      }
      return 'delivered';
    }

    if (inner.kind === 'device-directory') {
      try {
        await this.vault.importUserDevices({
          userIdHex: inner.userIdHex,
          userEd25519PublicKeyHex: inner.userEd25519PublicKeyHex,
          certificates: inner.certificates,
          revocations: inner.revocations,
        });
      } catch {
        // Forged/invalid directory update: drop silently (still ACK).
      }
      return 'delivered';
    }

    const directory = await this.loadDirectory();
    const ownSet = this.ownDeviceIds(directory);
    const senderIsOwn = ownSet.has(senderHex.toLowerCase());
    const senderUser = this.resolveUserForDevice(senderHex, directory);

    if (inner.kind === 'group-text') {
      const meta = await this.vault.getGroup(inner.groupIdHex).catch(() => null);
      if (meta === null) return 'rejected'; // control must arrive first (same session order)
      if (inner.epoch > meta.epoch) return 'rejected'; // missed a newer control; redeliver later
      const member = this.groupSender(meta, senderHex, directory);
      if (member === undefined) return 'delivered'; // removed member: swallow, ACK to stop retries
      if ((await this.vault.getMessage(inner.midHex).catch(() => null)) !== null) {
        return 'delivered';
      }
      await this.persistIncomingMessage({
        idHex: inner.midHex,
        conversationId: inner.groupIdHex,
        conversationKind: 'group',
        senderHex,
        senderUserIdHex: senderUser,
        kind: 'text',
        payload: {
          text: inner.text,
          groupIdHex: inner.groupIdHex,
          epoch: inner.epoch,
          midHex: inner.midHex,
          senderUserIdHex: senderUser,
          senderDeviceIdHex: senderHex,
          ...(inner.senderDisplayName !== undefined ? { senderDisplayName: inner.senderDisplayName } : {}),
          ...(inner.replyToId !== undefined ? { replyToId: inner.replyToId } : {}),
        },
        preview: senderIsOwn ? inner.text : `${member.displayName}: ${inner.text}`,
        parsed,
      });
      return 'delivered';
    }

    // 1-to-1 text (new structured or legacy raw).
    const text = inner.kind === 'text' ? inner.text : inner.text;
    const rowId = inner.kind === 'text' ? inner.midHex : frameIdHex;
    if (rowId !== frameIdHex && (await this.vault.getMessage(rowId).catch(() => null)) !== null) {
      return 'delivered';
    }
    let peerUserForPayload: string | undefined;
    let conversationId: string;
    if (senderIsOwn && inner.kind === 'text' && inner.peerUserIdHex !== undefined) {
      peerUserForPayload = inner.peerUserIdHex.toLowerCase();
      conversationId = await this.primaryDeviceForUser(peerUserForPayload, directory, peerUserForPayload);
    } else {
      peerUserForPayload = senderUser;
      conversationId = await this.primaryDeviceForUser(senderUser, directory, senderHex);
    }
    await this.persistIncomingMessage({
      idHex: rowId,
      conversationId,
      conversationKind: 'direct',
      senderHex,
      senderUserIdHex: senderUser,
      ...(inner.kind === 'text' && inner.senderDisplayName !== undefined
        ? { senderDisplayName: inner.senderDisplayName }
        : {}),
      kind: 'text',
      payload: {
        text,
        midHex: rowId,
        senderUserIdHex: senderUser,
        senderDeviceIdHex: senderHex,
        peerUserIdHex: peerUserForPayload,
        ...(inner.kind === 'text' && inner.senderDisplayName !== undefined
          ? { senderDisplayName: inner.senderDisplayName }
          : {}),
        ...(inner.kind === 'text' && inner.replyToId !== undefined ? { replyToId: inner.replyToId } : {}),
      },
      preview: text,
      parsed,
    });
    return 'delivered';
  }

  /**
   * Recipient ACK forwarded by the relay: remove that copy's outbox
   * entry and flip the logical message. Returns the logical message id
   * (for UI status updates), or null when no outbox entry matched.
   * P2P-media ACKs arrive keyed by logical id directly.
   */
  async handleAck(ackedMsgId: Uint8Array, status: 'DELIVERED' | 'REJECTED'): Promise<string | null> {
    const ackedHex = bytesToHex(ackedMsgId);
    let midHex: string | null = null;
    let targetDeviceHex: string | null = null;
    try {
      const outbox = await this.vault.listOutbox();
      for (const entry of outbox) {
        let frameMatches = false;
        let entryTarget: string | null = null;
        try {
          const decoded = decodeFrame(entry.frame);
          frameMatches = bytesToHex(decoded.msgId) === ackedHex;
          entryTarget = bytesToHex(decoded.targetDeviceId);
        } catch { /* not a frame entry */ }
        const idMatches = entry.id === ackedHex || entry.id.startsWith(`${ackedHex}:`);
        if (frameMatches || idMatches) {
          midHex = entry.id.split(':')[0] ?? ackedHex;
          targetDeviceHex = entryTarget;
          await this.vault.removeOutbox(entry.id).catch(() => undefined);
          break;
        }
      }
    } catch { /* fall through to legacy interpretation */ }
    if (status === 'REJECTED' && targetDeviceHex !== null && targetDeviceHex.toLowerCase() !== (this.ownDeviceIdHex?.toLowerCase() ?? '')) {
      // The receiver could not decrypt under the current session state
      // (crossed simultaneous-open sessions). Forget our session for
      // this peer so the NEXT send re-initiates with a fresh bootstrap,
      // which the receiver's heal path then accepts.
      await this.vault.resetSession(targetDeviceHex).catch(() => undefined);
    }
    if (midHex === null) midHex = ackedHex;
    await this.vault.updateMessageStatus(midHex, status === 'DELIVERED' ? 'delivered' : 'failed')
      .catch(() => undefined);
    return midHex;
  }

  /** Add/refresh a contact from a parsed Contact Card (+ safety number). */
  async addContactFromCard(card: ContactCard, displayNameOverride?: string) {
    // v2 cards carry the certified device directory for the user: verify
    // and import it before trusting the primary device for conversations.
    if (card.version === 2 && card.devices !== undefined && card.userEd25519PublicKeyHex !== undefined) {
      await this.vault.importUserDevices({
        userIdHex: card.userId,
        userEd25519PublicKeyHex: card.userEd25519PublicKeyHex,
        certificates: card.devices,
        revocations: [],
      });
    }
    const primaryDeviceHex = card.deviceIdHex;
    const displayName = displayNameOverride?.trim()
      || card.displayName?.trim()
      || `dev_${card.deviceIdHex.slice(0, 4)}…${card.deviceIdHex.slice(-4)}`;
    const safety = await this.vault.safetyNumberFor(card.ed25519PublicKeyHex);
    const contact = await this.vault.putContact({
      peerUserId: primaryDeviceHex,
      displayName,
      safetyNumber: safety.digits,
    });
    await this.vault.upsertPeerDevice({
      deviceIdHex: card.deviceIdHex,
      userId: card.userId,
      ed25519PubKeyHex: card.ed25519PublicKeyHex,
    });
    await this.vault.upsertConversation({
      id: card.deviceIdHex,
      kind: 'direct',
      title: displayName,
    });
    return contact;
  }

  /** Toggle the verified flag, preserving name + safety number. */
  async setContactVerified(peerUserId: string, verified: boolean): Promise<void> {
    const contact = await this.vault.getContact(peerUserId);
    if (contact === null) {
      throw new Error('messaging: contact not found');
    }
    await this.vault.putContact({
      peerUserId,
      displayName: contact.displayName,
      verified,
      ...(contact.safetyNumber !== null ? { safetyNumber: contact.safetyNumber } : {}),
    });
  }
}
