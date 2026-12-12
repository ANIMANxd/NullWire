/**
 * E2EE 1-to-1 text messaging service (Prompt 05).
 *
 * Sits between the UI store and the two worker/transport edges:
 *  - sending: persist `queued` → (X3DH bootstrap on first message) →
 *    ratchet-encrypt in the vault worker → wrap envelope → enqueue the
 *    encoded MSG_SEND frame in the encrypted outbox → transmit when the
 *    socket is up (`queued → sent`), staying queued for the reconnect
 *    flush otherwise. The outbox entry is removed only on the recipient's
 *    forwarded MSG_ACK (`sent → delivered`).
 *  - receiving: dedupe by MsgID → decrypt (creating the responder session
 *    from the outer X3DH bootstrap on first contact) → persist via the
 *    worker. Only then does the transport dispatch MSG_ACK, so a mailbox
 *    copy is wiped server-side only after durable local persistence.
 *
 * Message payloads at rest are `{ text }` JSON inside the encrypted DB
 * rows (Prompt 04 seals them); plaintext exists only in worker memory and
 * in the UI store's in-memory window.
 */

import { bytesToHex, compareBytes, hexToBytes, utf8Encode } from '../crypto/bytes';
import { buildEnvelope, parseEnvelope, type ParsedEnvelope, type X3dhBootstrap } from '../transport/envelope';
import { encodeMediaWire, parseMediaWire, type MediaHeaderMeta } from '../transport/mediaEnvelope';
import type { DeliverEvent, DeliverResult, WsClient } from '../transport/wsClient';
import type { VaultClient } from '../workers/vaultClient';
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
}

export interface SendMediaResult {
  idHex: string;
  status: 'queued' | 'sent';
  mediaHash: string;
  placeholderHash: string | null;
  mode: 'relay' | 'p2p' | 'queued';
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

export class MessagingService {
  /** Optional P2P fast lane for small media, wired by the store (Prompt 06). */
  p2pMediaLane: P2pMediaLane | null = null;

  private readonly vault: VaultClient;
  private readonly transport: WsClient;
  private readonly randomBytes: (n: number) => Uint8Array;
  private readonly now: () => number;
  private ownDeviceIdHex: string | null = null;
  private ownDeviceId: Uint8Array | null = null;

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
    return { deviceIdHex: identity.deviceIdHex };
  }

  get ownDeviceIdHexValue(): string | null {
    return this.ownDeviceIdHex;
  }

  async hasSession(peerDeviceIdHex: string): Promise<boolean> {
    const peer = await this.vault.getPeerDevice(peerDeviceIdHex);
    return peer?.hasSession ?? false;
  }

  /**
   * Ensure a ratchet session exists for `peerDeviceIdHex`. Returns the
   * X3DH bootstrap to embed when this call created the session, else null.
   */
  async ensureSession(peerDeviceIdHex: string): Promise<X3dhBootstrap | null> {
    if (await this.hasSession(peerDeviceIdHex)) {
      return null;
    }
    const bundle = await this.transport.fetchPreKeyBundle(peerDeviceIdHex);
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

  /** Send one text message. Persists before encrypting/transmitting. */
  async sendText(input: SendTextInput): Promise<SendTextResult> {
    if (this.ownDeviceId === null || this.ownDeviceIdHex === null) {
      await this.init();
    }
    const ownDeviceId = this.ownDeviceId as Uint8Array;
    const ownHex = this.ownDeviceIdHex as string;
    const text = input.text;
    if (text.trim().length === 0) {
      throw new Error('messaging: empty message');
    }
    const msgId = hexToBytes(input.idHex ?? bytesToHex(this.randomBytes(16)));
    const idHex = bytesToHex(msgId);
    const createdAt = input.createdAt ?? this.now();
    const conversationId = input.conversationId ?? input.peerDeviceIdHex;

    // 1) Persist `queued` before anything leaves the device.
    await this.vault.putMessage({
      id: idHex,
      conversationId,
      senderDeviceIdHex: ownHex,
      createdAt,
      status: 'queued',
      kind: 'text',
      payload: { text },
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

    let frameBytes: Uint8Array;
    try {
      // 2) Bootstrap (first message only) + ratchet encrypt in-worker.
      const bootstrap = await this.ensureSession(input.peerDeviceIdHex);
      const ratchetEnvelope = await this.vault.encryptMessage(
        input.peerDeviceIdHex,
        utf8Encode(text),
      );
      // 3) Wrap + frame + encrypted outbox enqueue.
      const envelope = buildEnvelope(bootstrap, ratchetEnvelope);
      frameBytes = this.transport.buildMsgSendFrame({
        msgId,
        targetDeviceId: hexToBytes(input.peerDeviceIdHex),
        senderDeviceId: ownDeviceId,
        envelope,
      });
      await this.vault.enqueueOutbox(idHex, frameBytes, conversationId);
    } catch (error) {
      await this.vault.updateMessageStatus(idHex, 'failed').catch(() => undefined);
      throw error;
    }

    // 4) Transmit if connected; the reconnect flush covers the rest.
    const sent = this.transport.sendFrameBytes(frameBytes);
    if (sent) {
      await this.vault.updateMessageStatus(idHex, 'sent').catch(() => undefined);
      return { idHex, status: 'sent' };
    }
    return { idHex, status: 'queued' };
  }

  /**
   * Small-lane media send (Prompt 06): encrypts in-worker under a fresh
   * per-file key, prefers an open P2P DataChannel, otherwise relays the
   * frame (offline-safe). Always enqueues the relay frame first-class in
   * the encrypted outbox so a lost P2P ACK still reconciles on reconnect
   * (receiver dedupes by MsgID).
   */
  async sendMedia(input: SendMediaInput): Promise<SendMediaResult> {
    if (this.ownDeviceId === null || this.ownDeviceIdHex === null) {
      await this.init();
    }
    const ownDeviceId = this.ownDeviceId as Uint8Array;
    const ownHex = this.ownDeviceIdHex as string;
    if (input.data.length > SMALL_MEDIA_MAX_BYTES) {
      throw new Error('messaging: media exceeds the small-lane limit');
    }
    const msgId = hexToBytes(input.idHex ?? bytesToHex(this.randomBytes(16)));
    const idHex = bytesToHex(msgId);
    const createdAt = input.createdAt ?? this.now();
    const conversationId = input.conversationId ?? input.peerDeviceIdHex;
    const meta = input.meta;
    const thumbnail = input.thumbnail ?? null;

    const stored = await this.vault.mediaPut(input.data);
    const placeholderHash = thumbnail !== null ? (await this.vault.mediaPut(thumbnail)).hashHex : null;
    const payload = mediaPayloadFor(meta, stored.hashHex, placeholderHash, input.data.length);
    await this.vault.putMessage({
      id: idHex,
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

    let outer: Uint8Array;
    let relayFrame: Uint8Array;
    try {
      const bootstrap = await this.ensureSession(input.peerDeviceIdHex);
      const encrypted = await this.vault.encryptMediaMessage(input.peerDeviceIdHex, input.data, meta, thumbnail);
      const wire = encodeMediaWire(encrypted.headerEnvelope, encrypted.chunks);
      outer = buildEnvelope(bootstrap, wire, { media: true });
      relayFrame = this.transport.buildMsgSendFrame({
        msgId,
        targetDeviceId: hexToBytes(input.peerDeviceIdHex),
        senderDeviceId: ownDeviceId,
        envelope: outer,
      });
      await this.vault.enqueueOutbox(idHex, relayFrame, conversationId);
    } catch (error) {
      await this.vault.updateMessageStatus(idHex, 'failed').catch(() => undefined);
      throw error;
    }

    if (this.p2pMediaLane !== null) {
      const viaP2p = await this.p2pMediaLane.sendMedia(input.peerDeviceIdHex, msgId, outer).catch(() => false);
      if (viaP2p) {
        await this.vault.updateMessageStatus(idHex, 'sent').catch(() => undefined);
        return { idHex, status: 'sent', mediaHash: stored.hashHex, placeholderHash, mode: 'p2p' };
      }
    }
    const sent = this.transport.sendFrameBytes(relayFrame);
    if (sent) {
      await this.vault.updateMessageStatus(idHex, 'sent').catch(() => undefined);
      return { idHex, status: 'sent', mediaHash: stored.hashHex, placeholderHash, mode: 'relay' };
    }
    return { idHex, status: 'queued', mediaHash: stored.hashHex, placeholderHash, mode: 'queued' };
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
    } catch (firstError) {
      const noSession = firstError instanceof Error && /no session/i.test(firstError.message);
      if (!noSession || parsed.x3dh === null) {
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
    senderHex: string;
    kind: string;
    payload: unknown;
    preview: string;
    isActive: boolean;
    parsed: ParsedEnvelope;
  }): Promise<void> {
    const { idHex, senderHex, kind, payload, preview, isActive, parsed } = input;
    const conversationId = senderHex;
    const createdAt = this.now();
    await this.vault.putMessage({
      id: idHex,
      conversationId,
      senderDeviceIdHex: senderHex,
      createdAt,
      status: 'delivered',
      kind,
      payload,
    });

    // Learn an unknown sender as a contact (short device badge + safety).
    const contact = await this.vault.getContact(conversationId).catch(() => null);
    if (contact === null) {
      const displayName = `dev_${senderHex.slice(0, 4)}…${senderHex.slice(-4)}`;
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
          userId: conversationId,
          ed25519PubKeyHex: bytesToHex(parsed.x3dh.initiatorEd25519PublicKey),
        }).catch(() => undefined);
      }
    }

    const existingConv = await this.vault.getConversation(conversationId).catch(() => null);
    await this.vault.upsertConversation({
      id: conversationId,
      kind: 'direct',
      lastMessagePreview: preview.slice(0, MAX_PREVIEW_CHARS),
      unreadCount: isActive ? 0 : (existingConv?.unreadCount ?? 0) + 1,
      updatedAt: createdAt,
      lastMessageAt: createdAt,
    }).catch(() => undefined);
  }

  private async handleMediaDeliver(
    event: DeliverEvent & { isActiveConversation?: boolean },
    parsed: ParsedEnvelope,
    idHex: string,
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
    } catch (firstError) {
      const noSession = firstError instanceof Error && /no session/i.test(firstError.message);
      if (!noSession || parsed.x3dh === null) {
        return 'rejected';
      }
      try {
        await this.respondFromBootstrap(senderHex, parsed.x3dh, wire.headerEnvelope);
        decrypted = await attempt();
      } catch {
        return 'rejected';
      }
    }
    const stored = await this.vault.mediaPut(decrypted.plaintext);
    const placeholderHash = decrypted.thumbnail !== null
      ? (await this.vault.mediaPut(decrypted.thumbnail)).hashHex
      : null;
    const payload = mediaPayloadFor(decrypted.meta, stored.hashHex, placeholderHash, decrypted.plaintext.length);
    await this.persistIncomingMessage({
      idHex,
      senderHex,
      kind: decrypted.meta.kind,
      payload,
      preview: mediaPreview(decrypted.meta),
      isActive: event.isActiveConversation ?? false,
      parsed,
    });
    return 'delivered';
  }

  /**
   * Handle one MSG_DELIVER: decrypt + persist, then report so the
   * transport can ACK. `isActiveConversation` controls unread counting.
   */
  async handleDeliver(event: DeliverEvent & { isActiveConversation?: boolean }): Promise<DeliverResult> {
    const idHex = bytesToHex(event.msgId);
    const senderHex = bytesToHex(event.senderDeviceId);

    // Duplicate delivery (e.g. outbox re-send after a lost ACK): the
    // message is already persisted — ACK again without re-decrypting.
    const existing = await this.vault.getMessage(idHex);
    if (existing !== null) {
      return 'delivered';
    }

    let parsed: ParsedEnvelope;
    try {
      parsed = parseEnvelope(event.envelope);
    } catch {
      return 'rejected';
    }

    if (parsed.media) {
      return this.handleMediaDeliver(event, parsed, idHex, senderHex);
    }

    let plaintext: Uint8Array;
    try {
      plaintext = await this.decryptParsed(senderHex, parsed);
    } catch {
      return 'rejected';
    }

    let text: string;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
    } catch {
      return 'rejected';
    }

    await this.persistIncomingMessage({
      idHex,
      senderHex,
      kind: 'text',
      payload: { text },
      preview: text,
      isActive: event.isActiveConversation ?? false,
      parsed,
    });

    return 'delivered';
  }

  /** Recipient ACK forwarded by the relay: outbox cleanup + status. */
  async handleAck(ackedMsgId: Uint8Array, status: 'DELIVERED' | 'REJECTED'): Promise<void> {
    const idHex = bytesToHex(ackedMsgId);
    await this.vault.removeOutbox(idHex).catch(() => undefined);
    await this.vault.updateMessageStatus(idHex, status === 'DELIVERED' ? 'delivered' : 'failed')
      .catch(() => undefined);
  }

  /** Add/refresh a contact from a parsed Contact Card (+ safety number). */
  async addContactFromCard(card: ContactCard, displayNameOverride?: string) {
    const displayName = displayNameOverride?.trim()
      || card.displayName?.trim()
      || `dev_${card.deviceIdHex.slice(0, 4)}…${card.deviceIdHex.slice(-4)}`;
    const safety = await this.vault.safetyNumberFor(card.ed25519PublicKeyHex);
    const contact = await this.vault.putContact({
      peerUserId: card.userId,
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
