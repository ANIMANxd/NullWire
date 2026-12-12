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
import { buildEnvelope, parseEnvelope, type X3dhBootstrap } from '../transport/envelope';
import type { DeliverEvent, DeliverResult, WsClient } from '../transport/wsClient';
import type { VaultClient } from '../workers/vaultClient';
import type { ContactCard } from './contactCard';

const MAX_PREVIEW_CHARS = 120;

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
   * Handle one MSG_DELIVER: decrypt + persist, then report so the
   * transport can ACK. `isActiveConversation` controls unread counting.
   */
  async handleDeliver(event: DeliverEvent & { isActiveConversation?: boolean }): Promise<DeliverResult> {
    const idHex = bytesToHex(event.msgId);
    const senderHex = bytesToHex(event.senderDeviceId);
    const conversationId = senderHex;

    // Duplicate delivery (e.g. outbox re-send after a lost ACK): the
    // message is already persisted — ACK again without re-decrypting.
    const existing = await this.vault.getMessage(idHex);
    if (existing !== null) {
      return 'delivered';
    }

    let parsed: ReturnType<typeof parseEnvelope>;
    try {
      parsed = parseEnvelope(event.envelope);
    } catch {
      return 'rejected';
    }

    let plaintext: Uint8Array;
    try {
      plaintext = await this.vault.decryptMessage(senderHex, parsed.ratchetEnvelope);
    } catch (firstError) {
      const noSession = firstError instanceof Error && /no session/i.test(firstError.message);
      if (!noSession || parsed.x3dh === null) {
        return 'rejected';
      }
      // First contact: the bootstrap ephemeral must be the ratchet
      // header's DH key (first 32 bytes of the ratchet envelope).
      const headerDh = parsed.ratchetEnvelope.subarray(0, 32);
      if (headerDh.length !== 32 || compareBytes(headerDh, parsed.x3dh.ephemeralPublicKey) !== 0) {
        return 'rejected';
      }
      try {
        await this.vault.respondSession({
          peerDeviceIdHex: senderHex,
          ephemeralPublicKeyHex: bytesToHex(parsed.x3dh.ephemeralPublicKey),
          initiatorIdentityX25519PublicKeyHex: bytesToHex(parsed.x3dh.initiatorX25519PublicKey),
          initiatorEd25519PublicKeyHex: bytesToHex(parsed.x3dh.initiatorEd25519PublicKey),
          oneTimePreKeyIdHex: parsed.x3dh.oneTimePreKeyId === null
            ? null
            : bytesToHex(parsed.x3dh.oneTimePreKeyId),
        });
        plaintext = await this.vault.decryptMessage(senderHex, parsed.ratchetEnvelope);
      } catch {
        return 'rejected';
      }
    }

    let text: string;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(plaintext);
    } catch {
      return 'rejected';
    }

    const createdAt = this.now();
    await this.vault.putMessage({
      id: idHex,
      conversationId,
      senderDeviceIdHex: senderHex,
      createdAt,
      status: 'delivered',
      kind: 'text',
      payload: { text },
    });

    // Learn an unknown sender as a contact (name from a bootstrap card is
    // unavailable here; use the short device badge + safety number).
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

    const isActive = event.isActiveConversation ?? false;
    const existingConv = await this.vault.getConversation(conversationId).catch(() => null);
    await this.vault.upsertConversation({
      id: conversationId,
      kind: 'direct',
      lastMessagePreview: text.slice(0, MAX_PREVIEW_CHARS),
      unreadCount: isActive ? 0 : (existingConv?.unreadCount ?? 0) + 1,
      updatedAt: createdAt,
      lastMessageAt: createdAt,
    }).catch(() => undefined);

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
