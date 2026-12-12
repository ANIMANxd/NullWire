import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex, hexToBytes } from '../../crypto/bytes';
import { generateUserIdentity } from '../../crypto/deviceLink';
import { verifyGroupMetadata } from '../../crypto/group';
import { MemoryBackend } from '../../storage/backend';
import { MemoryMediaBackend } from '../../storage/mediaStore';
import { VaultService } from '../vaultService';

const ALICE_KEY = hexToBytes('a1'.repeat(32));
const LAPTOP_KEY = hexToBytes('c3'.repeat(32));
const CAROL_KEY = hexToBytes('d4'.repeat(32));

beforeAll(async () => {
  const { initSodium } = await import('../../crypto/sodium');
  await initSodium();
});

async function makeService(masterKey: Uint8Array, backend = new MemoryBackend(), mediaBackend = new MemoryMediaBackend()): Promise<VaultService> {
  return VaultService.openFromMasterKey(masterKey, { backend, mediaBackend, lockManager: null });
}

describe('VaultService multi-device + groups (Prompt 09)', () => {
  it('user identity, link transfer install, revocation, and group epoch flow', async () => {
    const aliceBackend = new MemoryBackend();
    const alice = await makeService(ALICE_KEY, aliceBackend);
    const aliceBundle = (await alice.handle('generateIdentity', {})) as { deviceIdHex: string };

    const user1 = (await alice.handle('ensureUserIdentity', {})) as {
      userIdHex: string; userEd25519PublicKeyHex: string; hasUserPrivateKey: boolean;
    };
    expect(user1.userIdHex).toHaveLength(32);
    expect(user1.hasUserPrivateKey).toBe(true);
    const user2 = (await alice.handle('ensureUserIdentity', {})) as typeof user1;
    expect(user2.userIdHex).toBe(user1.userIdHex);

    let ownDevices = (await alice.handle('listOwnDevices', {})) as Array<{ deviceIdHex: string; isThisDevice: boolean; revoked: boolean; certificate: unknown }>;
    expect(ownDevices).toHaveLength(1);
    expect(ownDevices[0]?.isThisDevice).toBe(true);
    expect(ownDevices[0]?.certificate).not.toBeNull();

    // Carol user (for contacts/group membership) + a contact with history.
    const carolUser = await generateUserIdentity();
    const carolUserIdHex = bytesToHex(carolUser.userId);
    const carolDeviceHex = 'cd'.repeat(16);
    await alice.handle('putContact', {
      peerUserId: bytesToHex(aliceBundle.deviceIdHex ? hexToBytes(aliceBundle.deviceIdHex) : new Uint8Array(16)),
      displayName: 'Alice Phone',
    });
    await alice.handle('putContact', { peerUserId: carolDeviceHex, displayName: 'Carol' });
    await alice.handle('upsertConversation', { id: carolDeviceHex, kind: 'direct', title: 'Carol' });
    await alice.handle('putMessage', {
      id: 'hist-1', conversationId: carolDeviceHex, senderDeviceIdHex: carolDeviceHex,
      createdAt: 1000, status: 'delivered', kind: 'text', payload: { text: 'history hello' },
    });

    // Group created on Alice (epoch 1), then linked transfer includes it.
    const meta = (await alice.handle('createGroup', {
      name: 'Weekend Crew',
      members: [
        { userIdHex: carolUserIdHex, displayName: 'Carol' },
        { userIdHex: user1.userIdHex, displayName: 'Alice' },
      ],
    })) as { groupIdHex: string; epoch: number; signatureHex: string };
    expect(meta.epoch).toBe(1);
    await expect(verifyGroupMetadata(meta as never)).resolves.toBe(true);

    // New laptop device: identity + link request, then Alice issues the
    // transfer sealed to its ephemeral key.
    const laptop = await makeService(LAPTOP_KEY);
    const laptopBundle = (await laptop.handle('generateIdentity', {})) as { deviceIdHex: string };
    const linkReq = (await laptop.handle('createLinkRequest', { label: 'Laptop' })) as { requestText: string };
    expect(linkReq.requestText.startsWith('nullwire://link/v1/')).toBe(true);

    const transfer = (await alice.handle('createLinkTransfer', { requestText: linkReq.requestText })) as {
      transferText: string; certificate: { deviceIdHex: string };
    };
    expect(transfer.certificate.deviceIdHex).toBe(laptopBundle.deviceIdHex);
    expect(transfer.transferText.startsWith('nullwire://link-transfer/v1/')).toBe(true);

    const installed = (await laptop.handle('installLinkTransfer', { transferText: transfer.transferText })) as {
      userIdHex: string; contactsImported: number; messagesImported: number; groupsImported: number;
    };
    expect(installed.userIdHex).toBe(user1.userIdHex);
    expect(installed.groupsImported).toBe(1);
    expect(installed.messagesImported).toBeGreaterThanOrEqual(1);

    const laptopUser = (await laptop.handle('getUserIdentityPublic', {})) as {
      userIdHex: string; hasUserPrivateKey: boolean;
    } | null;
    expect(laptopUser?.userIdHex).toBe(user1.userIdHex);
    expect(laptopUser?.hasUserPrivateKey).toBe(false); // master key stays on the phone

    const laptopDevices = (await laptop.handle('listOwnDevices', {})) as Array<{ deviceIdHex: string; label: string; isThisDevice: boolean }>;
    expect(laptopDevices.length).toBeGreaterThanOrEqual(2); // phone + laptop certs

    const laptopContact = (await laptop.handle('getContact', { peerUserId: carolDeviceHex })) as { displayName: string } | null;
    expect(laptopContact?.displayName).toBe('Carol');
    const history = (await laptop.handle('getMessagesPage', { conversationId: carolDeviceHex, beforeTs: null, limit: 30 })) as Array<{ id: string; payload: { text?: string } }>;
    expect(history.some((m) => m.payload?.text === 'history hello')).toBe(true);
    const laptopGroup = (await laptop.handle('getGroup', { groupIdHex: meta.groupIdHex })) as { epoch: number } | null;
    expect(laptopGroup?.epoch).toBe(1);

    // Secondary device cannot issue certificates (no master key).
    await expect(laptop.handle('issueDeviceCertificate', {
      deviceIdHex: 'ee'.repeat(16), ed25519PubKeyHex: 'ff'.repeat(32), x25519PubKeyHex: 'ff'.repeat(32), label: 'Nope',
    })).rejects.toThrowError(/master key/);

    // Revoke the laptop from Alice: directory reflects it immediately.
    const rev = (await alice.handle('revokeDevice', { deviceIdHex: laptopBundle.deviceIdHex, reason: 'test revoke' })) as { deviceIdHex: string };
    expect(rev.deviceIdHex).toBe(laptopBundle.deviceIdHex);
    ownDevices = (await alice.handle('listOwnDevices', {})) as typeof ownDevices;
    expect(ownDevices.find((d) => d.deviceIdHex === laptopBundle.deviceIdHex)?.revoked).toBe(true);

    // Membership removal bumps epoch; anti-rollback keeps the newer meta.
    const meta2 = (await alice.handle('updateGroupMembership', {
      groupIdHex: meta.groupIdHex, action: 'remove', userIdHex: carolUserIdHex,
    })) as { epoch: number; members: unknown[] };
    expect(meta2.epoch).toBe(2);
    expect(meta2.members).toHaveLength(1);
    const stored = (await laptop.handle('putGroup', { meta: meta2 })) as { epoch: number };
    expect(stored.epoch).toBe(2);
    const stale = (await laptop.handle('putGroup', { meta })) as { epoch: number };
    expect(stale.epoch).toBe(2); // epoch-1 replay does not downgrade

    // User identity + directory survive a service restart on same backend.
    await alice.close();
    const aliceReopened = await makeService(ALICE_KEY, aliceBackend);
    const userAgain = (await aliceReopened.handle('getUserIdentityPublic', {})) as { userIdHex: string } | null;
    expect(userAgain?.userIdHex).toBe(user1.userIdHex);
    await aliceReopened.close();
    await laptop.close();
  });

  it('install without a pending link request fails closed', async () => {
    const svc = await makeService(CAROL_KEY);
    await svc.handle('generateIdentity', {});
    await expect(svc.handle('installLinkTransfer', { transferText: 'nullwire://link-transfer/v1/AAAA' }))
      .rejects.toThrowError(/no pending link request/);
    await svc.close();
  });
});
