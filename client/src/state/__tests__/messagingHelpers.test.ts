import { describe, expect, it } from 'vitest';

import type { WsClient } from '../../transport/wsClient';
import type { VaultClient } from '../../workers/vaultClient';
import { MessagingService, sanitizeReplyToId, sanitizeSenderDisplayName } from '../messaging';

describe('messaging envelope hint sanitizers', () => {
  it('sanitizeSenderDisplayName trims, collapses whitespace, caps at 40 chars', () => {
    expect(sanitizeSenderDisplayName('  Aarav   Mehta  ')).toBe('Aarav Mehta');
    expect(sanitizeSenderDisplayName('x'.repeat(60))).toHaveLength(40);
    expect(sanitizeSenderDisplayName('   ')).toBeUndefined();
    expect(sanitizeSenderDisplayName(42)).toBeUndefined();
    expect(sanitizeSenderDisplayName(null)).toBeUndefined();
  });

  it('sanitizeSenderDisplayName rejects dev_ placeholder badges', () => {
    expect(sanitizeSenderDisplayName('dev_4fb7…c635')).toBeUndefined();
    expect(sanitizeSenderDisplayName('dev_AB12…9F00')).toBeUndefined();
    expect(sanitizeSenderDisplayName('Devika Rao')).toBe('Devika Rao');
  });

  // Fix 1 regression: after Prompt 09 separated UserID from DeviceID,
  // calls must resolve the peer's DEVICE ids (session-having first),
  // never address signals to the UserID.
  it('resolveCallTargetDeviceIds orders session-having devices first, UserID ≠ DeviceID', async () => {
    const PRIMARY = '11'.repeat(16);
    const SECONDARY = '22'.repeat(16);
    const USER = 'ee'.repeat(16);
    const OWN_DEV = '99'.repeat(16);
    const OWN_USER = 'dd'.repeat(16);
    const device = (deviceIdHex: string) => ({ deviceIdHex, revoked: false });
    const vaultStub = {
      loadIdentityPublic: async () => ({ deviceIdHex: OWN_DEV }),
      ensureUserIdentity: async () => ({ userIdHex: OWN_USER }),
      getPeerDevice: async (id: string) => ({ deviceId: id, hasSession: id.toLowerCase() === SECONDARY }),
      getDeviceDirectory: async () => ({
        ownUserIdHex: OWN_USER,
        hasOwnUserPrivateKey: true,
        users: [
          { userIdHex: USER, userEd25519PublicKeyHex: '', devices: [device(PRIMARY), device(SECONDARY)], revocations: [] },
          { userIdHex: OWN_USER, userEd25519PublicKeyHex: '', devices: [device(OWN_DEV)], revocations: [] },
        ],
      }),
    } as unknown as VaultClient;
    const transportStub = {
      fetchPreKeyBundle: async () => {
        throw new Error('unknown device');
      },
    } as unknown as WsClient;
    const svc = new MessagingService(vaultStub, transportStub);
    await svc.init();

    // Primary has no session (e.g. offline), secondary (online) does.
    await expect(svc.resolveCallTargetDeviceIds(PRIMARY, USER)).resolves.toEqual([SECONDARY, PRIMARY]);
    // Even if a caller mistakes the UserID for the primary device, the
    // real devices follow and resolve first via their existing session.
    const fromUserId = await svc.resolveCallTargetDeviceIds(USER, USER);
    expect(fromUserId[0]).toBe(SECONDARY);
    expect(fromUserId).toContain(PRIMARY);
    // Session establishment: existing session wins without a fetch;
    // unknown/offline device fails cleanly for fall-through.
    await expect(svc.tryEnsureCallSession(SECONDARY)).resolves.toBe(true);
    await expect(svc.tryEnsureCallSession(PRIMARY)).resolves.toBe(false);
    await expect(svc.tryEnsureCallSession(USER)).resolves.toBe(false);
  });

  it('sanitizeReplyToId accepts only 16-byte hex ids (lowercased)', () => {
    expect(sanitizeReplyToId('AB'.repeat(16))).toBe('ab'.repeat(16));
    expect(sanitizeReplyToId('ab'.repeat(16))).toBe('ab'.repeat(16));
    expect(sanitizeReplyToId('xyz')).toBeUndefined();
    expect(sanitizeReplyToId('ab'.repeat(15))).toBeUndefined();
    expect(sanitizeReplyToId(undefined)).toBeUndefined();
  });
});
