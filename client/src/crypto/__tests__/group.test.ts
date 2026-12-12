import { beforeAll, describe, expect, it } from 'vitest';

import { bytesToHex } from '../bytes';
import { generateUserIdentity } from '../deviceLink';
import {
  createSignedGroupMetadata,
  groupMemberColorClass,
  verifyGroupMetadata,
  withMembershipChange,
  signGroupMetadata,
} from '../group';
import {
  buildFanOutPlan,
  parseSignedGroupMetadata,
  type FanOutDeviceRef,
} from '../groupPlan';
import { initSodium } from '../sodium';

const NOW = 1_767_225_600_000;

beforeAll(async () => {
  await initSodium();
});

async function creatorWithMembers() {
  const creator = await generateUserIdentity();
  const bob = await generateUserIdentity();
  const carol = await generateUserIdentity();
  const meta = await createSignedGroupMetadata({
    creatorUserPrivateKey: creator.ed25519.privateKey,
    creatorUserPublicKey: creator.ed25519.publicKey,
    name: 'Weekend Crew',
    members: [
      { userIdHex: bytesToHex(creator.userId), displayName: 'Alice' },
      { userIdHex: bytesToHex(bob.userId), displayName: 'Bob' },
      { userIdHex: bytesToHex(carol.userId), displayName: 'Carol' },
    ],
    createdAtMs: NOW,
  });
  return { creator, bob, carol, meta };
}

describe('group metadata signing', () => {
  it('signs and verifies; tampering with name/members/epoch fails', async () => {
    const { creator, meta } = await creatorWithMembers();
    await expect(verifyGroupMetadata(meta)).resolves.toBe(true);
    await expect(
      verifyGroupMetadata(meta, bytesToHex(creator.ed25519.publicKey)),
    ).resolves.toBe(true);

    await expect(verifyGroupMetadata({ ...meta, name: 'Forged Name' })).resolves.toBe(false);
    await expect(verifyGroupMetadata({ ...meta, epoch: 99 })).resolves.toBe(false);
    await expect(
      verifyGroupMetadata({ ...meta, members: meta.members.slice(0, 2) }),
    ).resolves.toBe(false);
    await expect(
      verifyGroupMetadata(
        { ...meta, members: meta.members.map((m, i) => (i === 1 ? { ...m, displayName: 'Mallory' } : m)) },
      ),
    ).resolves.toBe(false);
    // Wrong expected creator key.
    const stranger = await generateUserIdentity();
    await expect(
      verifyGroupMetadata(meta, bytesToHex(stranger.ed25519.publicKey)),
    ).resolves.toBe(false);
  });

  it('membership change bumps epoch and removal drops the member', async () => {
    const { creator, carol, meta } = await creatorWithMembers();
    const unsigned = withMembershipChange(meta, {
      removeUserIdHex: bytesToHex(carol.userId),
    });
    expect(unsigned.epoch).toBe(meta.epoch + 1);
    expect(unsigned.members.map((m) => m.displayName)).toEqual(['Alice', 'Bob']);
    const resigned = await signGroupMetadata(unsigned, creator.ed25519.privateKey);
    await expect(verifyGroupMetadata(resigned)).resolves.toBe(true);
  });

  it('strict parser round-trips and rejects malformed metadata', async () => {
    const { meta } = await creatorWithMembers();
    expect(parseSignedGroupMetadata(JSON.parse(JSON.stringify(meta)))).toEqual(meta);
    expect(() => parseSignedGroupMetadata({ ...meta, members: [] })).toThrowError();
    expect(() => parseSignedGroupMetadata({ ...meta, signatureHex: 'abcd' })).toThrowError();
    expect(() => parseSignedGroupMetadata('nope')).toThrowError();
  });
});

describe('fan-out planning', () => {
  it('includes every member device, self-syncs own other devices, excludes revoked + current device', async () => {
    const { creator, bob, carol, meta } = await creatorWithMembers();
    const alicePhone = 'aa'.repeat(16);
    const aliceLaptop = 'ab'.repeat(16);
    const bobPhone = 'bb'.repeat(16);
    const bobLaptop = 'bc'.repeat(16);
    const carolPhone = 'cc'.repeat(16);
    const directory = new Map<string, FanOutDeviceRef[]>([
      [bytesToHex(creator.userId), [
        { userIdHex: bytesToHex(creator.userId), deviceIdHex: alicePhone },
        { userIdHex: bytesToHex(creator.userId), deviceIdHex: aliceLaptop },
        { userIdHex: bytesToHex(creator.userId), deviceIdHex: 'ad'.repeat(16), revoked: true },
      ]],
      [bytesToHex(bob.userId), [
        { userIdHex: bytesToHex(bob.userId), deviceIdHex: bobPhone },
        { userIdHex: bytesToHex(bob.userId), deviceIdHex: bobLaptop },
      ]],
      [bytesToHex(carol.userId), [
        { userIdHex: bytesToHex(carol.userId), deviceIdHex: carolPhone },
      ]],
    ]);

    const plan = buildFanOutPlan(meta, directory, bytesToHex(creator.userId), alicePhone);
    expect(plan).toEqual([
      { userIdHex: bytesToHex(creator.userId), deviceIdHex: aliceLaptop, isSelfSync: true },
      { userIdHex: bytesToHex(bob.userId), deviceIdHex: bobPhone, isSelfSync: false },
      { userIdHex: bytesToHex(bob.userId), deviceIdHex: bobLaptop, isSelfSync: false },
      { userIdHex: bytesToHex(carol.userId), deviceIdHex: carolPhone, isSelfSync: false },
    ]);

    // After Carol's removal (epoch 2), her devices vanish from the plan.
    const unsigned = withMembershipChange(meta, { removeUserIdHex: bytesToHex(carol.userId) });
    const resigned = await signGroupMetadata(unsigned, creator.ed25519.privateKey);
    const plan2 = buildFanOutPlan(resigned, directory, bytesToHex(creator.userId), alicePhone);
    expect(plan2.map((r) => r.deviceIdHex)).toEqual([aliceLaptop, bobPhone, bobLaptop]);
  });

  it('assigns deterministic attribution colors by member index', () => {
    expect(groupMemberColorClass(0)).toBe('text-member-sky');
    expect(groupMemberColorClass(1)).toBe('text-warning');
    expect(groupMemberColorClass(2)).toBe('text-primary');
    expect(groupMemberColorClass(3)).toBe('text-member-sky');
  });
});
