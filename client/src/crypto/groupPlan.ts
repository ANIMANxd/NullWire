/**
 * Pure group fan-out planning + metadata JSON parsing (Prompt 09).
 *
 * Deliberately sodium-free: this module is imported by the main-thread
 * messaging service, so it must not pull libsodium (or the signing
 * helpers in group.ts) into the initial UI bundle. Type-only imports
 * from './group' are erased at compile time. Signing/verification stay
 * in group.ts and run inside the vault worker.
 */

import type { SignedGroupMetadata } from './group';

export interface FanOutDeviceRef {
  userIdHex: string;
  deviceIdHex: string;
  revoked?: boolean;
}

export interface FanOutRecipient {
  userIdHex: string;
  deviceIdHex: string;
  /** True when the recipient is one of the sender's own other devices (self-sync copy). */
  isSelfSync: boolean;
}

/**
 * Build the per-device recipient list for a group send from signed
 * metadata + a device directory (userId → devices). The sender's current
 * device is excluded; the sender's other devices are included as
 * self-sync copies; revoked devices and non-members never appear.
 * Unknown users (no directory entry) contribute no devices — callers
 * supply fallback primary-device entries for legacy single-device users.
 */
export function buildFanOutPlan(
  meta: SignedGroupMetadata,
  directory: ReadonlyMap<string, readonly FanOutDeviceRef[]>,
  ownUserIdHex: string,
  ownDeviceIdHex: string,
): FanOutRecipient[] {
  const ownUser = ownUserIdHex.toLowerCase();
  const ownDevice = ownDeviceIdHex.toLowerCase();
  const plan: FanOutRecipient[] = [];
  const seen = new Set<string>();
  for (const member of meta.members) {
    const userIdHex = member.userIdHex.toLowerCase();
    const devices = directory.get(userIdHex) ?? directory.get(member.userIdHex) ?? [];
    for (const device of devices) {
      const deviceIdHex = device.deviceIdHex.toLowerCase();
      if (device.revoked === true) continue;
      if (deviceIdHex === ownDevice) continue;
      if (seen.has(deviceIdHex)) continue;
      seen.add(deviceIdHex);
      plan.push({ userIdHex, deviceIdHex, isSelfSync: userIdHex === ownUser });
    }
  }
  return plan;
}

const MAX_GROUP_MEMBERS = 30;
const MAX_NAME_CHARS = 64;

function isHexOf(value: unknown, hexChars: number): value is string {
  return typeof value === 'string' && new RegExp(`^[0-9a-fA-F]{${hexChars}}$`).test(value);
}

/** Strictly validate untrusted signed-metadata JSON (vault/network boundary). Pure: no crypto. */
export function parseSignedGroupMetadata(raw: unknown): SignedGroupMetadata {
  if (typeof raw !== 'object' || raw === null) throw new Error('group: invalid metadata');
  const o = raw as Record<string, unknown>;
  if (o['version'] !== 1) throw new Error('group: unsupported metadata version');
  const str = (key: string): string => {
    const v = o[key];
    if (typeof v !== 'string') throw new Error(`group: invalid ${key}`);
    return v;
  };
  const num = (key: string): number => {
    const v = o[key];
    if (typeof v !== 'number' || !Number.isFinite(v)) throw new Error(`group: invalid ${key}`);
    return Math.trunc(v);
  };
  if (!Array.isArray(o['members']) || o['members'].length === 0 || o['members'].length > MAX_GROUP_MEMBERS) {
    throw new Error('group: invalid members');
  }
  const members = (o['members'] as unknown[]).map((rawMember) => {
    if (typeof rawMember !== 'object' || rawMember === null) throw new Error('group: invalid member');
    const m = rawMember as Record<string, unknown>;
    if (!isHexOf(m['userIdHex'], 32) || typeof m['displayName'] !== 'string') {
      throw new Error('group: invalid member');
    }
    return {
      userIdHex: (m['userIdHex'] as string).toLowerCase(),
      displayName: (m['displayName'] as string).slice(0, MAX_NAME_CHARS),
    };
  });
  const groupIdHex = str('groupIdHex').toLowerCase();
  const creatorUserIdHex = str('creatorUserIdHex').toLowerCase();
  const creatorPub = str('creatorUserEd25519PublicKeyHex').toLowerCase();
  const signatureHex = str('signatureHex').toLowerCase();
  if (!isHexOf(groupIdHex, 32) || !isHexOf(creatorUserIdHex, 32) || !isHexOf(creatorPub, 64) || !isHexOf(signatureHex, 128)) {
    throw new Error('group: invalid metadata keys');
  }
  return {
    version: 1,
    groupIdHex,
    name: str('name').slice(0, MAX_NAME_CHARS),
    creatorUserIdHex,
    creatorUserEd25519PublicKeyHex: creatorPub,
    epoch: num('epoch'),
    createdAtMs: num('createdAtMs'),
    members,
    signatureHex,
  };
}
