/**
 * Private group chats: client-side encrypted fan-out (Prompt 09).
 *
 * There is no server group state (AGENTS.md §1): the creator signs the
 * group metadata (groupId, name, member UserIDs, epoch) with the User
 * master key, and the signed metadata travels inside E2EE control
 * messages to every member device. Sending is fan-out over the existing
 * per-device Double Ratchet sessions — one ciphertext per authorized
 * device (§MessagingService.sendGroupText) — so forward secrecy and
 * post-compromise recovery come from the 1-to-1 ratchets for free.
 *
 * Membership changes bump `epoch`. A removed member is simply absent
 * from the new member list: fan-out plans built from the new metadata
 * contain none of their devices, so they receive no further ciphertext
 * (and any stale-epoch messages from them are dropped by receivers).
 *
 * Canonical signed bytes (all integers big-endian):
 *   "NullWire-v1-GroupMeta\0" ‖ groupId(16) ‖ creatorUserId(16)
 *   ‖ epoch u32 ‖ createdAtMs u64 ‖ nameLen u16 ‖ name
 *   ‖ memberCount u16 ‖ per member: userId(16) ‖ nameLen u16 ‖ name
 */

import { assertLength, bytesToHex, concatBytes, hexToBytes, utf8Encode } from './bytes';
import { deriveUserId } from './deviceLink';
import { initSodium } from './sodium';

export const GROUP_ID_BYTES = 16;
export const MAX_GROUP_MEMBERS = 30;
const GROUP_DOMAIN = 'NullWire-v1-GroupMeta';
const MAX_NAME_CHARS = 64;

function u16be(v: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, v, false);
  return b;
}

function u32be(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}

function u64be(v: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(Math.trunc(v)), false);
  return b;
}

function hexBytes(value: string, bytes: number, field: string): Uint8Array {
  let out: Uint8Array;
  try {
    out = hexToBytes(value);
  } catch {
    throw new Error(`group: invalid ${field}`);
  }
  assertLength(out, bytes, field);
  return out;
}

function isHexOf(value: unknown, hexChars: number): value is string {
  return typeof value === 'string' && new RegExp(`^[0-9a-fA-F]{${hexChars}}$`).test(value);
}

export interface GroupMember {
  userIdHex: string;
  displayName: string;
}

export interface GroupMetadataUnsigned {
  version: 1;
  groupIdHex: string;
  name: string;
  creatorUserIdHex: string;
  creatorUserEd25519PublicKeyHex: string;
  epoch: number;
  createdAtMs: number;
  members: GroupMember[];
}

export interface SignedGroupMetadata extends GroupMetadataUnsigned {
  signatureHex: string;
}

export function groupSigningBytes(meta: GroupMetadataUnsigned): Uint8Array {
  const parts: Uint8Array[] = [
    utf8Encode(`${GROUP_DOMAIN}\0`),
    hexBytes(meta.groupIdHex, GROUP_ID_BYTES, 'groupId'),
    hexBytes(meta.creatorUserIdHex, 16, 'creator userId'),
    u32be(meta.epoch),
    u64be(meta.createdAtMs),
  ];
  const name = utf8Encode(meta.name.slice(0, MAX_NAME_CHARS));
  parts.push(u16be(name.length), name, u16be(meta.members.length));
  for (const member of meta.members) {
    const memberName = utf8Encode(member.displayName.slice(0, MAX_NAME_CHARS));
    parts.push(hexBytes(member.userIdHex, 16, 'member userId'), u16be(memberName.length), memberName);
  }
  return concatBytes(...parts);
}

/** Sign group metadata (unsigned fields) with the creator's User master key. */
export async function signGroupMetadata(
  meta: GroupMetadataUnsigned,
  creatorUserPrivateKey: Uint8Array,
): Promise<SignedGroupMetadata> {
  const S = await initSodium();
  assertLength(creatorUserPrivateKey, 64, 'creator user private key');
  const signature = S.crypto_sign_detached(groupSigningBytes(meta), creatorUserPrivateKey);
  return { ...meta, signatureHex: bytesToHex(signature) };
}

/**
 * Verify signed group metadata: the creator UserID must derive from the
 * creator public key in the metadata, the signature must verify, and
 * when `expectedCreatorPublicKeyHex` is given it must match. Never throws.
 */
export async function verifyGroupMetadata(
  meta: SignedGroupMetadata,
  expectedCreatorPublicKeyHex?: string,
): Promise<boolean> {
  try {
    if (meta.version !== 1) return false;
    if (!isHexOf(meta.creatorUserEd25519PublicKeyHex, 64)) return false;
    if (expectedCreatorPublicKeyHex !== undefined &&
      meta.creatorUserEd25519PublicKeyHex.toLowerCase() !== expectedCreatorPublicKeyHex.toLowerCase()) {
      return false;
    }
    const derived = await deriveUserId(hexBytes(meta.creatorUserEd25519PublicKeyHex, 32, 'creator pubkey'));
    if (bytesToHex(derived) !== meta.creatorUserIdHex.toLowerCase()) return false;
    hexBytes(meta.groupIdHex, GROUP_ID_BYTES, 'groupId');
    if (!Number.isInteger(meta.epoch) || meta.epoch < 1) return false;
    if (meta.members.length === 0 || meta.members.length > MAX_GROUP_MEMBERS) return false;
    const seen = new Set<string>();
    for (const member of meta.members) {
      hexBytes(member.userIdHex, 16, 'member userId');
      const key = member.userIdHex.toLowerCase();
      if (seen.has(key)) return false;
      seen.add(key);
    }
    const S = await initSodium();
    const signature = hexBytes(meta.signatureHex, 64, 'group signature');
    return S.crypto_sign_verify_detached(signature, groupSigningBytes(meta), hexBytes(meta.creatorUserEd25519PublicKeyHex, 32, 'creator pubkey'));
  } catch {
    return false;
  }
}

/** Build + sign fresh group metadata (epoch 1 unless specified). */
export async function createSignedGroupMetadata(input: {
  creatorUserPrivateKey: Uint8Array;
  creatorUserPublicKey: Uint8Array;
  name: string;
  members: GroupMember[];
  createdAtMs: number;
  groupIdHex?: string;
  epoch?: number;
}): Promise<SignedGroupMetadata> {
  const S = await initSodium();
  const creatorUserId = await deriveUserId(input.creatorUserPublicKey);
  const members: GroupMember[] = [];
  const seen = new Set<string>();
  for (const member of input.members) {
    const userIdHex = member.userIdHex.toLowerCase();
    hexBytes(userIdHex, 16, 'member userId');
    if (seen.has(userIdHex)) continue;
    seen.add(userIdHex);
    members.push({ userIdHex, displayName: member.displayName.slice(0, MAX_NAME_CHARS) });
    if (members.length >= MAX_GROUP_MEMBERS) break;
  }
  if (members.length === 0) throw new Error('group: at least one member is required');
  const unsigned: GroupMetadataUnsigned = {
    version: 1,
    groupIdHex: (input.groupIdHex ?? bytesToHex(S.randombytes_buf(GROUP_ID_BYTES))).toLowerCase(),
    name: input.name.trim().slice(0, MAX_NAME_CHARS) || 'Group',
    creatorUserIdHex: bytesToHex(creatorUserId),
    creatorUserEd25519PublicKeyHex: bytesToHex(input.creatorUserPublicKey),
    epoch: input.epoch ?? 1,
    createdAtMs: Math.trunc(input.createdAtMs),
    members,
  };
  return signGroupMetadata(unsigned, input.creatorUserPrivateKey);
}

/**
 * Derive the next-epoch unsigned metadata for a membership change.
 * The caller re-signs with the creator key (only the creator manages
 * membership in v1). Member order is preserved; additions append.
 */
export function withMembershipChange(
  meta: SignedGroupMetadata,
  change: { add?: GroupMember; removeUserIdHex?: string; name?: string },
): GroupMetadataUnsigned {
  let members = meta.members.map((m) => ({ ...m }));
  if (change.removeUserIdHex !== undefined) {
    const remove = change.removeUserIdHex.toLowerCase();
    members = members.filter((m) => m.userIdHex.toLowerCase() !== remove);
  }
  if (change.add !== undefined) {
    const add = { userIdHex: change.add.userIdHex.toLowerCase(), displayName: change.add.displayName.slice(0, MAX_NAME_CHARS) };
    if (!members.some((m) => m.userIdHex === add.userIdHex) && members.length < MAX_GROUP_MEMBERS) {
      members.push(add);
    }
  }
  if (members.length === 0) throw new Error('group: cannot remove the last member');
  return {
    version: 1,
    groupIdHex: meta.groupIdHex,
    name: (change.name?.trim().slice(0, MAX_NAME_CHARS) || meta.name),
    creatorUserIdHex: meta.creatorUserIdHex,
    creatorUserEd25519PublicKeyHex: meta.creatorUserEd25519PublicKeyHex,
    epoch: meta.epoch + 1,
    createdAtMs: meta.createdAtMs,
    members,
  };
}

// NOTE: parseSignedGroupMetadata + buildFanOutPlan live in ./groupPlan
// (sodium-free) so main-thread messaging can import them without pulling
// libsodium into the initial UI bundle. Signing/verification stay here
// and run inside the vault worker.

// --- fan-out planning -----------------------------------------------------------
// buildFanOutPlan lives in ./groupPlan (sodium-free; see note above).

/**
 * Deterministic attribution colors for group members (design system):
 * sky → warning → primary, cycling by member-list index so every device
 * renders the same color for the same member.
 */
export const GROUP_MEMBER_COLORS = ['text-member-sky', 'text-warning', 'text-primary'] as const;

export function groupMemberColorClass(memberIndex: number): string {
  const idx = ((memberIndex % GROUP_MEMBER_COLORS.length) + GROUP_MEMBER_COLORS.length) % GROUP_MEMBER_COLORS.length;
  return GROUP_MEMBER_COLORS[idx] as string;
}
