import { DEMO_FILE_SAMPLE } from './demoMedia';

export type DemoTheme = 'dark' | 'light';
export type DemoMessageStatus = 'queued' | 'sent' | 'delivered';
export type DemoMessageKind = 'text' | 'image' | 'file';

export interface DemoReaction {
  emoji: string;
  count: number;
  mine: boolean;
}

export interface DemoMessage {
  id: string;
  conversationId: string;
  senderId: string;
  senderName: string;
  mine: boolean;
  kind: DemoMessageKind;
  text?: string;
  mediaKey?: string;
  fileName?: string;
  fileSize?: string;
  fileContent?: string;
  createdAt: number;
  status?: DemoMessageStatus;
  replyToId?: string;
  reactions: DemoReaction[];
}

export interface DemoMember {
  id: string;
  name: string;
  deviceCount: number;
}

export interface DemoConversation {
  id: string;
  kind: 'direct' | 'group';
  title: string;
  verified: boolean;
  members: DemoMember[];
  safetyDigits: string;
  sampleDeviceId: string;
  unreadCount: number;
  messages: DemoMessage[];
}

export interface DemoState {
  conversations: DemoConversation[];
  activeConversationId: string;
  theme: DemoTheme;
}

const SELF = { id: 'me', name: 'You', deviceCount: 1 } as const;

const DIRECT_MEMBERS: Record<string, DemoMember> = {
  aarav: { id: 'aarav', name: 'Aarav Sharma', deviceCount: 2 },
  mira: { id: 'mira', name: 'Mira Kapoor', deviceCount: 1 },
  sana: { id: 'sana', name: 'Sana Khan', deviceCount: 2 },
  rohan: { id: 'rohan', name: 'Rohan Iyer', deviceCount: 1 },
  dev: { id: 'dev', name: 'Dev Patel', deviceCount: 1 },
};

export function sampleSafetyDigits(seed: string): string {
  let hash = 2166136261 >>> 0;
  for (let i = 0; i < seed.length; i++) {
    hash ^= seed.charCodeAt(i);
    hash = Math.imul(hash, 16777619) >>> 0;
  }
  let out = '';
  for (let i = 0; i < 60; i++) {
    hash ^= hash << 13;
    hash ^= hash >>> 17;
    hash ^= hash << 5;
    out += String((hash >>> 0) % 10);
  }
  return out;
}

export function sampleDeviceId(seed: string): string {
  let hash = 5381;
  for (let i = 0; i < seed.length; i++) hash = ((hash << 5) + hash + seed.charCodeAt(i)) >>> 0;
  let out = '';
  for (let i = 0; i < 32; i++) {
    hash = Math.imul(hash ^ (i + 17), 2654435761) >>> 0;
    out += (hash & 0xf).toString(16);
  }
  return out;
}

function makeMessage(input: {
  id: string;
  conversationId: string;
  sender: 'me' | DemoMember;
  createdAt: number;
  kind?: DemoMessageKind;
  text?: string;
  mediaKey?: string;
  fileName?: string;
  fileSize?: string;
  fileContent?: string;
  status?: DemoMessageStatus;
  replyToId?: string;
  reactions?: DemoReaction[];
}): DemoMessage {
  const mine = input.sender === 'me';
  const senderMember = input.sender === 'me' ? null : input.sender;
  return {
    id: input.id,
    conversationId: input.conversationId,
    senderId: senderMember === null ? 'me' : senderMember.id,
    senderName: senderMember === null ? 'You' : senderMember.name,
    mine,
    kind: input.kind ?? 'text',
    ...(input.text !== undefined ? { text: input.text } : {}),
    ...(input.mediaKey !== undefined ? { mediaKey: input.mediaKey } : {}),
    ...(input.fileName !== undefined ? { fileName: input.fileName } : {}),
    ...(input.fileSize !== undefined ? { fileSize: input.fileSize } : {}),
    ...(input.fileContent !== undefined ? { fileContent: input.fileContent } : {}),
    createdAt: input.createdAt,
    ...(mine ? { status: input.status ?? 'delivered' } : {}),
    ...(input.replyToId !== undefined ? { replyToId: input.replyToId } : {}),
    reactions: (input.reactions ?? []).map((r) => ({ ...r })),
  };
}

/**
 * Fresh in-memory sample data. Called on first demo load and on Reset Demo; no
 * values are ever persisted or shared with the production vault.
 */
export function createInitialDemoState(now: number = Date.now()): DemoState {
  const min = 60_000;
  const hour = 60 * min;
  const day = 24 * hour;

  const aarav = DIRECT_MEMBERS['aarav'] as DemoMember;
  const mira = DIRECT_MEMBERS['mira'] as DemoMember;
  const sana = DIRECT_MEMBERS['sana'] as DemoMember;
  const rohan = DIRECT_MEMBERS['rohan'] as DemoMember;
  const dev = DIRECT_MEMBERS['dev'] as DemoMember;

  const aaravConv: DemoConversation = {
    id: 'demo-aarav',
    kind: 'direct',
    title: aarav.name,
    verified: true,
    members: [SELF, aarav],
    safetyDigits: sampleSafetyDigits('aarav-demo'),
    sampleDeviceId: sampleDeviceId('aarav-demo'),
    unreadCount: 0,
    messages: [
      makeMessage({ id: 'msg-aarav-1', conversationId: 'demo-aarav', sender: aarav, createdAt: now - 2 * hour - 10 * min, text: 'Reached the studio early — coffee is on me ☕' }),
      makeMessage({ id: 'msg-aarav-2', conversationId: 'demo-aarav', sender: 'me', createdAt: now - 2 * hour - 4 * min, text: "Perfect. I'll be there in ten minutes.", status: 'delivered' }),
      makeMessage({ id: 'msg-aarav-3', conversationId: 'demo-aarav', sender: aarav, createdAt: now - 1 * hour - 48 * min, kind: 'image', mediaKey: 'sunrise' }),
      makeMessage({
        id: 'msg-aarav-4',
        conversationId: 'demo-aarav',
        sender: 'me',
        createdAt: now - 1 * hour - 44 * min,
        text: 'That light is unreal. Saved it.',
        status: 'delivered',
        reactions: [{ emoji: '❤️', count: 1, mine: false }],
      }),
      makeMessage({ id: 'msg-aarav-5', conversationId: 'demo-aarav', sender: aarav, createdAt: now - 5 * min, text: 'Also booked the table for 8 pm. Does that still work?' }),
    ],
  };

  const miraConv: DemoConversation = {
    id: 'demo-mira',
    kind: 'direct',
    title: mira.name,
    verified: true,
    members: [SELF, mira],
    safetyDigits: sampleSafetyDigits('mira-demo'),
    sampleDeviceId: sampleDeviceId('mira-demo'),
    unreadCount: 2,
    messages: [
      makeMessage({ id: 'msg-mira-1', conversationId: 'demo-mira', sender: mira, createdAt: now - 4 * hour, text: 'The print proofs arrived!' }),
      makeMessage({ id: 'msg-mira-2', conversationId: 'demo-mira', sender: mira, createdAt: now - 4 * hour + 1 * min, kind: 'image', mediaKey: 'studio' }),
      makeMessage({ id: 'msg-mira-3', conversationId: 'demo-mira', sender: 'me', createdAt: now - 3 * hour - 48 * min, text: 'The colours look so much better in print.', status: 'delivered' }),
      makeMessage({ id: 'msg-mira-4', conversationId: 'demo-mira', sender: mira, createdAt: now - 3 * hour - 42 * min, text: "Right? I'm keeping this one for the studio wall.", reactions: [{ emoji: '🔥', count: 1, mine: true }] }),
      makeMessage({ id: 'msg-mira-5', conversationId: 'demo-mira', sender: mira, createdAt: now - 13 * min, text: 'Want me to bring the spare sample tomorrow?' }),
      makeMessage({ id: 'msg-mira-6', conversationId: 'demo-mira', sender: mira, createdAt: now - 11 * min, text: 'Also say hi to Aarav!' }),
    ],
  };

  const trekConv: DemoConversation = {
    id: 'demo-trek',
    kind: 'group',
    title: 'Weekend Trek',
    verified: false,
    members: [SELF, aarav, mira, rohan, sana],
    safetyDigits: sampleSafetyDigits('trek-demo'),
    sampleDeviceId: sampleDeviceId('trek-demo'),
    unreadCount: 1,
    messages: [
      makeMessage({ id: 'msg-trek-1', conversationId: 'demo-trek', sender: rohan, createdAt: now - day - 2 * hour, text: 'Trail map is up — 12 km loop, easy start.' }),
      makeMessage({ id: 'msg-trek-2', conversationId: 'demo-trek', sender: rohan, createdAt: now - day - 2 * hour + 1 * min, kind: 'image', mediaKey: 'trek' }),
      makeMessage({ id: 'msg-trek-3', conversationId: 'demo-trek', sender: mira, createdAt: now - day - 1 * hour - 55 * min, text: "I'm in for the early alarm. Those views are worth it.", replyToId: 'msg-trek-2', reactions: [{ emoji: '🎉', count: 2, mine: false }] }),
      makeMessage({ id: 'msg-trek-4', conversationId: 'demo-trek', sender: 'me', createdAt: now - day - 1 * hour - 45 * min, text: 'Same. I can drive four people from the north gate.', status: 'delivered' }),
      makeMessage({ id: 'msg-trek-5', conversationId: 'demo-trek', sender: rohan, createdAt: now - day - 1 * hour - 30 * min, kind: 'file', fileName: DEMO_FILE_SAMPLE.name, fileSize: DEMO_FILE_SAMPLE.sizeLabel, fileContent: DEMO_FILE_SAMPLE.content }),
      makeMessage({ id: 'msg-trek-6', conversationId: 'demo-trek', sender: sana, createdAt: now - 55 * min, text: "I'll bring the extra headlamps and filter." }),
    ],
  };

  const sanaConv: DemoConversation = {
    id: 'demo-sana',
    kind: 'direct',
    title: sana.name,
    verified: true,
    members: [SELF, sana],
    safetyDigits: sampleSafetyDigits('sana-demo'),
    sampleDeviceId: sampleDeviceId('sana-demo'),
    unreadCount: 0,
    messages: [
      makeMessage({ id: 'msg-sana-1', conversationId: 'demo-sana', sender: sana, createdAt: now - day - 3 * hour, text: 'Rainy evening = chai weather.' }),
      makeMessage({ id: 'msg-sana-2', conversationId: 'demo-sana', sender: sana, createdAt: now - day - 2 * hour - 58 * min, kind: 'image', mediaKey: 'chai', reactions: [{ emoji: '😍', count: 1, mine: true }] }),
      makeMessage({ id: 'msg-sana-3', conversationId: 'demo-sana', sender: 'me', createdAt: now - day - 2 * hour - 50 * min, text: "That cup looks perfect. What's in it?", status: 'delivered' }),
      makeMessage({ id: 'msg-sana-4', conversationId: 'demo-sana', sender: sana, createdAt: now - day - 2 * hour - 45 * min, text: 'Ginger, cardamom, and a little too much sugar.' }),
    ],
  };

  const rohanConv: DemoConversation = {
    id: 'demo-rohan',
    kind: 'direct',
    title: rohan.name,
    verified: false,
    members: [SELF, rohan],
    safetyDigits: sampleSafetyDigits('rohan-demo'),
    sampleDeviceId: sampleDeviceId('rohan-demo'),
    unreadCount: 0,
    messages: [
      makeMessage({ id: 'msg-rohan-1', conversationId: 'demo-rohan', sender: rohan, createdAt: now - day - 4 * hour, text: 'Tried the 35mm lens on the old bridge.' }),
      makeMessage({ id: 'msg-rohan-2', conversationId: 'demo-rohan', sender: 'me', createdAt: now - day - 3 * hour - 55 * min, text: 'How did the edge sharpness look?', status: 'delivered' }),
      makeMessage({ id: 'msg-rohan-3', conversationId: 'demo-rohan', sender: rohan, createdAt: now - day - 3 * hour - 50 * min, text: "Surprisingly clean. I'll send the frames over." }),
    ],
  };

  const devConv: DemoConversation = {
    id: 'demo-dev',
    kind: 'direct',
    title: dev.name,
    verified: false,
    members: [SELF, dev],
    safetyDigits: sampleSafetyDigits('dev-demo'),
    sampleDeviceId: sampleDeviceId('dev-demo'),
    unreadCount: 0,
    messages: [
      makeMessage({ id: 'msg-dev-1', conversationId: 'demo-dev', sender: dev, createdAt: now - 2 * day - hour, text: 'That launch page draft is looking sharp.' }),
      makeMessage({ id: 'msg-dev-2', conversationId: 'demo-dev', sender: 'me', createdAt: now - 2 * day - 55 * min, text: 'Thanks! Still polishing the copy.', status: 'delivered' }),
      makeMessage({ id: 'msg-dev-3', conversationId: 'demo-dev', sender: dev, createdAt: now - 2 * day - 50 * min, text: 'Send it over when it is ready for a second pair of eyes.' }),
    ],
  };

  const designConv: DemoConversation = {
    id: 'demo-design',
    kind: 'group',
    title: 'Design Crew',
    verified: false,
    members: [SELF, mira, rohan, sana],
    safetyDigits: sampleSafetyDigits('design-demo'),
    sampleDeviceId: sampleDeviceId('design-demo'),
    unreadCount: 0,
    messages: [
      makeMessage({ id: 'msg-design-1', conversationId: 'demo-design', sender: mira, createdAt: now - 2 * day - 5 * hour, kind: 'image', mediaKey: 'poster' }),
      makeMessage({ id: 'msg-design-2', conversationId: 'demo-design', sender: rohan, createdAt: now - 2 * day - 4 * hour - 55 * min, text: 'The type hierarchy reads much better now.' }),
      makeMessage({ id: 'msg-design-3', conversationId: 'demo-design', sender: sana, createdAt: now - 2 * day - 4 * hour - 50 * min, text: 'Agreed. Keep the margin generous around the mark.' }),
      makeMessage({ id: 'msg-design-4', conversationId: 'demo-design', sender: 'me', createdAt: now - 2 * day - 4 * hour - 40 * min, text: "I'll prep the final export tonight.", status: 'delivered' }),
    ],
  };

  return {
    conversations: [aaravConv, miraConv, trekConv, sanaConv, rohanConv, devConv, designConv],
    activeConversationId: aaravConv.id,
    theme: 'dark',
  };
}

export function lastMessageOf(conversation: DemoConversation): DemoMessage | undefined {
  return conversation.messages[conversation.messages.length - 1];
}

export function previewOf(message: DemoMessage | undefined): string {
  if (message === undefined) return 'Say hello — simulated demo chat';
  if (message.kind === 'image') return `${message.senderId === 'me' ? 'You: ' : ''}Photo`;
  if (message.kind === 'file') return `${message.senderId === 'me' ? 'You: ' : ''}${message.fileName ?? 'File'}`;
  const text = (message.text ?? '').replace(/\s+/g, ' ').trim();
  return `${message.senderId === 'me' ? 'You: ' : ''}${text.length > 72 ? `${text.slice(0, 72)}…` : text}`;
}
