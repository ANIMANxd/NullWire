import type { DemoConversation, DemoMember } from './demoData';

export interface DemoReply {
  sender: DemoMember;
  senderName: string;
  text: string;
}

const FALLBACKS: Record<string, string[]> = {
  aarav: [
    'Sounds good — I’ll wrap up here and check back in a bit.',
    'Perfect, that works for me. Let’s do it.',
    'Love the energy. Send me the details when you have them.',
  ],
  mira: [
    'Love that direction. Let’s keep it.',
    'That’s a good shout — I’ll make a note.',
    'Yes, exactly what I was thinking.',
  ],
  rohan: [
    'Got it — let me take a look and get back to you.',
    'Nice. I’ll try that on the next pass.',
    'Makes sense to me.',
  ],
  sana: [
    'Ha, yes. Tell me more.',
    'That sounds lovely — count me in.',
    'Okay, now I’m hungry.',
  ],
  dev: [
    'Nice — keep me posted.',
    'That sounds like the right call.',
    'Agreed, let’s run with it.',
  ],
};

function firstName(member: DemoMember): string {
  return member.name.trim().split(/\s+/)[0] ?? member.name;
}

/**
 * Deterministic, local reply generation. No network, no AI API, no randomness.
 */
export function buildDemoReply(
  conversation: DemoConversation,
  userText: string,
  turn: number,
): DemoReply {
  const text = userText.trim();
  const lower = text.toLowerCase();
  const others = conversation.members.filter((m) => m.id !== 'me');
  const sender = conversation.kind === 'group'
    ? (others[turn % Math.max(1, others.length)] ?? others[0] ?? { id: 'friend', name: 'Friend', deviceCount: 1 })
    : (others[0] ?? { id: 'friend', name: 'Friend', deviceCount: 1 });
  const name = firstName(sender);

  let reply: string;
  if (/\b(meet|tomorrow|time|schedule|calendar|works|okay|ok)\b/.test(lower)) {
    reply = `${conversation.kind === 'group' ? name : 'Yes'}, that works for me. Let’s lock it in.`;
  } else if (/\b(photo|image|picture|shot|design|poster|frame)\b/.test(lower)) {
    reply = 'Oh nice — that looks really good. The framing is spot on.';
  } else if (/\b(thanks|thank you|appreciate)\b/.test(lower)) {
    reply = 'Anytime! Shout if you need a hand.';
  } else if (/\b(hello|hi|hey)\b/.test(lower)) {
    reply = conversation.kind === 'group' ? `Hey! ${name} here — good to see you in the group.` : 'Hey! Good to hear from you.';
  } else if (/\b(coffee|chai|tea|food|lunch|dinner|snack)\b/.test(lower)) {
    reply = 'Now I want one too. Next time we’re nearby, let’s make it happen.';
  } else if (/\b(trek|hike|trail|trip|drive|walk)\b/.test(lower)) {
    reply = `${conversation.kind === 'group' ? 'Count me in. ' : ''}I’ll check my shoes and pack the essentials.`;
  } else if (text.endsWith('?')) {
    const answers = [
      'Good question — I think so, let me double-check.',
      'I’d say yes, that sounds right.',
      'Let me look and get back to you in a few minutes.',
    ];
    reply = answers[turn % answers.length] as string;
  } else {
    const options = FALLBACKS[sender.id] ?? [
      'Sounds good to me.',
      'Got it — thanks for the update.',
      'Nice, let’s keep that going.',
    ];
    reply = options[turn % options.length] as string;
  }

  return { sender, senderName: sender.name, text: reply };
}

export function replyDelayMs(turn: number): number {
  return 1150 + ((turn * 317) % 900);
}

