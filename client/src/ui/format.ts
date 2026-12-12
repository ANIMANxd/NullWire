/**
 * Pure display-formatting helpers for chat UI (no crypto, no DOM):
 * timestamps (24h HH:MM / Yesterday / date), initials, safety-number
 * grouping, and payload text extraction from encrypted DB rows.
 */

export function initialsOf(name: string): string {
  const parts = name.trim().split(/\s+/).filter((p) => p.length > 0);
  if (parts.length === 0) return '?';
  if (parts.length === 1) {
    return (parts[0] as string).slice(0, 2).toUpperCase();
  }
  return `${(parts[0] as string).charAt(0)}${(parts[1] as string).charAt(0)}`.toUpperCase();
}

/** `HH:MM` today, `Yesterday` yesterday, otherwise `DD.MM.YYYY` (all tabular). */
export function formatChatTime(ts: number, now: number = Date.now()): string {
  const d = new Date(ts);
  const n = new Date(now);
  const sameDay = d.getFullYear() === n.getFullYear() && d.getMonth() === n.getMonth() && d.getDate() === n.getDate();
  if (sameDay) {
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }
  const yesterday = new Date(n);
  yesterday.setDate(n.getDate() - 1);
  if (d.getFullYear() === yesterday.getFullYear() && d.getMonth() === yesterday.getMonth() && d.getDate() === yesterday.getDate()) {
    return 'Yesterday';
  }
  return `${String(d.getDate()).padStart(2, '0')}.${String(d.getMonth() + 1).padStart(2, '0')}.${d.getFullYear()}`;
}

/** Bubble timestamp: always HH:MM. */
export function formatBubbleTime(ts: number): string {
  const d = new Date(ts);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

/** Group a 60-digit safety number into 12 groups of 5. */
export function formatSafetyDigits(digits: string): string[] {
  const groups: string[] = [];
  for (let i = 0; i < digits.length; i += 5) {
    groups.push(digits.slice(i, i + 5));
  }
  return groups;
}

/** SI size: `142 KB`, `6.4 MB`, `900 B` (tabular in UI). */
export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = bytes;
  let unit = 'B';
  for (const u of units) {
    value /= 1024;
    unit = u;
    if (value < 1024) break;
  }
  const text = value >= 100 ? String(Math.round(value)) : value.toFixed(1).replace(/\.0$/, '');
  return `${text} ${unit}`;
}

/** Voice duration: `0:24`, `1:05` (tabular in UI). */
export function formatDurationMs(ms: number): string {
  const totalSec = Math.max(0, Math.round(ms / 1000));
  const m = Math.floor(totalSec / 60);
  const s = String(totalSec % 60).padStart(2, '0');
  return `${m}:${s}`;
}

/**
 * Group member attribution colors (Prompt 09; mirrors the deterministic
 * palette in crypto/group.ts — sky → warning → primary by member index).
 */
export const MEMBER_COLOR_CLASSES = ['text-member-sky', 'text-warning', 'text-primary'] as const;

export function memberColorClass(memberIndex: number): string {
  const len = MEMBER_COLOR_CLASSES.length;
  return MEMBER_COLOR_CLASSES[((memberIndex % len) + len) % len] as string;
}

/** Extract display text from a decrypted message payload (Prompt 04 rows). */
export function payloadText(payload: unknown): string {
  if (typeof payload === 'string') return payload;
  if (typeof payload === 'object' && payload !== null) {
    const text = (payload as { text?: unknown }).text;
    if (typeof text === 'string') return text;
  }
  return '';
}
