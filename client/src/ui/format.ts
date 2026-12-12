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

/** Alias kept for call-site readability (`HH:MM` sent time). */
export const formatTime = formatBubbleTime;

const MONTH_SHORT = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;

/** True when both timestamps fall on the same local calendar day. */
export function isSameCalendarDay(a: number, b: number): boolean {
  const da = new Date(a);
  const db = new Date(b);
  return da.getFullYear() === db.getFullYear() && da.getMonth() === db.getMonth() && da.getDate() === db.getDate();
}

/** Chat date-divider label: `Today`, `Yesterday`, otherwise `12 Dec` (year appended for other years). */
export function formatMessageDayDivider(ts: number, now: number = Date.now()): string {
  const d = new Date(ts);
  const n = new Date(now);
  if (isSameCalendarDay(ts, now)) return 'Today';
  const yesterday = new Date(n);
  yesterday.setDate(n.getDate() - 1);
  if (isSameCalendarDay(ts, yesterday.getTime())) return 'Yesterday';
  const label = `${d.getDate()} ${MONTH_SHORT[d.getMonth()]}`;
  return d.getFullYear() === n.getFullYear() ? label : `${label} ${d.getFullYear()}`;
}

/**
 * Peak-normalize voice amplitudes for rendering: bucket `peaks` into
 * `barCount` bars, scale each bar's max to the clip max, and map the
 * result to a height percent in [18, 100] so quiet clips stay legible.
 * An all-silent/empty clip renders at the 18% floor with a gentle sine
 * variation instead of a flat line.
 */
export function normalizedBarHeights(peaks: readonly number[], barCount: number): number[] {
  const count = Math.max(1, Math.trunc(barCount));
  if (peaks.length === 0) {
    return Array.from({ length: count }, (_, i) => Math.round(32 + 14 * Math.abs(Math.sin(i * 1.7))));
  }
  const buckets: number[] = [];
  let max = 0;
  for (let i = 0; i < count; i++) {
    const start = Math.floor((i * peaks.length) / count);
    const end = Math.max(start + 1, Math.floor(((i + 1) * peaks.length) / count));
    let bucketMax = 0;
    for (let j = start; j < Math.min(end, peaks.length); j++) {
      const v = peaks[j] ?? 0;
      if (Number.isFinite(v) && v > bucketMax) bucketMax = v;
    }
    buckets.push(bucketMax);
    if (bucketMax > max) max = bucketMax;
  }
  if (max <= 0) return buckets.map(() => 18);
  return buckets.map((v) => Math.round(18 + 82 * (v / max)));
}

/** Call duration as `MM:SS` (e.g. `01:42`); minutes grow past 59 naturally. */
export function formatCallDurationSec(durationSec: number): string {
  const total = Math.max(0, Math.trunc(durationSec));
  const m = String(Math.floor(total / 60)).padStart(2, '0');
  const s = String(total % 60).padStart(2, '0');
  return `${m}:${s}`;
}

/** One-line chat pill / preview label for a call event (Bug 4). */
export function callEventLabel(input: {
  mediaType: 'voice' | 'video';
  direction: 'outgoing' | 'incoming';
  outcome: 'completed' | 'missed' | 'declined' | 'failed';
  durationSec: number;
  failureReason?: string;
}): string {
  const kind = input.mediaType === 'video' ? 'Video' : 'Voice';
  switch (input.outcome) {
    case 'completed':
      return `${kind} call • ${formatCallDurationSec(input.durationSec)}`;
    case 'missed':
      return `Missed ${kind.toLowerCase()} call`;
    case 'declined':
      return input.direction === 'incoming' ? `Declined ${kind.toLowerCase()} call` : `${kind} call declined`;
    case 'failed':
      return input.failureReason !== undefined && input.failureReason.length > 0
        ? `${kind} call failed — ${input.failureReason}`
        : `${kind} call failed`;
  }
}

/**
 * Restricted in-app-browser (WebView) detection (Fix 3): Instagram /
 * Facebook / WhatsApp / Snapchat / LINE / WeChat / LinkedIn / TikTok
 * WebViews block or degrade WebRTC calls, push, and durable storage.
 */
export function detectInAppBrowser(userAgent: string): boolean {
  return /(Instagram|FBAN|FBAV|WhatsApp|Snapchat|MicroMessenger|LinkedInApp|TikTok|\bLine\/)/i.test(userAgent);
}

/** Compact one-line preview of a message for reply quotes / bars. */
export function messagePreviewText(msg: { kind: string; text?: string; filename?: string }): string {
  switch (msg.kind) {
    case 'image':
      return 'Photo';
    case 'voice':
      return 'Voice note';
    case 'file':
      return msg.filename ?? 'File';
    default: {
      const text = (msg.text ?? '').trim().replace(/\s+/g, ' ');
      return text.length > 120 ? `${text.slice(0, 120)}…` : text;
    }
  }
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
