import { describe, expect, it } from 'vitest';

import {
  formatBubbleTime,
  formatBytes,
  formatChatTime,
  formatDurationMs,
  formatSafetyDigits,
  initialsOf,
  payloadText,
} from '../format';

describe('chat formatting helpers', () => {
  it('initialsOf handles one/two/empty names', () => {
    expect(initialsOf('Aarav')).toBe('AA');
    expect(initialsOf('Aarav Mehta')).toBe('AM');
    expect(initialsOf('  ')).toBe('?');
  });

  it('formatChatTime: today HH:MM, yesterday, older date', () => {
    const now = new Date(2026, 11, 12, 15, 30).getTime();
    expect(formatChatTime(new Date(2026, 11, 12, 9, 5).getTime(), now)).toBe('09:05');
    expect(formatChatTime(new Date(2026, 11, 11, 23, 59).getTime(), now)).toBe('Yesterday');
    expect(formatChatTime(new Date(2026, 0, 3, 8, 0).getTime(), now)).toBe('03.01.2026');
  });

  it('formatBubbleTime is zero-padded 24h', () => {
    expect(formatBubbleTime(new Date(2026, 5, 1, 7, 4).getTime())).toBe('07:04');
  });

  it('formatSafetyDigits groups by five', () => {
    const groups = formatSafetyDigits('12345'.repeat(12));
    expect(groups).toHaveLength(12);
    expect(groups[0]).toBe('12345');
  });

  it('formatBytes: SI units like the design pills', () => {
    expect(formatBytes(512)).toBe('512 B');
    expect(formatBytes(142 * 1024)).toBe('142 KB');
    expect(formatBytes(Math.round(6.4 * 1024 * 1024))).toBe('6.4 MB');
    expect(formatBytes(0)).toBe('0 B');
  });

  it('formatDurationMs: m:ss for voice notes', () => {
    expect(formatDurationMs(0)).toBe('0:00');
    expect(formatDurationMs(24_000)).toBe('0:24');
    expect(formatDurationMs(65_000)).toBe('1:05');
    expect(formatDurationMs(300_000)).toBe('5:00');
  });

  it('payloadText extracts {text} and plain strings', () => {
    expect(payloadText({ text: 'hi' })).toBe('hi');
    expect(payloadText('plain')).toBe('plain');
    expect(payloadText({ other: 1 })).toBe('');
    expect(payloadText(null)).toBe('');
  });
});
