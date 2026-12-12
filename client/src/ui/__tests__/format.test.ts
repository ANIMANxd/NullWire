import { describe, expect, it } from 'vitest';

import {
  callEventLabel,
  detectInAppBrowser,
  formatBubbleTime,
  formatBytes,
  formatCallDurationSec,
  formatChatTime,
  formatDurationMs,
  formatMessageDayDivider,
  formatSafetyDigits,
  initialsOf,
  isSameCalendarDay,
  messagePreviewText,
  normalizedBarHeights,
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

  it('formatMessageDayDivider: Today / Yesterday / 12 Dec / prior year', () => {
    const now = new Date(2026, 11, 12, 15, 30).getTime();
    expect(formatMessageDayDivider(new Date(2026, 11, 12, 0, 1).getTime(), now)).toBe('Today');
    expect(formatMessageDayDivider(new Date(2026, 11, 11, 23, 59).getTime(), now)).toBe('Yesterday');
    expect(formatMessageDayDivider(new Date(2026, 11, 2, 9, 0).getTime(), now)).toBe('2 Dec');
    expect(formatMessageDayDivider(new Date(2025, 11, 12, 9, 0).getTime(), now)).toBe('12 Dec 2025');
    expect(isSameCalendarDay(new Date(2026, 11, 12, 1, 0).getTime(), new Date(2026, 11, 12, 23, 0).getTime())).toBe(true);
    expect(isSameCalendarDay(new Date(2026, 11, 12, 23, 0).getTime(), new Date(2026, 11, 13, 0, 0).getTime())).toBe(false);
  });

  it('normalizedBarHeights scales peaks to [18,100] relative to clip max', () => {
    const heights = normalizedBarHeights([0.01, 0.02, 0.04], 3);
    expect(heights).toHaveLength(3);
    expect(Math.max(...heights)).toBe(100);
    expect(Math.min(...heights)).toBeGreaterThanOrEqual(18);
    expect(normalizedBarHeights([], 28)).toHaveLength(28);
    expect(normalizedBarHeights([0, 0, 0], 4)).toEqual([18, 18, 18, 18]);
    // A quiet clip (max 0.04) still renders a full-height peak bar.
    expect(heights[2]).toBe(100);
  });

  it('messagePreviewText summarizes kinds for reply quotes', () => {
    expect(messagePreviewText({ kind: 'text', text: '  hello\n world  ' })).toBe('hello world');
    expect(messagePreviewText({ kind: 'image' })).toBe('Photo');
    expect(messagePreviewText({ kind: 'voice' })).toBe('Voice note');
    expect(messagePreviewText({ kind: 'file', filename: 'a.pdf' })).toBe('a.pdf');
    expect(messagePreviewText({ kind: 'file' })).toBe('File');
  });

  it('call labels: MM:SS duration + outcome pills', () => {
    expect(formatCallDurationSec(0)).toBe('00:00');
    expect(formatCallDurationSec(102)).toBe('01:42');
    expect(formatCallDurationSec(3661)).toBe('61:01');
    expect(callEventLabel({ mediaType: 'video', direction: 'outgoing', outcome: 'completed', durationSec: 102 })).toBe('Video call • 01:42');
    expect(callEventLabel({ mediaType: 'voice', direction: 'incoming', outcome: 'missed', durationSec: 0 })).toBe('Missed voice call');
    expect(callEventLabel({ mediaType: 'video', direction: 'incoming', outcome: 'declined', durationSec: 0 })).toBe('Declined video call');
    expect(callEventLabel({ mediaType: 'voice', direction: 'outgoing', outcome: 'declined', durationSec: 0 })).toBe('Voice call declined');
    expect(callEventLabel({ mediaType: 'voice', direction: 'outgoing', outcome: 'failed', durationSec: 0 })).toBe('Voice call failed');
    expect(
      callEventLabel({ mediaType: 'video', direction: 'outgoing', outcome: 'failed', durationSec: 0, failureReason: 'Peer offline' }),
    ).toBe('Video call failed — Peer offline');
    expect(
      callEventLabel({ mediaType: 'voice', direction: 'outgoing', outcome: 'failed', durationSec: 0, failureReason: 'Camera/mic permission denied' }),
    ).toBe('Voice call failed — Camera/mic permission denied');
  });

  it('detectInAppBrowser flags restricted WebViews, not regular browsers', () => {
    expect(detectInAppBrowser('Mozilla/5.0 (iPhone) AppleWebKit/605.1.15 Instagram 320.0.0.0 (iPhone12,1; iOS 17_0)')).toBe(true);
    expect(detectInAppBrowser('Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 FBAN/FBIOS;FBAV/430.0.0')).toBe(true);
    expect(detectInAppBrowser('Mozilla/5.0 (Linux; Android 14) WhatsApp/2.24')).toBe(true);
    expect(detectInAppBrowser('Mozilla/5.0 (iPhone) MicroMessenger/8.0.40')).toBe(true);
    expect(detectInAppBrowser('Mozilla/5.0 (Linux; Android 14; Pixel) AppleWebKit/537.36 Chrome/126 Mobile Safari/537.36')).toBe(false);
    expect(detectInAppBrowser('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) AppleWebKit/605.1.15 Safari/604.1')).toBe(false);
    expect(detectInAppBrowser('Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/126 Safari/537.36')).toBe(false);
  });

  it('payloadText extracts {text} and plain strings', () => {
    expect(payloadText({ text: 'hi' })).toBe('hi');
    expect(payloadText('plain')).toBe('plain');
    expect(payloadText({ other: 1 })).toBe('');
    expect(payloadText(null)).toBe('');
  });
});
