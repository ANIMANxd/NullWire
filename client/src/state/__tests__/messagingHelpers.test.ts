import { describe, expect, it } from 'vitest';

import { sanitizeReplyToId, sanitizeSenderDisplayName } from '../messaging';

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

  it('sanitizeReplyToId accepts only 16-byte hex ids (lowercased)', () => {
    expect(sanitizeReplyToId('AB'.repeat(16))).toBe('ab'.repeat(16));
    expect(sanitizeReplyToId('ab'.repeat(16))).toBe('ab'.repeat(16));
    expect(sanitizeReplyToId('xyz')).toBeUndefined();
    expect(sanitizeReplyToId('ab'.repeat(15))).toBeUndefined();
    expect(sanitizeReplyToId(undefined)).toBeUndefined();
  });
});
