/**
 * Pure byte helpers shared by the crypto modules. No libsodium, DOM, or
 * platform imports — these run identically everywhere.
 */

/** Concatenate byte arrays into one freshly allocated array. */
export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** Throw unless `buf` is exactly `length` bytes. Never echoes contents. */
export function assertLength(buf: Uint8Array, length: number, field: string): void {
  if (buf.length !== length) {
    throw new Error(`invalid ${field} length: expected ${length}, got ${buf.length}`);
  }
}

/** Lower-case hex encoding. */
export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Decode a hex string (either case). Throws on odd length/non-hex. */
export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error('invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** UTF-8 encode a string. */
export function utf8Encode(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** Constant-time-ish equality (lengths are not secret here). */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/** Lexicographic byte comparison (-1 / 0 / 1). */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) {
      return diff < 0 ? -1 : 1;
    }
  }
  if (a.length === b.length) {
    return 0;
  }
  return a.length < b.length ? -1 : 1;
}

/** Write a uint32 big-endian into a fresh 4-byte array. */
export function u32be(value: number): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new Error('invalid uint32 value');
  }
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

/** Read a uint32 big-endian from `buf` at `offset`. */
export function readU32be(buf: Uint8Array, offset: number): number {
  if (offset < 0 || buf.length - offset < 4) {
    throw new Error('truncated uint32');
  }
  return new DataView(buf.buffer, buf.byteOffset + offset, 4).getUint32(0, false);
}
