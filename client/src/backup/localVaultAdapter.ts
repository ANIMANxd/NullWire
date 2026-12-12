import { bytesToHex, concatBytes, utf8Encode } from '../crypto/bytes';
import type { BackupAdapter } from './types';

const ARCHIVE_MAGIC = utf8Encode('NWV1');
const MAX_ARCHIVE_BYTES = 512 * 1024 * 1024;

function u32be(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, false);
  return b;
}

function readU32be(bytes: Uint8Array, offset: number): number {
  return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
}

/**
 * Local `.vault` file adapter: the whole backup archive is ONE file
 * (magic ‖ indexLen ‖ index JSON ‖ concatenated sealed chunks) that the
 * user saves wherever they like — iCloud Drive on iOS, USB/Syncthing on
 * laptops. The adapter holds the archive in memory; the UI layer
 * triggers the OS download/share for `serialize()` output and feeds a
 * picked file back via `loadArchive()`. Contents are already sealed by
 * the vault worker before they reach this adapter.
 */
export class LocalVaultAdapter implements BackupAdapter {
  private entries = new Map<string, Uint8Array>();

  constructor(initialBytes?: Uint8Array) {
    if (initialBytes !== undefined) this.loadArchive(initialBytes);
  }

  async init(): Promise<void> {}

  async list(prefix: string): Promise<string[]> {
    return [...this.entries.keys()].filter((p) => p.startsWith(prefix)).sort();
  }

  async upload(path: string, bytes: Uint8Array): Promise<void> {
    this.entries.set(path, bytes.slice());
  }

  async download(path: string): Promise<Uint8Array | null> {
    const found = this.entries.get(path);
    return found !== undefined ? found.slice() : null;
  }

  async remove(path: string): Promise<void> {
    this.entries.delete(path);
  }

  /** Number of chunk entries currently held. */
  get entryCount(): number {
    return this.entries.size;
  }

  serialize(): Uint8Array {
    const paths = [...this.entries.keys()].sort();
    const index: Array<{ path: string; offset: number; length: number }> = [];
    let offset = 0;
    for (const path of paths) {
      const len = (this.entries.get(path) as Uint8Array).length;
      index.push({ path, offset, length: len });
      offset += len;
    }
    const indexBytes = utf8Encode(JSON.stringify(index));
    const parts: Uint8Array[] = [ARCHIVE_MAGIC, u32be(indexBytes.length), indexBytes];
    for (const path of paths) parts.push(this.entries.get(path) as Uint8Array);
    return concatBytes(...parts);
  }

  loadArchive(bytes: Uint8Array): void {
    if (bytes.length > MAX_ARCHIVE_BYTES) throw new Error('vault archive: file too large');
    if (bytes.length < 8 || !ARCHIVE_MAGIC.every((b, i) => bytes[i] === b)) {
      throw new Error('vault archive: invalid header');
    }
    const indexLen = readU32be(bytes, 4);
    const dataStart = 8 + indexLen;
    if (dataStart > bytes.length) throw new Error('vault archive: truncated index');
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(8, dataStart)));
    } catch {
      throw new Error('vault archive: invalid index');
    }
    if (!Array.isArray(parsed)) throw new Error('vault archive: invalid index');
    const next = new Map<string, Uint8Array>();
    for (const entry of parsed as Array<Record<string, unknown>>) {
      const path = entry['path'];
      const off = entry['offset'];
      const len = entry['length'];
      if (typeof path !== 'string' || typeof off !== 'number' || typeof len !== 'number' ||
        off < 0 || len < 0 || dataStart + off + len > bytes.length) {
        throw new Error('vault archive: invalid index entry');
      }
      next.set(path, bytes.slice(dataStart + off, dataStart + off + len));
    }
    this.entries = next;
  }

  toBlob(): Blob {
    return new Blob([this.serialize() as BlobPart], { type: 'application/octet-stream' });
  }

  /** Hex fingerprint of the current archive (diagnostics; not secret). */
  fingerprint(): string {
    return bytesToHex(this.serialize().slice(0, 16));
  }
}
