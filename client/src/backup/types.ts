/**
 * Pluggable backup storage (Prompt 10): a tiny path→bytes interface so
 * the encrypted append-only backup format (keycheck / per-device logs /
 * content-addressed media / snapshots) can live on Google Drive appData,
 * inside a local `.vault` file, or nowhere (Off). All file *contents* are
 * sealed in the vault worker before any adapter sees them — adapters
 * only ever move opaque bytes and never learn keys or plaintext.
 */

export type BackupMode = 'off' | 'drive' | 'local';

export interface BackupSettings {
  mode: BackupMode;
  wifiOnly: boolean;
  includeMedia: boolean;
}

export interface BackupAdapter {
  init(): Promise<void>;
  /** Paths starting with `prefix` ('' = everything). */
  list(prefix: string): Promise<string[]>;
  upload(path: string, bytes: Uint8Array): Promise<void>;
  download(path: string): Promise<Uint8Array | null>;
  remove(path: string): Promise<void>;
}

export const KEYCHECK_PATH = 'keycheck.enc';

function pad13(ts: number): string {
  return String(Math.trunc(ts)).padStart(13, '0');
}

/** `logs/<device_id>/<timestamp>_<seq>.enc` — each device writes ONLY its own prefix. */
export function logPath(deviceIdHex: string, timestampMs: number, seq: number): string {
  return `logs/${deviceIdHex.toLowerCase()}/${pad13(timestampMs)}_${String(Math.trunc(seq)).padStart(6, '0')}.enc`;
}

export function parseLogPath(path: string): { deviceIdHex: string; timestampMs: number; seq: number } | null {
  const m = /^logs\/([0-9a-f]{32})\/(\d{13})_(\d{6})\.enc$/.exec(path);
  if (m === null) return null;
  return { deviceIdHex: m[1] as string, timestampMs: Number(m[2]), seq: Number(m[3]) };
}

/** `media/<blake2b_hash>.enc` — content-addressed, uploaded once per hash. */
export function mediaPath(hashHex: string): string {
  return `media/${hashHex.toLowerCase()}.enc`;
}

export function mediaHashFromPath(path: string): string | null {
  const m = /^media\/([0-9a-f]{64})\.enc$/.exec(path);
  return m === null ? null : (m[1] as string);
}

/** `snapshots/<device_id>/<timestamp>_snapshot.enc` — compaction output per device. */
export function snapshotPath(deviceIdHex: string, timestampMs: number): string {
  return `snapshots/${deviceIdHex.toLowerCase()}/${pad13(timestampMs)}_snapshot.enc`;
}

export function parseSnapshotPath(path: string): { deviceIdHex: string; timestampMs: number } | null {
  const m = /^snapshots\/([0-9a-f]{32})\/(\d{13})_snapshot\.enc$/.exec(path);
  if (m === null) return null;
  return { deviceIdHex: m[1] as string, timestampMs: Number(m[2]) };
}
