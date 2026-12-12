/**
 * Backup sync engine (Prompt 10): orchestrates the append-only,
 * conflict-free format over any {@link BackupAdapter}.
 *
 * Layout in the destination:
 *   keycheck.enc                                  — canary for passphrase/phrase verification (worker-sealed)
 *   logs/<device_id>/<timestamp>_<seq>.enc       — per-device delta logs (own prefix ONLY)
 *   media/<blake2b_hash>.enc                     — content-addressed media, uploaded once
 *   snapshots/<device_id>/<timestamp>_snapshot.enc — compaction output (per device)
 *
 * Because each device only ever writes under its own `logs/<device_id>/`
 * prefix with monotonically allocated seqs, concurrent syncs from phone
 * and laptop can never overwrite or corrupt each other; restore applies
 * snapshots then logs in path order (message/contact upserts keyed by id
 * make replays idempotent). All sealing happens in the vault worker —
 * this engine only moves opaque bytes and JSON payload metadata counts.
 */

import { utf8Encode } from '../crypto/bytes';
import type { BackupAdapter, BackupSettings } from './types';
import {
  KEYCHECK_PATH,
  logPath,
  mediaHashFromPath,
  mediaPath,
  parseLogPath,
  parseSnapshotPath,
  snapshotPath,
} from './types';
import type { VaultClient } from '../workers/vaultClient';

export interface BackupSyncResult {
  uploadedLogs: number;
  uploadedMedia: number;
  skippedMedia: number;
  keycheckUploaded: boolean;
  skippedReason: 'off' | 'wifi-only' | 'offline' | null;
}

export interface BackupRestoreResult {
  appliedChunks: number;
  messages: number;
  contacts: number;
  conversations: number;
  groups: number;
  peerDevices: number;
  mediaImported: number;
  mediaErrors: number;
  identityRestored: boolean;
}

export interface BackupCompactResult {
  snapshotPath: string;
  removedLogs: number;
}

export interface BackupEngineOptions {
  vault: VaultClient;
  adapter: BackupAdapter;
  settings: BackupSettings;
  deviceIdHex: string;
  now?: () => number;
  isOnline?: () => boolean;
  isWifi?: () => boolean;
}

function defaultIsWifi(): boolean {
  try {
    const conn = (globalThis.navigator as unknown as { connection?: Record<string, unknown> } | undefined)?.connection;
    if (conn === undefined) return true;
    if (conn['saveData'] === true) return false;
    const type = conn['type'];
    if (typeof type === 'string') return type !== 'cellular';
    return true;
  } catch {
    return true;
  }
}

export class BackupSyncEngine {
  private readonly vault: VaultClient;
  private readonly adapter: BackupAdapter;
  private readonly settings: BackupSettings;
  private readonly deviceIdHex: string;
  private readonly now: () => number;
  private readonly isOnline: () => boolean;
  private readonly isWifi: () => boolean;

  constructor(options: BackupEngineOptions) {
    this.vault = options.vault;
    this.adapter = options.adapter;
    this.settings = options.settings;
    this.deviceIdHex = options.deviceIdHex.toLowerCase();
    this.now = options.now ?? (() => Date.now());
    this.isOnline = options.isOnline ?? (() => typeof globalThis.navigator === 'undefined' || globalThis.navigator.onLine !== false);
    this.isWifi = options.isWifi ?? defaultIsWifi;
  }

  async syncNow(): Promise<BackupSyncResult> {
    const empty: BackupSyncResult = {
      uploadedLogs: 0,
      uploadedMedia: 0,
      skippedMedia: 0,
      keycheckUploaded: false,
      skippedReason: null,
    };
    if (this.settings.mode === 'off') {
      return { ...empty, skippedReason: 'off' };
    }
    if (this.settings.wifiOnly && !this.isWifi()) {
      return { ...empty, skippedReason: 'wifi-only' };
    }
    if (!this.isOnline()) {
      return { ...empty, skippedReason: 'offline' };
    }
    await this.adapter.init();
    const existing = await this.adapter.list('');
    let keycheckUploaded = false;
    if (!existing.includes(KEYCHECK_PATH)) {
      const keycheck = await this.vault.backupCreateKeyCheck();
      await this.adapter.upload(KEYCHECK_PATH, keycheck);
      keycheckUploaded = true;
    } else {
      // A second device with a DIFFERENT backup key must fail closed
      // instead of silently writing chunks the keycheck owner can't read.
      const remoteKeycheck = await this.adapter.download(KEYCHECK_PATH);
      if (remoteKeycheck !== null) {
        const { matches } = await this.vault.backupKeycheckMatches(remoteKeycheck);
        if (!matches) {
          throw new Error('backup key mismatch: this destination was created with a different backup key');
        }
      }
    }

    const collected = await this.vault.backupCollectDelta({ includeMedia: this.settings.includeMedia });

    // Media first: if a media upload fails we must NOT advance the
    // message cursor (the delta would be recollected next sync, and
    // already-uploaded media is deduped by content address).
    let uploadedMedia = 0;
    let skippedMedia = 0;
    if (this.settings.includeMedia && collected.mediaHashes.length > 0) {
      const existingMedia = new Set(existing.filter((p) => p.startsWith('media/')));
      let firstError: unknown = null;
      for (const hash of collected.mediaHashes) {
        const path = mediaPath(hash);
        if (existingMedia.has(path)) {
          skippedMedia += 1;
          continue;
        }
        try {
          const bytes = await this.vault.backupEncryptMedia(hash);
          await this.adapter.upload(path, bytes);
          uploadedMedia += 1;
        } catch (error) {
          firstError ??= error;
        }
      }
      if (firstError !== null) throw firstError;
    }

    let uploadedLogs = 0;
    if (collected.hasChanges) {
      const alloc = await this.vault.backupAllocateSeq(this.now());
      const path = logPath(this.deviceIdHex, alloc.timestampMs, alloc.seq);
      const plaintext = utf8Encode(JSON.stringify(collected.payload));
      const sealed = await this.vault.backupEncryptChunk('log', plaintext);
      await this.adapter.upload(path, sealed);
      uploadedLogs = 1;
      await this.vault.backupAdvanceCursor(collected.cursor);
    }

    return { uploadedLogs, uploadedMedia, skippedMedia, keycheckUploaded, skippedReason: null };
  }

  /**
   * Restore from this adapter into the vault. The caller must have
   * unlocked/adopted the backup key first (backupVerifyKeyCheck) — on a
   * fresh device that is what seals the key into the new vault.
   */
  async restore(): Promise<BackupRestoreResult> {
    await this.adapter.init();
    const status = await this.vault.backupKeyStatus();
    if (!status.hasKey) {
      throw new Error('backup is locked: unlock with your passphrase or recovery phrase first');
    }
    const names = await this.adapter.list('');
    if (!names.includes(KEYCHECK_PATH)) {
      throw new Error('backup not found: no keycheck.enc in this destination');
    }
    const result: BackupRestoreResult = {
      appliedChunks: 0,
      messages: 0,
      contacts: 0,
      conversations: 0,
      groups: 0,
      peerDevices: 0,
      mediaImported: 0,
      mediaErrors: 0,
      identityRestored: false,
    };
    const accumulate = (r: Awaited<ReturnType<VaultClient['backupDecryptAndApply']>>): void => {
      result.appliedChunks += 1;
      result.messages += r.messages;
      result.contacts += r.contacts;
      result.conversations += r.conversations;
      result.groups += r.groups;
      result.peerDevices += r.peerDevices;
      result.identityRestored = result.identityRestored || r.identityRestored;
    };

    const snapshots = names.filter((p) => parseSnapshotPath(p) !== null).sort();
    let snapshotTs = -1;
    if (snapshots.length > 0) {
      const newest = snapshots[snapshots.length - 1] as string;
      const bytes = await this.adapter.download(newest);
      if (bytes !== null) {
        accumulate(await this.vault.backupDecryptAndApply({ bytes, applyAs: 'snapshot' }));
        snapshotTs = parseSnapshotPath(newest)?.timestampMs ?? -1;
      }
    }

    const logs = names.filter((p) => parseLogPath(p) !== null).sort();
    for (const path of logs) {
      const parsed = parseLogPath(path);
      if (parsed !== null && snapshotTs >= 0 && parsed.timestampMs < snapshotTs) {
        continue; // folded into the snapshot already applied
      }
      const bytes = await this.adapter.download(path);
      if (bytes === null) continue;
      accumulate(await this.vault.backupDecryptAndApply({ bytes, applyAs: 'log' }));
    }

    for (const path of names.filter((p) => mediaHashFromPath(p) !== null)) {
      const hash = mediaHashFromPath(path) as string;
      try {
        const bytes = await this.adapter.download(path);
        if (bytes === null) continue;
        await this.vault.backupDecryptAndImportMedia({ bytes, expectedHashHex: hash });
        result.mediaImported += 1;
      } catch {
        result.mediaErrors += 1;
      }
    }
    return result;
  }

  /**
   * Compact this device's logs into one snapshot (full state from the
   * live vault) and remove the folded own-device logs. Other devices'
   * logs are never touched.
   */
  async compact(): Promise<BackupCompactResult> {
    await this.adapter.init();
    const status = await this.vault.backupKeyStatus();
    if (!status.hasKey) {
      throw new Error('backup is locked: unlock with your passphrase or recovery phrase first');
    }
    const { payload } = await this.vault.backupCreateSnapshot();
    const ts = this.now();
    const path = snapshotPath(this.deviceIdHex, ts);
    const plaintext = utf8Encode(JSON.stringify(payload));
    const sealed = await this.vault.backupEncryptChunk('snapshot', plaintext);
    await this.adapter.upload(path, sealed);

    const names = await this.adapter.list('logs/');
    let removedLogs = 0;
    for (const name of names) {
      const parsed = parseLogPath(name);
      if (parsed !== null && parsed.deviceIdHex === this.deviceIdHex) {
        await this.adapter.remove(name);
        removedLogs += 1;
      }
    }
    return { snapshotPath: path, removedLogs };
  }
}
