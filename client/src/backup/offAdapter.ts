import type { BackupAdapter } from './types';

/**
 * Off (Local Only): the default. Zero cloud calls, zero file writes —
 * every operation is a safe no-op so the sync engine can treat it
 * uniformly (it also refuses to sync in this mode before touching it).
 */
export class OffAdapter implements BackupAdapter {
  async init(): Promise<void> {}
  async list(_prefix: string): Promise<string[]> {
    return [];
  }
  async upload(_path: string, _bytes: Uint8Array): Promise<void> {}
  async download(_path: string): Promise<Uint8Array | null> {
    return null;
  }
  async remove(_path: string): Promise<void> {}
}
