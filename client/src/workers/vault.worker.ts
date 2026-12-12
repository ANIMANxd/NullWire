/**
 * Vault worker entrypoint (Prompt 04): the single dedicated worker that
 * owns libsodium, the encrypted SQLite/OPFS-backed database, the media
 * store, and Double Ratchet sessions. The UI thread only exchanges RPC
 * messages (see vaultClient.ts); it never touches SQLite, OPFS, or raw
 * keys.
 *
 * This file is intentionally a thin adapter: all logic lives in
 * `vaultService.ts` (`VaultHost`) so it is unit-testable without a real
 * Worker. Binary results (media_get) are returned with their underlying
 * ArrayBuffer transferred back to the client (zero-copy).
 */

import { VaultHost } from './vaultService';

interface WorkerMessageEventLike {
  data: unknown;
}

interface WorkerScopeLike {
  onmessage: ((event: WorkerMessageEventLike) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
}

const scope = self as unknown as WorkerScopeLike;
const host = new VaultHost();

interface RpcRequest {
  id: number;
  method: string;
  params: unknown;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'vault: request failed';
}

/** Extract a transferable buffer from a `{data: Uint8Array}` result. */
function extractTransfer(result: unknown): Transferable[] {
  if (typeof result === 'object' && result !== null && 'data' in result) {
    const data = (result as { data: unknown }).data;
    if (data instanceof Uint8Array) {
      const copy = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
      (result as { data: unknown }).data = new Uint8Array(copy);
      return [copy];
    }
  }
  return [];
}

scope.onmessage = (event) => {
  const request = event.data as RpcRequest;
  if (typeof request !== 'object' || request === null || typeof request.id !== 'number' || typeof request.method !== 'string') {
    return;
  }
  void (async () => {
    try {
      const result = await host.handle(request.method, request.params ?? {});
      const transfer = extractTransfer(result);
      scope.postMessage({ id: request.id, ok: true, result }, transfer);
    } catch (error) {
      scope.postMessage({ id: request.id, ok: false, error: errorMessage(error) });
    }
  })();
};
