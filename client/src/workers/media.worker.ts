/**
 * Dedicated media compression worker (Prompt 06): decodes images with
 * `createImageBitmap`, resizes via `OffscreenCanvas`, and re-encodes to
 * WebP (JPEG fallback) — stripping EXIF/GPS metadata by construction
 * (only decoded pixels cross into the output). All heavy image work stays
 * off the UI thread; binary results transfer back zero-copy.
 */

import { processImageBitmap, type CanvasLike } from './mediaImage';

interface WorkerMessageEventLike {
  data: unknown;
}

interface WorkerScopeLike {
  onmessage: ((event: WorkerMessageEventLike) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
}

const scope = self as unknown as WorkerScopeLike;

interface RpcRequest {
  id: number;
  method: string;
  params: { data?: ArrayBuffer | Uint8Array; contentType?: string };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : 'media worker: request failed';
}

/** Extract transferables from binary result fields, copying into fresh buffers. */
function extractTransfers(result: Record<string, unknown>): Transferable[] {
  const transfers: Transferable[] = [];
  for (const key of ['data', 'placeholder'] as const) {
    const value = result[key];
    if (value instanceof Uint8Array) {
      const copy = value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) as ArrayBuffer;
      result[key] = new Uint8Array(copy);
      transfers.push(copy);
    }
  }
  return transfers;
}

scope.onmessage = (event) => {
  const request = event.data as RpcRequest;
  if (typeof request !== 'object' || request === null || typeof request.id !== 'number' || typeof request.method !== 'string') {
    return;
  }
  void (async () => {
    try {
      if (request.method !== 'processImage') {
        throw new Error(`media worker: unknown method ${request.method}`);
      }
      const params = request.params ?? {};
      const raw = params.data;
      const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw ?? new ArrayBuffer(0));
      const contentType = typeof params.contentType === 'string' && params.contentType.length > 0
        ? params.contentType
        : 'application/octet-stream';
      const copy = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
      const blob = new Blob([copy], { type: contentType });
      const bitmap = await createImageBitmap(blob);
      const processed = await processImageBitmap(
        bitmap,
        {
          createCanvas: (w, h) => new OffscreenCanvas(w, h) as unknown as CanvasLike,
          encode: async (canvas, mimeType, quality) => {
            const offscreen = canvas as unknown as OffscreenCanvas;
            const encoded = await offscreen.convertToBlob({ type: mimeType, quality });
            return new Uint8Array(await encoded.arrayBuffer());
          },
        },
      );
      const result: Record<string, unknown> = { ...processed };
      const transfer = extractTransfers(result);
      scope.postMessage({ id: request.id, ok: true, result }, transfer);
    } catch (error) {
      scope.postMessage({ id: request.id, ok: false, error: errorMessage(error) });
    }
  })();
};
