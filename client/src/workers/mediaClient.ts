/**
 * Typed RPC client for the dedicated media compression worker
 * (Prompt 06). Mirrors VaultClient's shape: JSON-shaped requests by id,
 * binary results normalized to Uint8Array. The worker is spawned lazily
 * on first image attach — never at app boot — so low-end devices pay no
 * startup cost until the user actually sends a photo.
 */

export interface MediaPort {
  postMessage(message: unknown, transfer?: Transferable[]): void;
  addEventListener(type: 'message', listener: (event: { data: unknown }) => void): void;
  removeEventListener?(type: 'message', listener: (event: { data: unknown }) => void): void;
}

export interface ProcessedImageResult {
  data: Uint8Array;
  contentType: string;
  width: number;
  height: number;
  originalWidth: number;
  originalHeight: number;
  placeholder: Uint8Array;
  placeholderContentType: string;
  placeholderWidth: number;
  placeholderHeight: number;
}

interface RpcResponse {
  id: number;
  ok: boolean;
  result?: unknown;
  error?: string;
}

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (error: Error) => void;
}

function toUint8Array(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw new Error('media client: unexpected binary result from worker');
}

export interface MediaImageProcessor {
  processImage(data: Uint8Array, contentType: string): Promise<ProcessedImageResult>;
}

export class MediaClient implements MediaImageProcessor {
  private nextId = 1;
  private pending = new Map<number, PendingCall>();
  private closed = false;
  private readonly listener: (event: { data: unknown }) => void;

  constructor(private readonly port: MediaPort) {
    this.listener = (event) => {
      const response = event.data as RpcResponse;
      if (typeof response !== 'object' || response === null || typeof response.id !== 'number') {
        return;
      }
      const call = this.pending.get(response.id);
      if (call === undefined) return;
      this.pending.delete(response.id);
      if (response.ok) {
        call.resolve(response.result);
      } else {
        call.reject(new Error(typeof response.error === 'string' ? response.error : 'media worker: request failed'));
      }
    };
    this.port.addEventListener('message', this.listener);
  }

  async processImage(data: Uint8Array, contentType: string): Promise<ProcessedImageResult> {
    if (this.closed) {
      throw new Error('media client: closed');
    }
    // Copy so the caller's buffer survives the transfer into the worker.
    const copy = data.slice();
    const transfer = [copy.buffer as ArrayBuffer];
    const id = this.nextId++;
    const result = await new Promise<Record<string, unknown>>((resolve, reject) => {
      this.pending.set(id, {
        resolve: (value) => resolve(value as Record<string, unknown>),
        reject,
      });
      try {
        this.port.postMessage(
          { id, method: 'processImage', params: { data: copy, contentType } },
          transfer,
        );
      } catch (error) {
        this.pending.delete(id);
        reject(error instanceof Error ? error : new Error('media client: postMessage failed'));
      }
    });
    return {
      data: toUint8Array(result['data']),
      contentType: String(result['contentType'] ?? 'image/webp'),
      width: Number(result['width'] ?? 0),
      height: Number(result['height'] ?? 0),
      originalWidth: Number(result['originalWidth'] ?? 0),
      originalHeight: Number(result['originalHeight'] ?? 0),
      placeholder: toUint8Array(result['placeholder']),
      placeholderContentType: String(result['placeholderContentType'] ?? 'image/jpeg'),
      placeholderWidth: Number(result['placeholderWidth'] ?? 0),
      placeholderHeight: Number(result['placeholderHeight'] ?? 0),
    };
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.port.removeEventListener?.('message', this.listener);
    for (const call of this.pending.values()) {
      call.reject(new Error('media client: closed'));
    }
    this.pending.clear();
  }
}

/** Create a client bound to a freshly spawned media worker. */
export function createMediaWorker(): MediaClient {
  const worker = new Worker(new URL('./media.worker.ts', import.meta.url), { type: 'module' });
  return new MediaClient(worker as unknown as MediaPort);
}
