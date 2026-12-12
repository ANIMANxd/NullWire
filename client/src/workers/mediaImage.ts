/**
 * Image compression core (Prompt 06) — runs inside the dedicated media
 * worker (`media.worker.ts`). The decode/encode/canvas operations are
 * injected ({@link MediaImageDeps}) so this logic is unit-testable in
 * Node with fakes, while the worker adapter supplies the real
 * `createImageBitmap` / `OffscreenCanvas` implementations.
 *
 * Privacy: the output is a fresh raster re-encode of decoded pixels only.
 * Container metadata (EXIF/GPS/XMP) lives outside pixel data, so dropping
 * it is automatic for every output — nothing from the input bytes is
 * copied through.
 */

export const MAX_IMAGE_EDGE = 1600;
export const IMAGE_WEBP_QUALITY = 0.75;
export const PLACEHOLDER_EDGE = 24;
export const PLACEHOLDER_MAX_BYTES = 600;
const PLACEHOLDER_QUALITIES = [0.6, 0.45, 0.3, 0.18] as const;

export interface BitmapLike {
  readonly width: number;
  readonly height: number;
  close?: () => void;
}

export interface CanvasContextLike {
  filter?: string;
  drawImage(image: unknown, dx: number, dy: number, dw: number, dh: number): void;
}

export interface CanvasLike {
  readonly width: number;
  readonly height: number;
  getContext(kind: '2d'): CanvasContextLike | null;
}

export type CanvasFactory = (width: number, height: number) => CanvasLike;
/** Encode a canvas to bytes. MUST throw/reject for unsupported mime types. */
export type ImageEncoder = (canvas: CanvasLike, mimeType: string, quality: number) => Promise<Uint8Array>;

export interface MediaImageDeps {
  createCanvas: CanvasFactory;
  encode: ImageEncoder;
}

export interface ProcessedImageData {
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

/** Longest-edge resize plan (never upscales). */
export function computeResize(
  width: number,
  height: number,
  maxEdge: number,
): { width: number; height: number } {
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    throw new Error('mediaImage: invalid image dimensions');
  }
  const longest = Math.max(width, height);
  if (longest <= maxEdge) {
    return { width: Math.round(width), height: Math.round(height) };
  }
  const scale = maxEdge / longest;
  return {
    width: Math.max(1, Math.round(width * scale)),
    height: Math.max(1, Math.round(height * scale)),
  };
}

function drawScaled(
  deps: MediaImageDeps,
  bitmap: BitmapLike,
  targetW: number,
  targetH: number,
  blur: boolean,
): CanvasLike {
  const canvas = deps.createCanvas(targetW, targetH);
  const ctx = canvas.getContext('2d');
  if (ctx === null) {
    throw new Error('mediaImage: 2d canvas context unavailable');
  }
  if (blur) {
    try {
      ctx.filter = 'blur(1px)';
    } catch {
      // filter unsupported: the 24px downscale itself is the blur
    }
  }
  ctx.drawImage(bitmap, 0, 0, targetW, targetH);
  return canvas;
}

/**
 * Compress a decoded bitmap: resize to ≤1600px longest edge, encode WebP
 * at 0.75 (JPEG fallback), plus a ≤24px placeholder kept under 600 bytes
 * by stepping quality down. Metadata-free by construction (pixels only).
 */
export async function processImageBitmap(
  bitmap: BitmapLike,
  deps: MediaImageDeps,
): Promise<ProcessedImageData> {
  const originalWidth = bitmap.width;
  const originalHeight = bitmap.height;
  try {
    const { width, height } = computeResize(originalWidth, originalHeight, MAX_IMAGE_EDGE);
    const canvas = drawScaled(deps, bitmap, width, height, false);

    let data: Uint8Array;
    let contentType: string;
    try {
      data = await deps.encode(canvas, 'image/webp', IMAGE_WEBP_QUALITY);
      contentType = 'image/webp';
    } catch {
      data = await deps.encode(canvas, 'image/jpeg', IMAGE_WEBP_QUALITY);
      contentType = 'image/jpeg';
    }
    if (data.length === 0) {
      throw new Error('mediaImage: encoder produced no output');
    }

    const phSize = computeResize(originalWidth, originalHeight, PLACEHOLDER_EDGE);
    const phCanvas = drawScaled(deps, bitmap, phSize.width, phSize.height, true);
    let placeholder: Uint8Array | null = null;
    for (const quality of PLACEHOLDER_QUALITIES) {
      const encoded = await deps.encode(phCanvas, 'image/jpeg', quality);
      placeholder = encoded;
      if (encoded.length <= PLACEHOLDER_MAX_BYTES) {
        break;
      }
    }
    if (placeholder === null || placeholder.length === 0) {
      throw new Error('mediaImage: placeholder encode produced no output');
    }

    return {
      data,
      contentType,
      width,
      height,
      originalWidth,
      originalHeight,
      placeholder,
      placeholderContentType: 'image/jpeg',
      placeholderWidth: phSize.width,
      placeholderHeight: phSize.height,
    };
  } finally {
    try {
      bitmap.close?.();
    } catch {
      // already closed
    }
  }
}
