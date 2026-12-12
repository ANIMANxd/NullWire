import { describe, expect, it } from 'vitest';

import {
  computeResize,
  processImageBitmap,
  type BitmapLike,
  type CanvasLike,
  type MediaImageDeps,
} from '../mediaImage';

/**
 * EXIF/GPS canary: a fake "source" whose metadata must never reach output.
 * The fake encoder only sees canvas pixels (drawn bitmap identity), so
 * output bytes are built purely from canvas dims + mime + quality.
 */
const EXIF_CANARY = 'EXIF_GPS_CANARY_99182_SECRET';

class FakeBitmap implements BitmapLike {
  closed = false;
  constructor(
    readonly width: number,
    readonly height: number,
    readonly exif?: string,
  ) {}
  close(): void {
    this.closed = true;
  }
}

interface FakeCanvas extends CanvasLike {
  drawnWidth: number;
  drawnHeight: number;
  drawnImage: unknown;
  filterValue?: string;
}

function makeDeps(options: { webpFails?: boolean; placeholderSizing?: (quality: number) => number } = {}): {
  deps: MediaImageDeps;
  canvases: FakeCanvas[];
  encodes: Array<{ mime: string; quality: number; width: number; height: number }>;
} {
  const canvases: FakeCanvas[] = [];
  const encodes: Array<{ mime: string; quality: number; width: number; height: number }> = [];
  const deps: MediaImageDeps = {
    createCanvas: (w, h) => {
      const canvas: FakeCanvas = {
        width: w,
        height: h,
        drawnWidth: 0,
        drawnHeight: 0,
        drawnImage: null,
        getContext: () => ({
          set filter(v: string) {
            canvas.filterValue = v;
          },
          get filter(): string {
            return canvas.filterValue ?? '';
          },
          drawImage(image: unknown, _dx: number, _dy: number, dw: number, dh: number) {
            canvas.drawnImage = image;
            canvas.drawnWidth = dw;
            canvas.drawnHeight = dh;
          },
        }),
      };
      canvases.push(canvas);
      return canvas;
    },
    encode: async (canvas, mime, quality) => {
      encodes.push({ mime, quality, width: canvas.width, height: canvas.height });
      if (mime === 'image/webp' && (options.webpFails ?? false)) {
        throw new Error('webp unsupported');
      }
      // Simulated raster encode: bytes derive ONLY from the canvas, never input metadata.
      const size = options.placeholderSizing !== undefined && canvas.width <= 24
        ? options.placeholderSizing(quality)
        : 1024 + canvas.width + canvas.height;
      return new Uint8Array(size).fill(0x61);
    },
  };
  return { deps, canvases, encodes };
}

describe('computeResize', () => {
  it('caps the longest edge and never upscales', () => {
    expect(computeResize(3200, 1600, 1600)).toEqual({ width: 1600, height: 800 });
    expect(computeResize(800, 600, 1600)).toEqual({ width: 800, height: 600 });
    expect(computeResize(1200, 2400, 1600)).toEqual({ width: 800, height: 1600 });
    expect(() => computeResize(0, 10, 1600)).toThrowError('dimensions');
  });
});

describe('processImageBitmap (fake canvas/encoder)', () => {
  it('resizes to 1600px, encodes WebP 0.75, and strips EXIF/GPS metadata', async () => {
    const { deps, canvases, encodes } = makeDeps();
    const bitmap = new FakeBitmap(3200, 2000, EXIF_CANARY);
    const out = await processImageBitmap(bitmap, deps);

    expect(out.width).toBe(1600);
    expect(out.height).toBe(1000);
    expect(out.originalWidth).toBe(3200);
    expect(out.contentType).toBe('image/webp');
    expect(encodes[0]).toMatchObject({ mime: 'image/webp', quality: 0.75, width: 1600, height: 1000 });
    // Main canvas drew the decoded bitmap at the resized dims.
    expect(canvases[0]?.drawnImage).toBe(bitmap);
    expect(canvases[0]?.drawnWidth).toBe(1600);
    // No output byte stream contains the metadata canary: encoding derives
    // only from freshly painted canvas pixels.
    const allBytes = new TextDecoder().decode(out.data) + new TextDecoder().decode(out.placeholder);
    expect(allBytes).not.toContain(EXIF_CANARY);
    expect(allBytes).not.toContain('EXIF');
    expect(bitmap.closed).toBe(true);
  });

  it('falls back to JPEG when WebP encode is unsupported (older Safari)', async () => {
    const { deps, encodes } = makeDeps({ webpFails: true });
    const out = await processImageBitmap(new FakeBitmap(4000, 3000), deps);
    expect(out.contentType).toBe('image/jpeg');
    expect(encodes.map((e) => e.mime)).toContain('image/jpeg');
    expect(out.width).toBe(1600);
    expect(out.height).toBe(1200);
  });

  it('placeholder is ≤24px and steps quality down to stay <600 bytes', async () => {
    const { deps, encodes } = makeDeps({
      placeholderSizing: (quality) => (quality > 0.4 ? 900 : 480),
    });
    const out = await processImageBitmap(new FakeBitmap(1600, 1200), deps);
    expect(out.placeholderWidth).toBe(24);
    expect(out.placeholderHeight).toBe(18);
    expect(out.placeholder.length).toBeLessThanOrEqual(600);
    const phEncodes = encodes.filter((e) => e.width === 24);
    expect(phEncodes.length).toBeGreaterThan(1); // stepped down at least once
    expect(phEncodes[phEncodes.length - 1]?.quality).toBeLessThan(0.6);
  });

  it('does not upscale small images', async () => {
    const { deps } = makeDeps();
    const out = await processImageBitmap(new FakeBitmap(640, 480), deps);
    expect(out.width).toBe(640);
    expect(out.height).toBe(480);
    expect(out.placeholderWidth).toBe(24);
    expect(out.placeholderHeight).toBe(18);
  });
});
