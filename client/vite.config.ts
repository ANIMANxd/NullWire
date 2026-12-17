import { svelte } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vitest/config';
import { VitePWA } from 'vite-plugin-pwa';

export default defineConfig({
  plugins: [
    svelte(),
    tailwindcss(),
    // PWA + Web Push (Prompt 08): `injectManifest` compiles src/sw.ts,
    // which owns both the offline precache and the push handlers. The
    // web app manifest lives at public/manifest.webmanifest (copied to
    // dist as-is and linked from index.html), so the plugin must not
    // generate a competing one.
    VitePWA({
      strategies: 'injectManifest',
      srcDir: 'src',
      filename: 'sw.ts',
      registerType: 'autoUpdate',
      // index.html registers /sw.js conditionally (never on /demo), so demo
      // visits cannot register a worker or touch production service-worker
      // caches while production PWA behaviour stays unchanged.
      injectRegister: false,
      manifest: false,
      injectManifest: {
        // wasm included: the vault worker needs sqlite3.wasm to boot
        // offline (opfs-sahpool), not just on first online load.
        globPatterns: ['**/*.{js,css,html,ico,png,svg,woff2,wasm,webmanifest}'],
        // The vault worker + SQLite WASM stay lazy on-demand assets;
        // the precache cap below is per-file and generous.
        maximumFileSizeToCacheInBytes: 3 * 1024 * 1024,
      },
      devOptions: {
        enabled: false,
      },
    }),
  ],
  // Module workers are required: the vault worker graph code-splits
  // (libsodium + lazily-imported SQLite-WASM), which IIFE format rejects.
  worker: { format: 'es' },
  test: {
    environment: 'node',
    include: ['src/**/*.{test,spec}.{ts,js}'],
    // Argon2id derivations (and the Go-relay integration test) can exceed
    // the 5s default when Vitest runs files in parallel on a loaded host.
    testTimeout: 30_000,
  },
});
