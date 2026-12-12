import { svelte } from '@sveltejs/vite-plugin-svelte';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  plugins: [svelte(), tailwindcss()],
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
