import path from 'node:path';

import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: [
      {
        find: 'cloudflare:workers',
        replacement: path.resolve(process.cwd(), 'test/cloudflare-workers-stub.ts'),
      },
    ],
  },
  test: {
    environment: 'node',
    setupFiles: ['./test/setup.ts'],
  },
});
