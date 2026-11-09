import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // §11.1 — unit tests run in a plain node environment; fake-indexeddb
    // (registered in test/setup.ts) provides the IndexedDB surface and the
    // node runtime itself provides Blob / crypto.subtle / fetch / AbortController.
    environment: 'node',
    setupFiles: ['test/setup.ts'],
    include: ['test/**/*.test.ts'],
    // §11.2 — the integration suite has its own config + CI job (it needs
    // the real Rust server); the unit lane never touches it.
    exclude: ['test/integration/**', '**/node_modules/**'],
    // Keep the suite fast and deterministic — no wall-clock retries.
    testTimeout: 15000,
    hookTimeout: 15000,
  },
});
