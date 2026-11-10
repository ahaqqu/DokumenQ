import { defineConfig } from "vite-plus";

// §11.1 — the unit lane. Tests run in a plain node environment; fake-indexeddb
// (registered in test/setup.ts) provides the IndexedDB surface and the node
// runtime itself provides Blob / crypto.subtle / fetch / AbortController.
export default defineConfig({
  // The §11.1 type gate: `vp check` runs fmt + lint, and the type-aware pass
  // is what replaces the old `tsc --noEmit` (tsgo, bundled with the toolchain).
  lint: {
    options: {
      typeAware: true,
      typeCheck: true,
    },
  },
  test: {
    environment: "node",
    setupFiles: ["test/setup.ts"],
    include: ["test/**/*.test.ts"],
    // §11.2 — the integration suite has its own config + CI job (it needs the
    // real Rust server); the unit lane never touches it.
    exclude: ["test/integration/**", "**/node_modules/**"],
    // Keep the suite fast and deterministic — no wall-clock retries.
    testTimeout: 15_000,
    hookTimeout: 15_000,
  },
});
