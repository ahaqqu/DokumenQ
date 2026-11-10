import { defineConfig } from "vite-plus";

// §11.2 — integration vs a REAL instance: boots the actual Rust server
// (cargo build or DOKUMENQ_TEST_SERVER_BIN) and drives the genuine HTTP
// contract. Separated from the unit lane so a missing toolchain degrades to a
// loud skip, never a broken unit gate. Run via `bun run test:integration`.
export default defineConfig({
  test: {
    environment: "node",
    setupFiles: ["test/setup.ts"],
    include: ["test/integration/**/*.test.ts"],
    // Booting + compiling the server (first run without a target/ cache)
    // dominates; keep generous timeouts for CI cold starts.
    testTimeout: 120_000,
    hookTimeout: 600_000,
  },
});
