// Bundle-size report (OFFLINE-SYNC.md §3 budgets, §12): bundles the engine
// with the Vite+ toolchain (Vite/Rolldown) and reports raw + gzip size. E1
// measured the core (≤ 25 KB gz, informational); E2 owns the ≤ 45 KB gz
// FULL-SURFACE budget — this script FAILS (exit 1) when the full surface is
// over budget, so the CI report is a gate, not a note. Zero runtime
// dependencies — devDependencies never enter the bundle.
//
// The bundler is the toolchain's own (no separate esbuild devDependency):
// same config the package would build with, so the number tracks what a host
// actually ships.
import { build } from "vite-plus";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { readFile, rm } from "node:fs/promises";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const outDir = join(root, "dist/size");

await rm(outDir, { recursive: true, force: true });

await build({
  root,
  configFile: false,
  logLevel: "silent",
  build: {
    outDir,
    emptyOutDir: true,
    minify: true,
    target: "es2022",
    reportCompressedSize: false,
    lib: {
      entry: join(root, "src/index.ts"),
      formats: ["es"],
      fileName: () => "index.js",
    },
    rollupOptions: { external: [] },
  },
});

const js = await readFile(join(outDir, "index.js"));
const rawBytes = js.byteLength;
const gzipBytes = gzipSync(js, { level: 9 }).byteLength;

// §3 budgets (bytes): 25 KB gz core (E1, informational), 45 KB gz full
// surface (E2 — the gate).
const CORE_BUDGET = 25 * 1024;
const FULL_BUDGET = 45 * 1024;

const report = {
  rawBytes,
  gzipBytes,
  gzipKiB: Math.round((gzipBytes / 1024) * 10) / 10,
  coreBudgetGzipBytes: CORE_BUDGET,
  fullBudgetGzipBytes: FULL_BUDGET,
  underCoreBudget: gzipBytes <= CORE_BUDGET,
  underFullBudget: gzipBytes <= FULL_BUDGET,
};

console.log(JSON.stringify(report, null, 2));
console.log(
  `bundle-size: ${report.gzipKiB} KiB gz — full surface (45 KiB budget, E2 gate): ${report.underFullBudget ? "OK" : "OVER"}` +
    ` · core reference (25 KiB, E1): ${report.underCoreBudget ? "under" : "over (informational)"}`,
);
if (!report.underFullBudget) {
  process.exitCode = 1;
}
