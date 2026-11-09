// Bundle-size report (OFFLINE-SYNC.md §3 budgets, §12): bundles the engine
// with esbuild and reports raw + gzip size. E1 measured the core (≤ 25 KB gz,
// informational); E2 owns the ≤ 45 KB gz FULL-SURFACE budget — this script
// FAILS (exit 1) when the full surface is over budget, so the CI report is a
// gate, not a note. Zero runtime dependencies — devDependencies never enter
// the bundle.
import { build } from 'esbuild';
import { gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');

const result = await build({
  entryPoints: [join(root, 'src/index.ts')],
  bundle: true,
  minify: true,
  format: 'esm',
  platform: 'browser',
  target: 'es2022',
  write: false,
  legalComments: 'none',
  logLevel: 'silent',
});

const js = result.outputFiles[0].contents;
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
  `bundle-size: ${report.gzipKiB} KiB gz — full surface (45 KiB budget, E2 gate): ${report.underFullBudget ? 'OK' : 'OVER'}` +
    ` · core reference (25 KiB, E1): ${report.underCoreBudget ? 'under' : 'over (informational)'}`,
);
if (!report.underFullBudget) {
  process.exitCode = 1;
}
