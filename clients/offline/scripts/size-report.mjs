// Bundle-size report (OFFLINE-SYNC.md §3 budgets, §12): bundles the engine
// core with esbuild and reports raw + gzip size. E1 reports the measured
// number in CI (target ≤ 25 KB gz for the core; E2 owns the ≤ 45 KB gz full
// surface). Zero runtime dependencies — devDependencies never enter the bundle.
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

// §3 budgets (bytes): 25 KB gz core (E1), 45 KB gz full surface (E2).
const CORE_BUDGET = 25 * 1024;
const FULL_BUDGET = 45 * 1024;

const report = {
  rawBytes,
  gzipBytes,
  gzipKiB: Math.round((gzipBytes / 1024) * 10) / 10,
  coreBudgetGzipBytes: CORE_BUDGET,
  fullBudgetGzipBytes: FULL_BUDGET,
  underCoreBudget: gzipBytes <= CORE_BUDGET,
};

console.log(JSON.stringify(report, null, 2));
console.log(
  `bundle-size: ${report.gzipKiB} KiB gz — core budget (25 KiB, E1): ${report.underCoreBudget ? 'OK' : 'OVER'} · full budget (45 KiB, E2 target): ${gzipBytes <= FULL_BUDGET ? 'OK' : 'OVER'}`,
);
