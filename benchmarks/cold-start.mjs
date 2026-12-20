// Run after npm run build. Optionally pass a local full or standards .tgz.
// --browser measures a fresh Chromium context instead of a new Node process.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { installPackage } from '../scripts/packed-project.cjs';

const { values, positionals } = parseArgs({
  options: { json: { type: 'boolean' }, smoke: { type: 'boolean' }, browser: { type: 'boolean' } },
  allowPositionals: true,
});
if (positionals.length > 1) throw new Error('Expected at most one local npm archive');
const cases = [
  { algorithm: 'ML-DSA-65', name: 'ml_dsa65' },
  { algorithm: 'ML-KEM-768', name: 'ml_kem768' },
];

// This function runs inside each child or page. Transmit timings only.
async function sample({ specifier, name, algorithm }) {
  const start = performance.now();
  const api = await import(specifier);
  const imported = performance.now();
  const keys = await api[name].keygen();
  const end = performance.now();
  try {
    const params = api[name].params;
    if (params.name !== algorithm || keys.publicKey.length !== params.publicKeyBytes ||
        keys.secretKey.length !== params.secretKeyBytes) throw new Error('Unexpected key pair');
    const ms = value => Number(value.toFixed(3));
    return { importMs: ms(imported - start), firstCallMs: ms(end - imported), combinedMs: ms(end - start) };
  } finally {
    keys.secretKey.fill(0);
  }
}

function nodeRunner(project) {
  const script = join(project, 'cold-start.mjs');
  writeFileSync(script, `${sample}\nconsole.log(JSON.stringify(await sample(JSON.parse(process.argv[2]))));\n`);
  return {
    run: task => JSON.parse(execFileSync(process.execPath,
      [script, JSON.stringify({ ...task, specifier: 'fips-crypto/auto' })], {
        cwd: project, encoding: 'utf8', timeout: 30_000,
        env: { ...process.env, NODE_DISABLE_COMPILE_CACHE: '1' },
      })),
  };
}

async function browserRunner(project, wasm, versions) {
  const { chromium } = await import('playwright');
  const esbuild = await import('esbuild');
  const { outputFiles, warnings } = await esbuild.build({
    absWorkingDir: project,
    stdin: { contents: "export { ml_dsa65, ml_kem768 } from 'fips-crypto/auto';", resolveDir: project },
    bundle: true, minify: true, format: 'esm', platform: 'browser', target: 'es2022', write: false,
  });
  assert.equal(warnings.length, 0);
  assert.equal(outputFiles.length, 1);
  const bundle = Buffer.from(outputFiles[0].contents);
  const origin = 'https://fips-crypto.test';
  const specifier = origin + '/auto.js';
  const browser = await chromium.launch({ headless: true });
  versions.chromium = browser.version();
  versions.esbuild = esbuild.version;
  return {
    async run(task) {
      // newPage creates a new nonpersistent context. Serve assets from memory
      // via Playwright so the page can use Web Crypto without any remote host.
      const page = await browser.newPage();
      const timeout = setTimeout(() => page.close({ reason: 'Cold-start sample timed out' }), 30_000);
      try {
        let loads = 0;
        await page.route('**/*', route => {
          switch (route.request().url()) {
            case origin + '/':
              return route.fulfill({ contentType: 'text/html', body: '<!doctype html>' });
            case specifier:
              return route.fulfill({ contentType: 'text/javascript', body: bundle });
            case origin + '/fips_crypto_wasm_bg.wasm':
              loads++;
              return route.fulfill({ contentType: 'application/wasm', body: wasm });
            default:
              return route.abort();
          }
        });
        await page.goto(origin);
        const result = await page.evaluate(sample, { ...task, specifier });
        assert.equal(loads, 1, 'Expected one WASM request in each fresh page');
        return result;
      } finally {
        clearTimeout(timeout);
        await page.close();
      }
    },
    close: () => browser.close(),
  };
}

function summarize(samples) {
  const p50 = {}, p95 = {};
  for (const field of ['importMs', 'firstCallMs', 'combinedMs']) {
    const sorted = samples.map(s => s[field]).sort((a, b) => a - b);
    assert(sorted.every(ms => Number.isFinite(ms) && ms >= 0));
    p50[field] = sorted[Math.ceil(0.50 * samples.length) - 1];
    p95[field] = sorted[Math.ceil(0.95 * samples.length) - 1];
  }
  return { p50, p95 };
}

const root = mkdtempSync(join(os.tmpdir(), 'fips-cold-'));
let runner;
try {
  const project = installPackage(root, positionals[0]);
  const installed = join(project, 'node_modules/fips-crypto');
  const pkg = JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'fips-crypto');
  const wasm = readFileSync(join(installed, 'dist/pkg/fips_crypto_wasm_bg.wasm'));
  const metadata = {
    date: new Date().toISOString(), mode: values.smoke ? 'smoke' : 'benchmark',
    profile: pkg.fipsCryptoProfile ?? 'full', wasmBytes: wasm.length,
    system: { platform: os.platform(), release: os.release(), arch: os.arch(), cpu: os.cpus()[0]?.model },
    versions: { 'fips-crypto': pkg.version, node: process.versions.node },
    runtime: values.browser ? 'chromium' : 'node',
    isolation: values.browser ? 'fresh context, local Playwright HTTPS routes' : 'fresh process, compile cache disabled',
    entryPoint: 'fips-crypto/auto', operation: 'keygen', samplesPerAlgorithm: values.smoke ? 1 : 30,
    scope: 'Dynamic import through first keygen including WASM. Startup excluded. OS caches may be warm.',
    percentileMethod: 'nearest rank',
  };
  runner = values.browser ? await browserRunner(project, wasm, metadata.versions) : nodeRunner(project);
  const results = cases.map(({ algorithm }) => ({ algorithm, samples: [] }));
  for (let round = 0; round < metadata.samplesPerAlgorithm; round++) {
    // Alternate which algorithm runs first. Each operation gets an empty module cache.
    for (let i = 0; i < cases.length; i++) {
      const index = (round + i) % cases.length;
      const timings = await runner.run(cases[index]);
      assert(timings.combinedMs > 0);
      results[index].samples.push(timings);
    }
  }
  if (!values.smoke) {
    for (const result of results) Object.assign(result, summarize(result.samples));
  }
  if (values.json) console.log(JSON.stringify({ metadata, results }, null, 2));
  else if (values.smoke) console.log(`Cold-start checks passed in ${metadata.runtime}.`);
  else {
    console.log(metadata);
    console.table(results.flatMap(({ algorithm, p50, p95 }) => [
      { algorithm, percentile: 'p50', ...p50 }, { algorithm, percentile: 'p95', ...p95 },
    ]));
  }
} finally {
  await runner?.close?.();
  rmSync(root, { recursive: true, force: true, maxRetries: 5 });
}
