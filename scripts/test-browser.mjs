#!/usr/bin/env node
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium, firefox, webkit } from 'playwright';
import { build as esbuild } from 'esbuild';
import { build as vite } from 'vite';
import webpack from 'webpack';
import { installPackage } from './packed-project.cjs';

const origin = 'https://fips-crypto.test';
const csp = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self'";
const wasmName = 'fips_crypto_wasm_bg.wasm';
const html = entry => `<!doctype html><meta charset="utf-8"><script type="module" src="./${entry}"></script>`;

async function buildWebpack(project, path) {
  await new Promise((resolve, reject) => {
    webpack({
      mode: 'production',
      target: ['web', 'es2022'],
      context: project,
      entry: './consumer.js',
      experiments: { asyncWebAssembly: true },
      output: { path, publicPath: '/', filename: 'main.js' },
      devtool: false,
      performance: false, // Bundled test vectors exceed the normal asset size budget.
    }, (error, stats) => {
      if (error) return reject(error);
      if (stats.hasErrors() || stats.hasWarnings()) return reject(new Error(stats.toString('errors-warnings')));
      resolve();
    });
  });
  writeFileSync(join(path, 'index.html'), html('main.js'));
}

async function buildVite(project, outDir) {
  writeFileSync(join(project, 'index.html'), html('consumer.js'));
  await vite({
    root: project,
    configFile: false,
    logLevel: 'error',
    worker: { format: 'es' },
    build: { target: 'es2022', outDir },
  });
}

async function buildEsbuild(project, outdir, wasm) {
  // esbuild leaves new URL(..., import.meta.url) references to the application.
  // Preserve both relative filenames, including the extension of the worker.
  const { warnings } = await esbuild({
    absWorkingDir: project,
    entryPoints: { main: 'consumer.js', 'browser-worker-sign': 'browser-worker-sign.mjs' },
    bundle: true,
    minify: true,
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    splitting: true,
    outdir,
    outExtension: { '.js': '.mjs' },
  });
  if (warnings.length) throw new Error(warnings.map(w => w.text).join('\n'));
  copyFileSync(wasm, join(outdir, wasmName));
  writeFileSync(join(outdir, 'index.html'), html('main.mjs'));
}

function readAssets(dir, assets = new Map(), base = '/') {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) readAssets(path, assets, base + entry.name + '/');
    else if (entry.isFile()) assets.set(base + entry.name, readFileSync(path));
  }
  return assets;
}

async function bundle(project) {
  const installed = join(project, 'node_modules', 'fips-crypto');
  const wasm = join(installed, 'dist', 'pkg', wasmName);
  const standard = JSON.parse(readFileSync(join(installed, 'package.json'))).fipsCryptoProfile === 'standards';
  writeFileSync(join(project, 'profile.js'), standard ? 'export const profile = {};' : `
    import { shrincs, p2mr } from 'fips-crypto/bitcoin';
    import { recoverV1KeyPair } from 'fips-crypto/legacy';
    import { encapsulateDeterministicForTests } from 'fips-crypto/testing';
    import vectors from './shrincs-vectors.json';
    export const profile = { shrincs, p2mr, recoverV1KeyPair, encapsulateDeterministicForTests, vectors };
  `);
  for (const file of ['browser/consumer.js', 'vectors/nist-keygen.json', 'vectors/shrincs-vectors.json']) {
    copyFileSync(new URL('../tests/' + file, import.meta.url), join(project, file.split('/').pop()));
  }
  for (const file of ['browser-worker.mjs', 'browser-worker-sign.mjs', 'worker-shared.mjs']) {
    copyFileSync(join(installed, 'examples', file), join(project, file));
  }

  const builds = new Map();
  for (const [name, build] of Object.entries({ webpack: buildWebpack, vite: buildVite, esbuild: buildEsbuild })) {
    const outDir = join(project, name);
    await build(project, outDir, wasm);
    const assets = readAssets(outDir);
    const binaries = [...assets].filter(([file]) => file.endsWith('.wasm'));
    if (binaries.length !== 1 || !binaries[0][1].equals(readFileSync(wasm))) {
      throw new Error(name + ' must emit one copy of the installed WASM asset');
    }
    builds.set(name, assets);
  }
  return builds;
}

async function checkPage(browser, assets, scenario) {
  const page = await browser.newPage();
  const errors = [];
  let wasmLoads = 0;
  page.on('pageerror', error => errors.push(error.message));
  // Serve only the packed build in this isolated HTTPS context. No external requests.
  await page.context().route('**/*', route => {
    const url = new URL(route.request().url());
    const file = url.pathname === '/' ? '/index.html' : url.pathname;
    if (url.origin !== origin || !assets.has(file)) {
      errors.push('Unexpected request for ' + url.pathname);
      return route.abort();
    }
    const wasm = file.endsWith('.wasm');
    if (wasm) wasmLoads++;
    return route.fulfill({
      headers: { 'Content-Security-Policy': csp },
      contentType: wasm ? 'application/wasm' : file === '/index.html' ? 'text/html' : 'text/javascript',
      body: wasm && scenario === 'bad-wasm' ? Buffer.from('invalid') : assets.get(file),
    });
  });
  try {
    await page.goto(origin + '/?' + scenario);
    await page.waitForFunction(() => window.result !== undefined, null, { timeout: 120_000 });
    const result = await page.evaluate(() => window.result);
    if (result.error) errors.push(result.error);
    if (scenario === 'metadata') {
      if (wasmLoads) errors.push('Reading .params loaded a WASM asset');
    } else if (!wasmLoads) errors.push('Browser never loaded a WASM asset');
    if (!result.checks) errors.push('No assertions passed');
    if (errors.length) throw new Error(errors.join('\n'));
    return result.checks;
  } finally {
    await page.close();
  }
}

const root = mkdtempSync(join(tmpdir(), 'fips-crypto-browser-'));
try {
  const builds = await bundle(installPackage(root, process.argv[2]));
  for (const engine of [chromium, firefox, webkit]) {
    // Gecko also uses macOS app data outside its Playwright profile. Isolate
    // that directory so launching never requires access to a user's Firefox.
    let env;
    if (engine === firefox && process.platform === 'darwin') {
      const home = join(root, 'firefox-home');
      mkdirSync(join(home, 'Library', 'Application Support'), { recursive: true });
      mkdirSync(join(home, 'Downloads'));
      env = { ...process.env, HOME: home, CFFIXED_USER_HOME: home };
    }
    const browser = await engine.launch({ headless: true, env });
    try {
      const id = engine.name() + ' ' + browser.version();
      for (const [name, assets] of builds) {
        for (const scenario of ['metadata', 'crypto', 'bad-wasm', 'rng-failure', 'worker']) {
          try {
            const count = await checkPage(browser, assets, scenario);
            console.log(id, name, scenario, count, 'checks passed');
          } catch (cause) {
            throw new Error(`${id} ${name} ${scenario} failed`, { cause });
          }
        }
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  rmSync(root, { recursive: true, force: true, maxRetries: 5 });
}
