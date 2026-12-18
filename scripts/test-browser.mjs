#!/usr/bin/env node
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium, firefox, webkit } from 'playwright';
import webpack from 'webpack';
import { installPackage } from './packed-project.cjs';

const origin = 'https://fips-crypto.test';
const csp = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'";

async function bundle(project) {
  for (const file of ['browser/consumer.js', 'vectors/nist-keygen.json', 'vectors/shrincs-vectors.json']) {
    copyFileSync(new URL('../tests/' + file, import.meta.url), join(project, file.split('/').pop()));
  }
  const path = join(project, 'build');
  await new Promise((resolve, reject) => {
    webpack({
      mode: 'production',
      target: 'web',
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
  return new Map(readdirSync(path).map(file => ['/' + file, readFileSync(join(path, file))]));
}

async function checkPage(browser, assets, scenario) {
  const page = await browser.newPage();
  const errors = [];
  let wasmLoads = 0;
  page.on('pageerror', error => errors.push(error.message));
  // Serve only the packed build in this isolated HTTPS context. No external requests.
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    if (url.origin !== origin || (url.pathname !== '/' && !assets.has(url.pathname))) {
      errors.push('Unexpected request for ' + url.pathname);
      return route.abort();
    }
    if (url.pathname === '/') return route.fulfill({
      contentType: 'text/html',
      headers: { 'Content-Security-Policy': csp },
      body: '<!doctype html><meta charset="utf-8"><script defer src="/main.js"></script>',
    });
    const wasm = url.pathname.endsWith('.wasm');
    if (wasm) wasmLoads++;
    return route.fulfill({
      contentType: wasm ? 'application/wasm' : 'text/javascript',
      body: wasm && scenario === 'bad-wasm' ? Buffer.from('invalid') : assets.get(url.pathname),
    });
  });
  try {
    await page.goto(origin + '/?' + scenario);
    await page.waitForFunction(() => window.result !== undefined, null, { timeout: 120_000 });
    const result = await page.evaluate(() => window.result);
    if (result.error) errors.push(result.error);
    if (!wasmLoads) errors.push('Browser never loaded a WASM asset');
    if (!result.checks) errors.push('No assertions passed');
    if (errors.length) throw new Error(scenario + ': ' + errors.join('\n'));
    return result.checks;
  } finally {
    await page.close();
  }
}

const root = mkdtempSync(join(tmpdir(), 'fips-crypto-browser-'));
try {
  const assets = await bundle(installPackage(root, process.argv[2]));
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
      for (const scenario of ['crypto', 'bad-wasm', 'rng-failure']) {
        const count = await checkPage(browser, assets, scenario);
        console.log(id, scenario, count, 'checks passed');
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  rmSync(root, { recursive: true, force: true, maxRetries: 5 });
}
