// Both callers use a private, temporary offline installation. Never modify
// a workspace build, an installed dependency of the project, or the tarball.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { join } = require('node:path');
const { run } = require('../packed-project.cjs');

function checkInstalled(project) {
  const dist = join(project, 'node_modules', 'fips-crypto', 'dist');
  const verify = () => run(process.execPath, [join(dist, 'verify-integrity.cjs')], project);
  assert.match(verify(), /All checksums verified OK/);
  const wasm = join('pkg', 'fips_crypto_wasm_bg.wasm');
  for (const relative of [wasm, 'pkg/fips_crypto_wasm_bg.js', 'pkg/fips_crypto_wasm.js',
    'pkg-node/fips_crypto_wasm.js']) {
    const file = join(dist, relative);
    const stat = fs.lstatSync(file);
    assert(stat.isFile() && stat.nlink === 1);
    const original = fs.readFileSync(file);
    // A valid, empty custom section changes the digest without breaking WASM
    // parsing. A compile error alone must never satisfy this check.
    const extra = relative === wasm ? Buffer.from([0, 2, 1, 120]) : Buffer.from('\n// changed\n');
    try {
      fs.appendFileSync(file, extra);
      assert.throws(verify, error => error.status === 1 && error.stderr.includes('HASH MISMATCH'));
      if (relative === wasm) {
        assert(WebAssembly.validate(fs.readFileSync(file)));
        checkLoaderFailure(project);
      }
    } finally {
      fs.writeFileSync(file, original);
    }
  }
  assert.match(verify(), /All checksums verified OK/);
}

function checkLoaderFailure(project) {
  // Use a fresh process so a cached module cannot hide a missing loader guard.
  run(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { createRequire } from 'node:module';
    const require = createRequire(import.meta.url);
    let compiles = 0;
    WebAssembly.Module = class {
      constructor() { compiles++; throw new Error('Unexpected compilation'); }
    };
    const internal = 'dist/pkg-node/fips_crypto_wasm.js';
    const denied = { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' };
    for (const file of [internal, 'dist/pkg/fips_crypto_wasm.js', 'dist/pkg/fips_crypto_wasm_bg.js']) {
      assert.throws(() => require('fips-crypto/' + file), denied);
      await assert.rejects(import('fips-crypto/' + file), denied);
    }
    assert.throws(() => require('./node_modules/fips-crypto/' + internal), /WASM integrity check failed/);
    const unavailable = { code: 'WASM_NOT_INITIALIZED' };
    for (const load of [require, name => import(name)]) {
      await assert.rejects((await load('fips-crypto')).init(), unavailable);
      const auto = await load('fips-crypto/auto');
      await assert.rejects(auto.ml_kem768.keygen(), unavailable);
      const { createClient, wasmProvider } = await load('fips-crypto/providers');
      const client = createClient(wasmProvider, ['ML-DSA-65']);
      await assert.rejects(client.keygen('ML-DSA-65'), unavailable);
    }
    assert.equal(compiles, 0);
  `], project);
}

module.exports = { checkInstalled };
