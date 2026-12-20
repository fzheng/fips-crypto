#!/usr/bin/env node
// Test the actual installation, including the WASM export table. Testing just
// the JavaScript export map would miss an accidentally shared full binary.
import assert from 'node:assert/strict';
import { copyFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { installPackage, run } from './packed-project.cjs';
import { checkInstalled } from './security/check-installed.cjs';

function checkWasm(bytes) {
  // wasm-bindgen 0.2.130 exposes two runtime globals for abort handling.
  // Check their kinds so no extra callable exports can hide under these names.
  const nonFunctions = new Map([
    ['memory', 'memory'], ['__wbindgen_externrefs', 'table'],
    ['__abort_handler', 'global'], ['__instance_terminated', 'global'],
  ]);
  const expected = [
    ...nonFunctions.keys(), 'init', 'version', '__wbindgen_malloc', '__wbindgen_realloc',
    '__wbindgen_exn_store', '__externref_table_alloc',
    '__externref_table_dealloc', '__wbindgen_free', '__wbindgen_start',
  ];
  for (const kem of ['512', '768', '1024']) {
    for (const op of ['KeyGen', 'Encapsulate', 'Decapsulate']) expected.push('mlKem' + kem + op);
  }
  const signers = ['mlDsa44', 'mlDsa65', 'mlDsa87'];
  for (const hash of ['Sha2_', 'Shake']) {
    for (const set of ['128f', '128s', '192f', '192s', '256f', '256s']) signers.push('slhDsa' + hash + set);
  }
  for (const signer of signers) {
    for (const op of ['KeyGen', 'Sign', 'Verify']) expected.push(signer + op);
  }
  const actual = WebAssembly.Module.exports(new WebAssembly.Module(bytes));
  assert.deepEqual(actual.map(entry => entry.name).sort(), expected.sort(), 'Unexpected standards-only WASM exports');
  for (const { name, kind } of actual) {
    assert.equal(kind, nonFunctions.get(name) ?? 'function', 'Unexpected WASM export kind for ' + name);
  }
}

const archive = process.argv[2];
if (!archive) throw new Error('Usage: npm run test:standards -- <standards.tgz>');
const temp = mkdtempSync(join(tmpdir(), 'fips-crypto-standards-test-'));
try {
  const project = installPackage(temp, archive);
  const installed = join(project, 'node_modules', 'fips-crypto');
  const pkg = JSON.parse(readFileSync(join(installed, 'package.json'), 'utf8'));
  const version = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
  assert.equal(pkg.version, version);
  assert.equal(pkg.private, true);
  assert.equal(pkg.fipsCryptoProfile, 'standards');
  assert.equal(pkg.scripts, undefined);
  assert.deepEqual(Object.keys(pkg.dependencies ?? {}), []);
  const allowed = ['.', './auto', './ml-kem', './ml-dsa', './slh-dsa', './node', './providers'];
  assert.deepEqual(Object.keys(pkg.exports).sort(), allowed.sort());

  const files = readdirSync(installed, { recursive: true });
  const binary = join('dist', 'pkg', 'fips_crypto_wasm_bg.wasm');
  assert.deepEqual(files.filter(file => file.endsWith('.wasm')), [binary]);
  checkWasm(readFileSync(join(installed, binary)));
  for (const file of files) {
    const excluded = /bitcoin|p2mr|shrincs|legacy|recoverV1KeyPair/i;
    assert.doesNotMatch(file, excluded);
    assert.doesNotMatch(file, /testing/i);
    if (/\.(?:[cm]?js|ts)$/.test(file)) {
      assert.doesNotMatch(readFileSync(join(installed, file), 'utf8'), excluded, file);
    }
  }
  checkInstalled(project);
  run(process.execPath, ['--input-type=module', '-e', `
    import assert from 'node:assert/strict';
    import { timingSafeEqual } from 'node:crypto';
    import { createRequire } from 'node:module';
    const require = createRequire(import.meta.url);
    for (const name of ['bitcoin', 'legacy', 'p2mr', 'testing']) {
      const specifier = 'fips-crypto/' + name;
      assert.throws(() => require(specifier), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
      await assert.rejects(import(specifier), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
    }
    for (const load of [require, specifier => import(specifier)]) {
      for (const suffix of ['', '/auto', '/ml-kem', '/providers']) {
        const entry = await load('fips-crypto' + suffix);
        assert(!('encapsulateDeterministicForTests' in entry));
      }
      const api = await load('fips-crypto');
      assert.equal(api.VERSION, ${JSON.stringify(version)});
      await api.init();
      const { publicKey, secretKey } = await api.ml_kem768.keygen();
      const { sharedSecret, ciphertext } = await api.ml_kem768.encapsulate(publicKey);
      const recovered = await api.ml_kem768.decapsulate(secretKey, ciphertext);
      assert.equal(recovered.length, 32);
      assert(timingSafeEqual(recovered, sharedSecret));
      for (const bytes of [secretKey, sharedSecret, recovered]) bytes.fill(0);
      const { algorithmNames } = await load('fips-crypto/providers');
      const all = Object.values(await load('fips-crypto/auto')).map(alg => alg.params.name);
      assert.equal(all.length, 18);
      assert.deepEqual([...algorithmNames].sort(), all.sort());
      assert((await load('fips-crypto/node')).nodeProvider);
    }
  `], project);

  writeFileSync(join(project, 'consumer.mts'), `
    import { ml_kem768 } from 'fips-crypto/auto';
    import { createClient, wasmProvider } from 'fips-crypto/providers';
    import { nodeProvider } from 'fips-crypto/node';
    // @ts-expect-error Removed from this distribution.
    import 'fips-crypto/legacy';
    // @ts-expect-error Removed from this distribution.
    import 'fips-crypto/bitcoin';
    // @ts-expect-error The named test-only API is exclusive to the full package.
    import 'fips-crypto/testing';
    const { publicKey } = await ml_kem768.keygen();
    await ml_kem768.encapsulate(publicKey);
    // Deprecated but still source-compatible for 2.x test suites.
    await ml_kem768.encapsulate(publicKey, new Uint8Array(32));
    createClient(wasmProvider, ['ML-DSA-65']);
    createClient(nodeProvider, ['ML-KEM-768']);
  `);
  const declarations = files.filter(name => name.endsWith('.d.ts')).map(name => join(installed, name));
  const tsc = createRequire(import.meta.url).resolve('typescript/bin/tsc');
  run(process.execPath, [tsc, '--strict', '--noEmit', '--target', 'ES2022', '--module', 'NodeNext',
    '--noUncheckedSideEffectImports', 'consumer.mts', ...declarations], project);

  if (Number(process.versions.node.split('.')[0]) >= 26) {
    run(process.execPath, [join(installed, 'examples', 'providers.mjs')], project);
    copyFileSync(new URL('./test-interop.mjs', import.meta.url), join(project, 'test-interop.mjs'));
    process.stdout.write(run(process.execPath, ['test-interop.mjs'], project));
  } else {
    console.log('Node 26+ provider example and OpenSSL checks skipped.');
  }
  console.log('Standards-only archive passed installation and isolation checks.');
} finally {
  rmSync(temp, { recursive: true, force: true, maxRetries: 5 });
}
