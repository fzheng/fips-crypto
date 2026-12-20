// Compare complete production bundles from an offline installation of an
// npm archive. Pass a 2.0.2 archive for a like-for-like baseline.
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { gzipSync } from 'node:zlib';
import webpack from 'webpack';
import { installPackage } from '../scripts/packed-project.cjs';

const { values, positionals } = parseArgs({
  options: { json: { type: 'boolean' } },
  allowPositionals: true,
});
if (positionals.length > 1) throw new Error('Expected at most one local npm archive');
const noble = '@noble/post-quantum';
const nobleRoot = fileURLToPath(new URL('.', import.meta.resolve(noble)));
const readJson = path => JSON.parse(readFileSync(path, 'utf8'));
const cases = [
  ['fips-crypto', 'init, ml_kem768'],
  ['fips-crypto/auto', 'ml_kem768'],
  ['fips-crypto/ml-kem', 'initMlKem, ml_kem768'],
  ['fips-crypto/ml-dsa', 'initMlDsa, ml_dsa65'],
  ['fips-crypto/slh-dsa', 'initSlhDsa, slh_dsa_sha2_128f'],
  ['fips-crypto/bitcoin', 'shrincs, p2mr'],
  ['fips-crypto/legacy', 'recoverV1KeyPair'],
  [noble + '/ml-kem.js', 'ml_kem768'],
  [noble + '/ml-dsa.js', 'ml_dsa65'],
  [noble + '/slh-dsa.js', 'slh_dsa_sha2_128f'],
];

async function measure(project, specifier, exports, index) {
  // Keep the public operations reachable. No vectors, framework or demo code.
  writeFileSync(join(project, 'entry.js'), `export { ${exports} } from '${specifier}';\n`);
  const output = join(project, 'build-' + index);
  const stats = await new Promise((resolve, reject) => {
    webpack({
      mode: 'production',
      context: project,
      entry: './entry.js',
      resolve: { alias: { [noble]: nobleRoot } },
      target: ['web', 'es2022'],
      // Numeric IDs keep randomized temporary install paths out of the
      // comparison. Use the same policy for all providers and baselines.
      optimization: { moduleIds: 'natural', chunkIds: 'natural' },
      experiments: { asyncWebAssembly: true },
      output: { path: output, library: { type: 'window', name: 'example' }, publicPath: '/' },
      devtool: false,
      performance: false,
    }, (error, build) => {
      if (error) return reject(error);
      if (build.hasErrors() || build.hasWarnings()) return reject(new Error(build.toString('errors-warnings')));
      resolve(build);
    });
  });
  const files = stats.compilation.getAssets().map(asset => asset.name);
  const wasm = files.filter(file => file.endsWith('.wasm'));
  assert.equal(wasm.length, specifier.startsWith(noble) ? 0 : 1, specifier);
  const js = files.filter(file => file.endsWith('.js'));
  assert(js.length > 0);
  const result = { specifier, exports, jsBytes: 0, wasmBytes: 0, totalBytes: 0, gzipBytes: 0 };
  for (const file of [...js, ...wasm]) {
    const bytes = readFileSync(join(output, file));
    result[file.endsWith('.wasm') ? 'wasmBytes' : 'jsBytes'] += bytes.length;
    result.totalBytes += bytes.length;
    result.gzipBytes += gzipSync(bytes, { level: 9 }).length;
  }
  return result;
}

const root = mkdtempSync(join(tmpdir(), 'fips-bundle-'));
try {
  const project = installPackage(root, positionals[0]);
  const pkg = readJson(join(project, 'node_modules/fips-crypto/package.json'));
  assert.equal(pkg.name, 'fips-crypto');
  const versions = {
    'fips-crypto': pkg.version, [noble]: readJson(join(nobleRoot, 'package.json')).version,
    node: process.versions.node, webpack: webpack.version,
  };
  const results = [];
  const standard = pkg.fipsCryptoProfile === 'standards';
  if (standard) versions.profile = 'standards';
  const selected = cases.filter(([name]) => !standard || !['fips-crypto/bitcoin', 'fips-crypto/legacy'].includes(name));
  if (pkg.exports['./providers']) selected.push(['fips-crypto/providers', 'createClient, wasmProvider']);
  if (pkg.exports['./testing']) selected.push(['fips-crypto/testing', 'encapsulateDeterministicForTests']);
  for (const [i, [specifier, exports]] of selected.entries()) {
    results.push(await measure(project, specifier, exports, i));
  }
  if (values.json) console.log(JSON.stringify({ versions, results }, null, 2));
  else {
    console.log(versions);
    console.table(results);
  }
} finally {
  rmSync(root, { recursive: true, force: true, maxRetries: 5 });
}
