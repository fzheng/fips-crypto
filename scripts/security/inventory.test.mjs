import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';
import * as api from 'fips-crypto/auto';
import { inventories } from './inventory.mjs';

const read = path => readFileSync(path, 'utf8');
const manifest = JSON.parse(read('package.json'));
const args = { version: manifest.version, standard: false, sha256: 'a'.repeat(64) };
const full = inventories(args);
const standards = inventories({ ...args, standard: true, sha256: 'b'.repeat(64) });
const run = (profile, cwd) => execFileSync(process.execPath, [resolve('scripts/security/inventory.mjs'),
  args.version, profile, args.sha256], {
  cwd, stdio: 'pipe', maxBuffer: 16 * 1024 * 1024,
  env: cwd ? { ...process.env, SOURCE_DATE_EPOCH: '1700000000' } : process.env,
});

test('each profile identifies its exact archive in all four documents', () => {
  for (const [documents, profile, sha256] of [[full, 'full', args.sha256], [standards, 'standards', 'b'.repeat(64)]]) {
    const inventory = documents['dependency-inventory.json'];
    assert.equal(inventory.profile, profile);
    assert.equal(inventory.sha256, sha256);
    const spdx = documents['sbom.spdx.json'];
    assert.equal(spdx.spdxVersion, 'SPDX-2.3');
    assert.deepEqual(spdx.packages[0].checksums, [{ algorithm: 'SHA256', checksumValue: sha256 }]);
    for (const file of ['sbom.cdx.json', 'cbom.cdx.json']) {
      const bom = documents[file];
      assert.equal(bom.bomFormat, 'CycloneDX');
      assert.equal(bom.specVersion, '1.6');
      assert.equal(bom.metadata.timestamp, spdx.creationInfo.created);
      assert.equal(bom.metadata.component.version, args.version);
      assert.deepEqual(bom.metadata.component.hashes, [{ alg: 'SHA-256', content: sha256 }]);
    }
    assert(!JSON.stringify(documents).includes(process.cwd()));
  }
});

test('lockfile counts, digests, placements, and build scopes match the project', () => {
  const { components, runtimeNpmDependencies, lockfileSha256 } = full['dependency-inventory.json'];
  assert.deepEqual(runtimeNpmDependencies, []);
  for (const file of ['package-lock.json', 'Cargo.lock']) {
    assert.equal(lockfileSha256[file], createHash('sha256').update(read(file)).digest('hex'));
  }
  const npm = JSON.parse(read('package-lock.json')).packages;
  const cargo = read('Cargo.lock').split('[[package]]').slice(1);
  const dev = components.filter(c => c.role === 'npm-development');
  assert.equal(dev.length, Object.keys(npm).length - 1);
  assert.equal(components.length, cargo.length + dev.length);
  for (const c of dev) {
    // npm aliases such as typescript7 must identify the published package.
    assert.equal(c.name, npm[c.path].name ?? c.path.split('node_modules/').at(-1));
    assert.equal(npm[c.path].integrity, 'sha512-' + Buffer.from(c.sha512, 'hex').toString('base64'));
    assert.equal(decodeURIComponent(c.purl), 'pkg:npm/' + c.name + '@' + c.version);
    assert.equal(c.purl.split('@').length, 2, 'Only the version separator should remain unescaped');
  }
  assert.match(dev.find(c => c.name === '@noble/post-quantum').purl, /^pkg:npm\/%40noble\/post-quantum@/);
  const crates = components.filter(c => c.purl?.startsWith('pkg:cargo/'));
  assert.deepEqual(crates.map(c => c.sha256).sort(), [...read('Cargo.lock').matchAll(/checksum = "([^"]+)"/g)].map(m => m[1]).sort());
  const role = name => crates.find(c => c.name === name).role;
  assert.equal(role('sha3'), 'wasm-target');
  assert.equal(role('shake'), 'wasm-target');
  assert.equal(role('wasm-bindgen-macro'), 'rust-build');
  assert.equal(role('wasm-bindgen-test'), 'rust-lock-only');
});

test('both SBOMs preserve the same dependency graph with no dangling or orphan nodes', () => {
  const cdx = full['sbom.cdx.json'];
  const spdx = full['sbom.spdx.json'];
  const refs = [cdx.metadata.component, ...cdx.components].map(c => c['bom-ref']);
  assert.equal(new Set(refs).size, refs.length);
  assert.deepEqual(spdx.packages.map(p => p.SPDXID), refs.map(ref => 'SPDXRef-' + ref));
  const edges = new Map(cdx.dependencies.map(e => [e.ref, e.dependsOn]));
  const seen = new Set([refs[0]]);
  for (const ref of seen) {
    for (const dep of edges.get(ref)) seen.add(dep);
  }
  assert.deepEqual(seen, new Set(refs));
  assert.deepEqual(spdx.relationships.slice(1), cdx.dependencies.flatMap(({ ref, dependsOn }) =>
    dependsOn.map(dep => ({
      spdxElementId: 'SPDXRef-' + ref, relationshipType: 'DEPENDS_ON', relatedSpdxElement: 'SPDXRef-' + dep,
    }))));
});

test('CBOM matches the public parameter sets and separates nonstandard operations', () => {
  const params = Object.values(api).map(a => a.params);
  const algorithms = standards['cbom.cdx.json'].components;
  assert.equal(algorithms.length, 18);
  assert.deepEqual(algorithms.map(a => a.name).sort(), params.map(a => a.name).sort());
  assert.equal(new Set(algorithms.map(a => a.cryptoProperties.oid)).size, 18);
  for (const { name, cryptoProperties: { algorithmProperties: p, oid } } of algorithms) {
    const a = params.find(a => a.name === name);
    assert.match(oid, /^2\.16\.840\.1\.101\.3\.4\.[34]\.\d+$/);
    assert.deepEqual(p.certificationLevel, ['none']);
    assert.equal(p.nistQuantumSecurityLevel, a.securityCategory ?? { 128: 1, 192: 3, 256: 5 }[a.securityLevel]);
    assert.equal(p.primitive, a.ciphertextBytes ? 'kem' : 'signature');
  }
  const all = full['cbom.cdx.json'].components;
  assert.deepEqual(all.filter(a => a.cryptoProperties.oid), algorithms);
  const extra = all.filter(a => !a.cryptoProperties.oid);
  assert.deepEqual(extra.map(a => a.name), ['SHRINCS', 'P2MR', 'legacy-ML-KEM-512', 'legacy-ML-KEM-768',
    'legacy-ML-KEM-1024', 'legacy-ML-DSA-44', 'legacy-ML-DSA-87']);
  assert(extra.every(a => a.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel === undefined));
});

test('CLI reproduces the same JSON and rejects ambiguous inventory inputs', () => {
  assert.deepEqual(JSON.parse(run('full')), full);
  assert.throws(() => run('other'), /Usage:/);
  assert.throws(() => inventories({ ...args, version: 'unknown' }));
  assert.throws(() => inventories({ ...args, standard: 'false' }));
  assert.throws(() => inventories({ ...args, sha256: 'broken' }));
});

test('generation fails closed for unexpected runtime dependencies and incomplete npm metadata', t => {
  const dir = mkdtempSync(join(tmpdir(), 'fips-inventory-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const write = (name, value) => writeFileSync(join(dir, name), JSON.stringify(value));
  const lock = JSON.parse(read('package-lock.json'));
  write('Cargo.lock', '');
  write('package-lock.json', lock);
  write('package.json', { ...manifest, dependencies: { unexpected: '1.0.0' } });
  assert.throws(() => run('full', dir), /Unexpected runtime npm dependencies/);
  write('package.json', manifest);
  lock.packages['node_modules/typescript'].integrity = 'invalid';
  write('package-lock.json', lock);
  assert.throws(() => run('full', dir), /sha512/);
  delete lock.packages['node_modules/typescript'];
  write('package-lock.json', lock);
  assert.throws(() => run('full', dir), /Missing npm dependency in lockfile: typescript/);
});
