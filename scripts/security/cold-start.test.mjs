import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const run = (...args) => JSON.parse(execFileSync(process.execPath,
  ['benchmarks/cold-start.mjs', '--json', ...args], { stdio: 'pipe' }));

test('cold-start smoke exercises both installed algorithms without claiming percentiles', () => {
  const { metadata, results } = run('--smoke');
  assert.equal(metadata.mode, 'smoke');
  assert.equal(metadata.runtime, 'node');
  assert.equal(metadata.entryPoint, 'fips-crypto/auto');
  assert.equal(metadata.profile, 'full');
  assert.equal(metadata.versions['fips-crypto'], JSON.parse(readFileSync('package.json')).version);
  assert.equal(metadata.samplesPerAlgorithm, 1);
  assert.deepEqual(results.map(row => row.algorithm), ['ML-DSA-65', 'ML-KEM-768']);
  for (const row of results) {
    assert.deepEqual(Object.keys(row), ['algorithm', 'samples']);
    assert.equal(row.samples.length, 1);
  }
});

test('cold-start percentiles use paired trial totals and retain only timings', () => {
  const { metadata, results } = run();
  assert.equal(metadata.mode, 'benchmark');
  assert.equal(metadata.samplesPerAlgorithm, 30);
  assert.equal(results.length, 2);
  const fields = ['importMs', 'firstCallMs', 'combinedMs'];
  for (const { samples, p50, p95 } of results) {
    assert.equal(samples.length, 30);
    for (const sample of samples) {
      assert.deepEqual(Object.keys(sample), fields);
      assert(sample.importMs > 0 && sample.firstCallMs > 0);
      // Each duration is independently rounded to the nearest microsecond.
      assert(Math.abs(sample.importMs + sample.firstCallMs - sample.combinedMs) < 0.0011);
    }
    for (const field of fields) {
      const ordered = samples.map(s => s[field]).sort((a, b) => a - b);
      assert.equal(p50[field], ordered[14]);
      assert.equal(p95[field], ordered[28]);
    }
  }
});

test('cold-start CLI rejects ambiguous archive or flag inputs', () => {
  assert.throws(() => run('one.tgz', 'two.tgz'), /at most one local npm archive/);
  assert.throws(() => run('--unexpected'), /Unknown option/);
});
