// Run after npm run build on Node.js 26+. Use --json for machine-readable
// results or --smoke to exercise the complete matrix without sampling it.
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import os from 'node:os';
import { parseArgs } from 'node:util';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa.js';
import { VERSION } from 'fips-crypto';
import * as fips from 'fips-crypto/auto';

if (Number(process.versions.node.split('.')[0]) < 26) {
  throw new Error('The comparison requires Node.js 26 or newer with native PQC support.');
}
const { values: { smoke, json } } = parseArgs({
  options: { smoke: { type: 'boolean', default: false }, json: { type: 'boolean' } },
});
const noblePackage = new URL('package.json', import.meta.resolve('@noble/post-quantum'));
const metadata = {
  mode: smoke ? 'smoke' : 'benchmark',
  date: new Date().toISOString(),
  system: { platform: os.platform(), release: os.release(), arch: os.arch(), cpu: os.cpus()[0]?.model },
  versions: {
    'fips-crypto': VERSION,
    '@noble/post-quantum': JSON.parse(readFileSync(noblePackage, 'utf8')).version,
    node: process.versions.node, openssl: process.versions.openssl,
  },
  signatureMessageBytes: 1024, contextBytes: 0,
  warmupMs: smoke ? 0 : 100, minWarmupCalls: smoke ? 0 : 3,
  targetBatchMs: smoke ? 0 : 50, batches: smoke ? 1 : 9,
};
const message = Uint8Array.from({ length: metadata.signatureMessageBytes }, (_, i) => i & 255);
const changed = message.slice();
changed[0] ^= 1;

// Cross-check all signer/verifier combinations, including a negative control.
// Each verifier then measures the same signature under the same public key.
async function signatureTasks(wasm, noble, wasmKeys, nobleKeys, native) {
  const sign = {
    fips: () => wasm.sign(wasmKeys.secretKey, message),
    noble: () => noble.sign(message, nobleKeys.secretKey),
    node: () => crypto.sign(null, message, native.privateKey),
  };
  const verify = {
    fips: (msg, sig) => wasm.verify(wasmKeys.publicKey, msg, sig),
    noble: (msg, sig) => noble.verify(sig, msg, nobleKeys.publicKey),
    node: (msg, sig) => crypto.verify(null, msg, native.publicKey, sig),
  };
  for (const issue of Object.values(sign)) {
    const sig = await issue();
    for (const check of Object.values(verify)) {
      assert.equal(await check(message, sig), true);
      assert.equal(await check(changed, sig), false);
    }
  }
  const sig = sign.node();
  return {
    sign,
    verify: {
      fips: () => verify.fips(message, sig),
      noble: () => verify.noble(message, sig),
      node: () => verify.node(message, sig),
    },
  };
}

// Check all sender/recipient combinations. Never print private bytes on failure.
async function kemTasks(wasm, noble, wasmKeys, nobleKeys, native) {
  const encapsulate = {
    fips: () => wasm.encapsulate(wasmKeys.publicKey),
    noble: () => noble.encapsulate(nobleKeys.publicKey),
    node: () => crypto.encapsulate(native.publicKey),
  };
  const decapsulate = {
    fips: ct => wasm.decapsulate(wasmKeys.secretKey, ct),
    noble: ct => noble.decapsulate(ct, nobleKeys.secretKey),
    node: ct => crypto.decapsulate(native.privateKey, ct),
  };
  for (const send of Object.values(encapsulate)) {
    const result = await send();
    const secret = result.sharedSecret ?? result.sharedKey;
    try {
      for (const receive of Object.values(decapsulate)) {
        const recovered = await receive(result.ciphertext ?? result.cipherText);
        try {
          assert(crypto.timingSafeEqual(recovered, secret), 'Shared secret mismatch');
        } finally {
          recovered.fill(0);
        }
      }
    } finally {
      secret.fill(0);
    }
  }
  const { ciphertext, sharedKey } = encapsulate.node();
  sharedKey.fill(0);
  return {
    encapsulate,
    decapsulate: {
      fips: () => decapsulate.fips(ciphertext),
      noble: () => decapsulate.noble(ciphertext),
      node: () => decapsulate.node(ciphertext),
    },
  };
}

// A common await boundary includes each public API's overhead. Check and
// clear returned data after stopping the timer, including during warm-up.
async function batch(operation, run, minCalls, minMs = 0) {
  let calls = 0;
  let ms = 0;
  do {
    const start = performance.now();
    const value = await run();
    ms += performance.now() - start;
    calls++;
    if (operation === 'verify') assert.equal(value, true);
    if (operation === 'keygen') value.secretKey?.fill(0);
    if (operation === 'encapsulate') (value.sharedSecret ?? value.sharedKey).fill(0);
    if (operation === 'decapsulate') value.fill(0);
  } while (calls < minCalls || ms < minMs);
  assert(Number.isFinite(ms) && ms > 0);
  return ms / calls;
}

async function compare(algorithm, operation, tasks) {
  const providers = Object.keys(tasks);
  const results = { algorithm, operation };
  for (const provider of providers) {
    const warm = smoke ? 1 : await batch(operation, tasks[provider], metadata.minWarmupCalls, metadata.warmupMs);
    const callsPerBatch = Math.max(1, Math.round(metadata.targetBatchMs / warm));
    results[provider] = { callsPerBatch, samplesUs: [] };
  }
  // Rotate first place so no implementation always runs first or last.
  for (let round = 0; round < metadata.batches; round++) {
    for (const provider of providers) {
      const { callsPerBatch, samplesUs } = results[provider];
      const mean = await batch(operation, tasks[provider], callsPerBatch);
      samplesUs.push(Number((mean * 1000).toFixed(3)));
    }
    providers.push(providers.shift());
  }
  for (const provider of providers) {
    const { samplesUs } = results[provider];
    results[provider].medianUs = samplesUs.toSorted((a, b) => a - b)[Math.floor(samplesUs.length / 2)];
  }
  return results;
}

const results = [];
for (const [wasm, noble] of [
  [fips.ml_kem768, ml_kem768],
  [fips.ml_dsa65, ml_dsa65],
  [fips.slh_dsa_sha2_128f, slh_dsa_sha2_128f],
]) {
  const algorithm = wasm.params.name;
  const keygen = {
    fips: () => wasm.keygen(),
    noble: () => noble.keygen(),
    node: () => crypto.generateKeyPairSync(algorithm.toLowerCase()),
  };
  // Restore a common disposable key only for setup. Timed key generation
  // always requests fresh randomness and leaves native keys as KeyObjects.
  const native = keygen.node();
  const slh = algorithm.startsWith('SLH-');
  const material = native.privateKey.export({ format: slh ? 'raw-private' : 'raw-seed' });
  let wasmKeys, nobleKeys;
  try {
    const pk = native.publicKey.export({ format: 'raw-public' });
    const seed = slh ? material.subarray(0, 3 * pk.length / 2) : material;
    wasmKeys = await wasm.keygen(seed);
    nobleKeys = noble.keygen(seed);
    assert(crypto.timingSafeEqual(wasmKeys.publicKey, pk) && crypto.timingSafeEqual(nobleKeys.publicKey, pk),
      'Public keys disagree with OpenSSL');
    const setup = algorithm.startsWith('ML-KEM') ? kemTasks : signatureTasks;
    const tasks = await setup(wasm, noble, wasmKeys, nobleKeys, native);
    for (const [operation, providers] of Object.entries({ keygen, ...tasks })) {
      results.push(await compare(algorithm, operation, providers));
    }
  } finally {
    material.fill(0);
    wasmKeys?.secretKey.fill(0);
    nobleKeys?.secretKey.fill(0);
  }
}

if (json) {
  console.log(JSON.stringify({ metadata, results }, null, 2));
} else if (smoke) {
  console.log('All 27 benchmark cases and three-way interoperability checks passed.');
} else {
  console.log(metadata);
  console.log('Median batch mean, microseconds per call (lower is faster)');
  console.table(results.map(({ algorithm, operation, fips, noble, node }) => ({
    algorithm, operation, 'fips-crypto/auto': fips.medianUs,
    '@noble/post-quantum': noble.medianUs, 'node:crypto': node.medianUs,
  })));
}
