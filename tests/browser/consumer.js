// Run in real browser engines against each bundler's production output.
import * as fips from 'fips-crypto';
import { ml_kem768, ml_dsa65, slh_dsa_sha2_128f } from 'fips-crypto/auto';
import { createClient, wasmProvider } from 'fips-crypto/providers';
import * as extra from './profile.js';
import { runWorkerExample } from './browser-worker.mjs';
import nist from './nist-keygen.json';
const { shrincs, p2mr, recoverV1KeyPair, encapsulateDeterministicForTests, vectors } = extra.profile;

let checks = 0;
function assert(value, label) {
  if (!value) throw new Error(label);
  checks++;
}
async function rejects(operation, code) {
  try {
    await operation;
  } catch (error) {
    assert(code ? error.code === code : error instanceof Error, 'Unexpected failure: ' + error.message);
    return;
  }
  throw new Error('Expected rejection: ' + (code ?? 'randomness unavailable'));
}

const bytes = hex => Uint8Array.from(hex.match(/../g) ?? [], pair => parseInt(pair, 16));
const hex = data => Array.from(data, x => x.toString(16).padStart(2, '0')).join('');
const digest = async data => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', data)));

async function run() {
  assert(window.isSecureContext && crypto.subtle, 'Secure browser context required');
  if (location.search === '?metadata') {
    // The runner also verifies that this scenario never requests the WASM asset.
    assert(ml_dsa65.params.signatureBytes === 3309, 'ML-DSA metadata');
    return;
  }
  if (location.search === '?worker') {
    const signing = runWorkerExample();
    const overlap = await runWorkerExample().catch(error => error);
    assert(overlap.message === 'Worker already busy', 'Overlapping worker request');
    assert(await signing === true, 'Worker signature verification');
    return;
  }
  if (location.search === '?bad-wasm') {
    await rejects(fips.init(), 'WASM_NOT_INITIALIZED');
    if (shrincs) {
      await rejects(shrincs.keygen(), 'WASM_NOT_INITIALIZED');
      await rejects(encapsulateDeterministicForTests('ML-KEM-768',
        new Uint8Array(ml_kem768.params.publicKeyBytes), new Uint8Array(32)), 'WASM_NOT_INITIALIZED');
    }
    await rejects(ml_kem768.keygen(), 'WASM_NOT_INITIALIZED');
    const failure = await runWorkerExample().catch(error => error);
    assert(failure.message === 'Signing failed in the worker', 'Worker accepted invalid WASM');
    return;
  }
  if (location.search === '?rng-failure') {
    let calls = 0;
    Object.defineProperty(crypto, 'getRandomValues', { value() {
      calls++;
      throw new Error('Test RNG unavailable');
    } });
    await fips.init();
    for (const [alg, size] of [[ml_kem768, 64], [ml_dsa65, 32], [slh_dsa_sha2_128f, 48], [shrincs, 48]]) {
      if (!alg) continue;
      const before = calls;
      await rejects(alg.keygen());
      assert(calls > before, alg.params.name + ' keygen did not request entropy');
      const pair = await alg.keygen(new Uint8Array(size));
      const count = calls;
      await rejects(alg === ml_kem768 ? alg.encapsulate(pair.publicKey)
        : alg.sign(pair.secretKey, Uint8Array.of(0x01)));
      assert(calls > count, alg.params.name + ' did not request entropy');
      pair.secretKey.fill(0);
    }
    return;
  }

  await rejects(fips.ml_kem768.keygen(), 'WASM_NOT_INITIALIZED');
  const [kem] = await Promise.all([ml_kem768.keygen(), fips.init(), fips.init()]);
  assert(nist.groups.length === 18 && (!shrincs || vectors.length === 10), 'Missing test vectors');
  for (const group of nist.groups) {
    const alg = Object.values(fips).find(value => value?.params?.name === group.variant);
    for (const test of group.tests) {
      const { publicKey, secretKey } = await alg.keygen(bytes(test.seed));
      assert(await digest(publicKey) === test.sha256PublicKey, group.variant + ' public key');
      assert(await digest(secretKey) === test.sha256SecretKey, group.variant + ' secret key');
      secretKey.fill(0);
    }
  }

  const { sharedSecret, ciphertext } = await ml_kem768.encapsulate(kem.publicKey);
  if (shrincs) {
    // Only the full package exposes the named test API. Existing 2.x
    // fixtures must keep producing the same bytes across browser bundles.
    const testEncapsulate = seed => encapsulateDeterministicForTests('ML-KEM-768', kem.publicKey, seed);
    await rejects(testEncapsulate());
    await rejects(testEncapsulate(new Uint8Array(31)), 'INVALID_SEED_LENGTH');
    const seed = new Uint8Array(32).fill(42);
    const fixture = await ml_kem768.encapsulate(kem.publicKey, seed);
    const test = await testEncapsulate(seed);
    assert(hex(test.ciphertext) === hex(fixture.ciphertext), 'Test ciphertext compatibility');
    assert(hex(test.sharedSecret) === hex(fixture.sharedSecret), 'Test shared secret compatibility');
    fixture.sharedSecret.fill(0);
    test.sharedSecret.fill(0);
  }
  const decap = () => ml_kem768.decapsulate(kem.secretKey, ciphertext);
  assert(hex(await decap()) === hex(sharedSecret), 'KEM shared secret');
  ciphertext[0] ^= 1;
  assert(hex(await decap()) !== hex(sharedSecret), 'KEM implicit rejection');
  kem.publicKey.fill(255, 0, 3);
  await rejects(ml_kem768.encapsulate(kem.publicKey), 'INVALID_KEY');
  kem.secretKey[kem.secretKey.length - 64] ^= 1;
  await rejects(decap(), 'INVALID_KEY');
  kem.secretKey.fill(0);

  const ctx = Uint8Array.of(0x80);
  const msg = Uint8Array.of(1, 2, 3);
  for (const alg of [ml_dsa65, slh_dsa_sha2_128f, shrincs]) {
    if (!alg) continue;
    const { publicKey, secretKey } = await alg.keygen();
    const input = msg.slice();
    const pending = alg.sign(secretKey, input, ctx);
    input.fill(0);
    secretKey.fill(0);
    const sig = await pending;
    assert(await alg.verify(publicKey, msg, sig, ctx), alg.params.name + ' signature');
    assert(!await alg.verify(publicKey, msg, sig), alg.params.name + ' context');
    sig[sig.length - 1] ^= 0x80;
    assert(!await alg.verify(publicKey, msg, sig, ctx), alg.params.name + ' altered signature');
  }
  const client = createClient(wasmProvider, ['ML-DSA-65']);
  const pair = await client.keygen('ML-DSA-65');
  try {
    const signature = await client.sign(pair.privateKey, msg, ctx);
    assert(await client.verify('ML-DSA-65', pair.publicKey, msg, signature, ctx), 'Provider signature');
    assert(!await client.verify('ML-DSA-65', pair.publicKey, msg, signature), 'Provider context');
  } finally {
    await client.destroy(pair.privateKey);
  }
  if (!shrincs) return;
  for (const v of vectors) {
    assert(await shrincs.verify(bytes(v.publicKey), bytes(v.message), bytes(v.signature), bytes(v.context)), v.name);
  }
  const script = bytes('20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac');
  const root = await p2mr.leafHash(script);
  assert(hex(root) === 'c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b', 'P2MR leaf');
  const output = p2mr.scriptPubKey(root);
  assert(await p2mr.verifyCommitment(output, script, p2mr.controlBlock()), 'P2MR proof');
  script[0] ^= 1;
  assert(!await p2mr.verifyCommitment(output, script, p2mr.controlBlock()), 'P2MR changed script');
  const old = await recoverV1KeyPair('ML-KEM-768', Uint8Array.from({ length: 64 }, (_, i) => i));
  assert(await digest(old.publicKey) === '32992ebf18a03bc8efb6dc12782f0ec788dda3599580f5ffc8a52f761c7fbe5a', 'v1 recovery');
  old.secretKey.fill(0);
}

run().then(
  () => { window.result = { checks }; },
  error => { window.result = { checks, error: String(error) }; },
);
