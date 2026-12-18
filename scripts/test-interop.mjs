// Run after npm run build. Node 26 supplies raw key exports for the native
// OpenSSL implementations. Use the package's public ESM entry point.
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import * as standard from 'fips-crypto/auto';

if (Number(process.versions.node.split('.')[0]) < 26) {
  throw new Error('The OpenSSL interop suite requires Node.js 26 or newer.');
}

// Assert on booleans so failed checks never dump private bytes in CI.
const equal = crypto.timingSafeEqual;
const message = Buffer.from('fips-crypto\0interoperability');

async function checkSignatures(algorithm, native, pk, sk) {
  for (const context of [undefined, Buffer.alloc(255, 0x42)]) {
    const signedByNode = crypto.sign(null, message, { key: native.privateKey, context });
    const signedByWasm = await algorithm.sign(sk, message, context);
    assert(await algorithm.verify(pk, message, signedByNode, context), 'WASM rejected a native signature');
    assert(crypto.verify(null, message, { key: native.publicKey, context }, signedByWasm),
      'OpenSSL rejected a WASM signature');
    if (context) {
      assert.equal(await algorithm.verify(pk, message, signedByNode), false, 'WASM ignored context');
      assert.equal(crypto.verify(null, message, native.publicKey, signedByWasm), false,
        'OpenSSL accepted a signature under a different context');
    }
  }
}

async function checkKem(algorithm, native, pk, sk) {
  const fromNode = crypto.encapsulate(native.publicKey);
  const fromWasm = await algorithm.encapsulate(pk);
  assert(equal(await algorithm.decapsulate(sk, fromNode.ciphertext), fromNode.sharedKey),
    'WASM decapsulation disagrees with OpenSSL');
  assert(equal(crypto.decapsulate(native.privateKey, fromWasm.ciphertext), fromWasm.sharedSecret),
    'OpenSSL decapsulation disagrees with WASM');

  fromWasm.ciphertext[0] ^= 1;
  const rejected = await algorithm.decapsulate(sk, fromWasm.ciphertext);
  assert(!equal(rejected, fromWasm.sharedSecret), 'Modified ciphertext returned the original secret');
  assert(equal(rejected, crypto.decapsulate(native.privateKey, fromWasm.ciphertext)),
    'Implicit rejection disagrees with OpenSSL');
}

async function checkAlgorithm(algorithm) {
  const name = algorithm.params.name.toLowerCase();
  const native = crypto.generateKeyPairSync(name);
  const pk = native.publicKey.export({ format: 'raw-public' });
  const slh = name.startsWith('slh-dsa-');
  const material = native.privateKey.export({ format: slh ? 'raw-private' : 'raw-seed' });
  // SLH-DSA's encoded secret key is SK.seed || SK.prf || PK.seed || PK.root.
  const seed = slh ? material.subarray(0, 3 * pk.length / 2) : material;
  let pair;
  try {
    pair = await algorithm.keygen(seed);
    assert(equal(pk, pair.publicKey), 'Public key derivation disagrees with OpenSSL');
    if (slh) assert(equal(material, pair.secretKey), 'SLH-DSA private keys differ');
    if (name.startsWith('ml-kem-')) {
      await checkKem(algorithm, native, pk, pair.secretKey);
    } else {
      await checkSignatures(algorithm, native, pk, pair.secretKey);
    }
  } finally {
    material.fill(0);
    pair?.secretKey.fill(0);
  }
}

console.log(`Checking Node ${process.version} / OpenSSL ${process.versions.openssl}`);
const algorithms = Object.values(standard);
assert.equal(new Set(algorithms.map(a => a.params.name)).size, 18);
for (const algorithm of algorithms) {
  console.log(`Checking ${algorithm.params.name}`);
  await checkAlgorithm(algorithm);
}
console.log('All 18 FIPS parameter sets passed interoperability checks.');
