// Run with Node.js 26+ for raw public key import and export.
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { ml_dsa65 } from 'fips-crypto/auto';

if (Number(process.versions.node.split('.')[0]) < 26) {
  throw new Error('This ML-DSA example requires Node.js 26 or newer.');
}

const message = Buffer.from('{"release":"1.2.3"}');
const context = Buffer.from('example.org/release-manifest/v1');

// Node signs the original bytes in pure ML-DSA mode. Both sides use the same context.
const signer = crypto.generateKeyPairSync('ml-dsa-65');
const signature = crypto.sign(null, message, { key: signer.privateKey, context });
const spki = signer.publicKey.export({ format: 'der', type: 'spki' });

// In an application, authenticate the signer's public key separately.
// Parse the wrapper and check the algorithm before exporting the raw bytes.
const parsed = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
assert.equal(parsed.asymmetricKeyType, 'ml-dsa-65');
const raw = parsed.export({ format: 'raw-public' });
assert.equal(raw.length, ml_dsa65.params.publicKeyBytes);
assert.equal(await ml_dsa65.verify(raw, message, signature, context), true);
assert.equal(await ml_dsa65.verify(raw, message, signature, Buffer.from('other')), false);
// Passing the whole SPKI object is an input error, distinct from a failed verification.
await assert.rejects(ml_dsa65.verify(spki, message, signature, context), {
  code: 'INVALID_KEY_LENGTH',
});

// Reverse direction with a separate disposable key pair.
const { publicKey, secretKey } = await ml_dsa65.keygen();
try {
  const key = crypto.createPublicKey({
    key: publicKey, format: 'raw-public', asymmetricKeyType: 'ml-dsa-65',
  });
  const signed = await ml_dsa65.sign(secretKey, message, context);
  assert.equal(crypto.verify(null, message, { key, context }, signed), true);
} finally {
  secretKey.fill(0);
}
console.log('ML-DSA-65 verified in both directions. Wrong context rejected.');
