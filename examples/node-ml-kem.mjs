// Run with Node.js 26+ for raw public key import and export.
import assert from 'node:assert/strict';
import * as crypto from 'node:crypto';
import { ml_kem768 } from 'fips-crypto/auto';

if (Number(process.versions.node.split('.')[0]) < 26) {
  throw new Error('This ML-KEM example requires Node.js 26 or newer.');
}

// This local test can compare the secrets directly. In a real protocol,
// authenticate the recipient's public key and send only the ciphertext back.
const recipient = await ml_kem768.keygen();
let fromNode, recovered;
try {
  const key = crypto.createPublicKey({
    key: recipient.publicKey, format: 'raw-public', asymmetricKeyType: 'ml-kem-768',
  });
  fromNode = crypto.encapsulate(key);
  recovered = await ml_kem768.decapsulate(recipient.secretKey, fromNode.ciphertext);
  assert(crypto.timingSafeEqual(fromNode.sharedKey, recovered));
} finally {
  recipient.secretKey.fill(0);
  fromNode?.sharedKey.fill(0);
  recovered?.fill(0);
}

// Reverse direction. Node retains its private key and exports only the public bytes.
const native = crypto.generateKeyPairSync('ml-kem-768');
const raw = native.publicKey.export({ format: 'raw-public' });
const fromWasm = await ml_kem768.encapsulate(raw);
let nativeSecret;
try {
  nativeSecret = crypto.decapsulate(native.privateKey, fromWasm.ciphertext);
  assert(crypto.timingSafeEqual(fromWasm.sharedSecret, nativeSecret));
} finally {
  fromWasm.sharedSecret.fill(0);
  nativeSecret?.fill(0);
}
console.log('ML-KEM-768 shared secrets matched in both directions.');
