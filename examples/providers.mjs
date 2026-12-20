// Node.js 26+ with ML-DSA and ML-KEM enabled. Use only disposable test keys.
import assert from 'node:assert/strict';
import { timingSafeEqual } from 'node:crypto';
import { createClient, wasmProvider } from 'fips-crypto/providers';
import { nodeProvider } from 'fips-crypto/node';

const algorithms = ['ML-DSA-65', 'ML-KEM-768'];
const sender = createClient(nodeProvider, algorithms);
const recipient = createClient(wasmProvider, algorithms);
const message = new TextEncoder().encode('migration pilot');
const context = new TextEncoder().encode('example/v1');

// The application gets an opaque private key handle. Only public bytes cross providers.
const signing = await sender.keygen('ML-DSA-65');
try {
  const signature = await sender.sign(signing.privateKey, message, context);
  assert(await recipient.verify('ML-DSA-65', signing.publicKey, message, signature, context));
  assert.equal(await recipient.verify('ML-DSA-65', signing.publicKey, message, signature), false);
} finally {
  await sender.destroy(signing.privateKey);
}

// Local interoperability check. Real peers need authenticated keys and a protocol.
const kem = await recipient.keygen('ML-KEM-768');
let sent, recovered;
try {
  sent = await sender.encapsulate('ML-KEM-768', kem.publicKey);
  recovered = await recipient.decapsulate(kem.privateKey, sent.ciphertext);
  assert(timingSafeEqual(sent.sharedSecret, recovered));
} finally {
  sent?.sharedSecret.fill(0);
  recovered?.fill(0);
  await recipient.destroy(kem.privateKey);
}
console.log('Provider checks passed for ML-DSA-65 and ML-KEM-768.');
