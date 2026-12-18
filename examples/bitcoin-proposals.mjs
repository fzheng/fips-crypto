// OFFLINE ONLY. Never fund a draft witness program or use real wallet keys.
import assert from 'node:assert/strict';
import { shrincs, p2mr } from 'fips-crypto/bitcoin';

const utf8 = new TextEncoder();
const message = utf8.encode('An offline message, unrelated to a Bitcoin transaction');
const context = utf8.encode('fips-crypto/demo');
const { publicKey, secretKey } = await shrincs.keygen();
try {
  const sig = await shrincs.sign(secretKey, message, context);
  assert.equal(await shrincs.verify(publicKey, message, sig, context), true);
  assert.equal(await shrincs.verify(publicKey, message, sig), false);
  console.log(`Verified a ${sig.length}-byte stateless SHRINCS signature. Wrong context rejected.`);
} finally {
  secretKey.fill(0);
}

// Separate BIP 360 commitment example. Both scripts start with OP_RETURN.
// A valid inclusion proof says nothing about satisfying a spending condition.
const script = Uint8Array.of(0x6a, 0x01, 0x41);
const sibling = await p2mr.leafHash(Uint8Array.of(0x6a, 0x01, 0x42));
const root = await p2mr.branchHash(await p2mr.leafHash(script), sibling);
const output = p2mr.scriptPubKey(root);
const proof = p2mr.controlBlock([sibling]);
assert.equal(await p2mr.verifyCommitment(output, script, proof), true);
proof[1] ^= 1;
assert.equal(await p2mr.verifyCommitment(output, script, proof), false);
console.log('Verified draft P2MR inclusion. Altered proof rejected. Never fund these outputs.');
