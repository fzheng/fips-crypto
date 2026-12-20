// Workers keep signing off the main thread. Use disposable keys for this demo.
import { initMlDsa, ml_dsa65 } from 'fips-crypto/ml-dsa';

const context = new TextEncoder().encode('example.org/worker/v1');

// Called only inside a worker. Each job uses a disposable signing key.
export async function signOnce(message) {
  // A structured clone of shared memory is still writable by the sender.
  if (!(message instanceof Uint8Array) || !(message.buffer instanceof ArrayBuffer) ||
      message.byteLength > 64 * 1024) {
    throw new TypeError('Expected at most 64 KiB of unshared message bytes');
  }
  const input = new Uint8Array(message);
  await initMlDsa();
  const { publicKey, secretKey } = await ml_dsa65.keygen();
  try {
    const signature = await ml_dsa65.sign(secretKey, input, context);
    return { publicKey, signature };
  } finally {
    secretKey.fill(0); // Best effort. The key is never sent to the caller.
  }
}

// This round trip checks the example. A real verifier needs a trusted public key
// obtained independently of the signature.
export async function verifyReply(message, { publicKey, signature }) {
  await initMlDsa();
  if (!await ml_dsa65.verify(publicKey, message, signature, context)) {
    throw new Error('Worker signature verification failed');
  }
  return true;
}
