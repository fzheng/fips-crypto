/**
 * Experimental Bitcoin proposals for offline interoperability testing.
 * No wallet, transaction signing rules, consensus activation, or fund safety.
 * @packageDocumentation
 */
import { checkBytes, checkContext, checkSeed } from './bytes.js';
import { loadWasm } from './wasm.js';
import { ErrorCodes, FipsCryptoError } from './types.js';
import type { KeyPair } from './types.js';

export { p2mr } from './p2mr.js';

/** FXMSS tree committed to by the SHRINCS public key. */
export interface ShrincsTree {
  /** UXMSS supports depths 1–255. Local BXMSS generation is limited to 1–10. */
  readonly shape: 'UXMSS' | 'BXMSS';
  readonly depth: number;
}

const params = Object.freeze({
  name: 'SHRINCS',
  draft: 'BIP 363 v0.2.0',
  seedBytes: 48,
  publicKeyBytes: 48,
  secretKeyBytes: 82,
  statelessSignatureBytes: 5777,
  minStatefulSignatureBytes: 548,
  maxStatefulSignatureBytes: 4615,
  statelessSignatureBudget: 2 ** 40,
});

/**
 * Generate a key pair for both SHRINCS verification paths. Omit the seed for
 * fresh randomness. Never reuse a seed across algorithms or tree structures.
 */
async function keygen(
  seed?: Uint8Array,
  tree: ShrincsTree = { shape: 'UXMSS', depth: 255 },
): Promise<KeyPair> {
  checkSeed(seed, params.seedBytes);
  const { shape, depth } = tree;
  if (shape !== 'UXMSS' && shape !== 'BXMSS') throw new RangeError('Unsupported SHRINCS tree');
  const limit = shape === 'UXMSS' ? 255 : 10;
  if (!Number.isInteger(depth) || depth < 1 || depth > limit) {
    throw new RangeError(`Expected ${shape} depth from 1 to ${limit}`);
  }
  const material = seed && new Uint8Array(seed);
  try {
    const wasm = await loadWasm();
    return wasm.shrincsKeyGen(material, shape === 'UXMSS' ? 0 : 1, depth);
  } finally {
    material?.fill(0);
  }
}

/**
 * Sign via the stateless path only (0xff). By default use fresh randomness.
 * The optional 16-byte OptRand is for reference tests. No counter is accepted.
 * Observe the draft's limit of 2^40 stateless signatures per key.
 */
async function sign(
  secretKey: Uint8Array,
  message: Uint8Array,
  context: Uint8Array = new Uint8Array(),
  optRand?: Uint8Array,
): Promise<Uint8Array> {
  checkBytes(secretKey);
  checkBytes(message);
  checkContext(context);
  if (secretKey.length !== params.secretKeyBytes) {
    throw new FipsCryptoError('Expected an 82-byte SHRINCS secret key', ErrorCodes.INVALID_KEY_LENGTH);
  }
  if (optRand !== undefined) {
    checkBytes(optRand);
    if (optRand.length !== 16) throw new RangeError('Expected 16 bytes of OptRand');
  }
  // Snapshot mutable inputs before the asynchronous module load, including Buffers.
  const msg = new Uint8Array(message);
  const ctx = new Uint8Array(context);
  const rand = optRand && new Uint8Array(optRand);
  const sk = new Uint8Array(secretKey);
  try {
    const wasm = await loadWasm();
    return wasm.shrincsSign(sk, msg, ctx, rand);
  } catch (err) {
    if (err instanceof Error && err.message === ErrorCodes.INVALID_KEY) {
      throw new FipsCryptoError('Invalid SHRINCS key or unsupported tree', ErrorCodes.INVALID_KEY);
    }
    throw err;
  } finally {
    sk.fill(0);
    rand?.fill(0);
  }
}

/** Verify either draft signature format. Malformed byte encodings return false. */
async function verify(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array = new Uint8Array(),
): Promise<boolean> {
  checkBytes(publicKey);
  checkBytes(message);
  checkBytes(signature);
  checkBytes(context);
  if (publicKey.length !== params.publicKeyBytes || context.length > 255 ||
      signature.length < params.minStatefulSignatureBytes) {
    return false;
  }
  // Reject mismatched tags and lengths before copying a potentially large message.
  // FXMSS encodes a height, a nonce, a capped index, WOTS+C and the path.
  const depth = 255 - signature[0];
  const expected = depth === 0 ? params.statelessSignatureBytes
    : 1 + 16 + Math.ceil(Math.min(depth, 32) / 8) + 514 + 16 * depth;
  if (signature.length !== expected) return false;
  const pk = new Uint8Array(publicKey);
  const msg = new Uint8Array(message);
  const sig = new Uint8Array(signature);
  const ctx = new Uint8Array(context);
  const wasm = await loadWasm();
  return wasm.shrincsVerify(pk, msg, sig, ctx);
}

/** Draft BIP 363 v0.2.0. Experimental, for offline tests only. */
export const shrincs = Object.freeze({ params, keygen, sign, verify });
