/**
 * Recovery of seed-only backups made with fips-crypto 1.0.0.
 * These derivations differ from the final FIPS standards. Never use them to
 * generate new keys. Keep this module separate from the standard entry points.
 */
import { checkBytes } from './bytes.js';
import { ErrorCodes, FipsCryptoError, type KeyPair } from './types.js';
import { loadWasm } from './wasm.js';

const bindings = {
  'ML-KEM-512': 'mlKem512KeyGenLegacy',
  'ML-KEM-768': 'mlKem768KeyGenLegacy',
  'ML-KEM-1024': 'mlKem1024KeyGenLegacy',
  'ML-DSA-44': 'mlDsa44KeyGenLegacy',
  'ML-DSA-87': 'mlDsa87KeyGenLegacy',
} as const;

export type LegacyAlgorithm = keyof typeof bindings;

/**
 * Recreate a v1 key from its original 64-byte ML-KEM or 32-byte ML-DSA seed.
 * Compare the public key against a trusted record before using a restored key.
 * Existing full keys need no conversion.
 */
export async function recoverV1KeyPair(algorithm: LegacyAlgorithm, seed: Uint8Array): Promise<KeyPair> {
  if (typeof algorithm !== 'string' || !Object.hasOwn(bindings, algorithm)) {
    throw new RangeError('Unsupported v1 recovery algorithm');
  }
  checkBytes(seed);
  const size = algorithm.startsWith('ML-KEM') ? 64 : 32;
  if (seed.length !== size) {
    throw new FipsCryptoError(`Expected a ${size}-byte seed`, ErrorCodes.INVALID_SEED_LENGTH);
  }
  const material = new Uint8Array(seed);
  try {
    const wasm = await loadWasm();
    return wasm[bindings[algorithm]](material);
  } finally {
    material.fill(0);
  }
}
